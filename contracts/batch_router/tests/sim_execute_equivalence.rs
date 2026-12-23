//! Standalone property-based test suite for `BatchRouter` multi-op
//! `simulate_batch` vs `execute_batch` equivalence (issue #1647).
//!
//! Covers randomized 1..=6 op batches across 1-2 AMM pools with varying fee
//! tiers, initial reserves, protocol fee bps and LP rebate bps, mixing `Swap`
//! (both directions), proportional `AddLiquidity` and valid `RemoveLiquidity`
//! bounded by owned shares, plus mixed batches combining AMM ops with at most
//! one CL swap per CL pool.

use batch_router::{
    BatchOp, BatchRouter, BatchRouterClient, SimPoolState, SimResult,
};
use proptest::prelude::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    Address, Env, Vec,
};

// ---------------------------------------------------------------------------
// Fixed-seed proptest configuration (mirrors contracts/router/src/lib.rs)
// ---------------------------------------------------------------------------

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

struct Harness<'a> {
    env: Env,
    router: BatchRouterClient<'a>,
    router_id: Address,
    trader: Address,
    deadline: u64,
    /// Token addresses for each AMM pool (pool index -> (token_a, token_b)).
    pool_tokens: std::vec::Vec<(Address, Address)>,
    /// Pool ids registered in the router.
    pool_ids: std::vec::Vec<u32>,
}

impl<'a> Harness<'a> {
    fn new(
        env: Env,
        num_pools: usize,
        fee_bps: &[u32],
        protocol_fee_bps: &[u32],
        lp_rebate_bps: &[u32],
        reserves: &[(i128, i128)],
    ) -> Self {
        env.mock_all_auths();

        let router_id = env.register(BatchRouter, ());
        let router = BatchRouterClient::new(&env, &router_id);
        let trader = Address::generate(&env);

        let mut pool_tokens = std::vec::Vec::new();
        let mut pool_ids = std::vec::Vec::new();

        for i in 0..num_pools {
            let token_a = env
                .register_stellar_asset_contract_v2(Address::generate(&env))
                .address();
            let token_b = env
                .register_stellar_asset_contract_v2(Address::generate(&env))
                .address();

            let (reserve_a, reserve_b) = reserves[i];
            let pool_id = router.register_pool(
                &token_a,
                &token_b,
                &reserve_a,
                &reserve_b,
                &fee_bps[i],
                &protocol_fee_bps[i],
                &lp_rebate_bps[i],
            );

            // Fund the pool with its initial reserves.
            StellarAssetClient::new(&env, &token_a).mint(&router_id, &reserve_a);
            StellarAssetClient::new(&env, &token_b).mint(&router_id, &reserve_b);

            pool_tokens.push((token_a, token_b));
            pool_ids.push(pool_id);
        }

        // Fund the trader generously so any generated op can be executed.
        for (token_a, token_b) in &pool_tokens {
            StellarAssetClient::new(&env, token_a).mint(&trader, &1_000_000_000_000);
            StellarAssetClient::new(&env, token_b).mint(&trader, &1_000_000_000_000);
        }

        let deadline = env.ledger().timestamp() + 10_000;

        Self {
            env,
            router,
            router_id,
            trader,
            deadline,
            pool_tokens,
            pool_ids,
        }
    }

    fn token_balance(&self, token: &Address, who: &Address) -> i128 {
        TokenClient::new(&self.env, token).balance(who)
    }

    fn pool_reserves(&self, pool_id: u32) -> (i128, i128) {
        self.router.get_pool_reserves(&pool_id)
    }
}

// ---------------------------------------------------------------------------
// Strategies
// ---------------------------------------------------------------------------

fn fee_bps_strategy() -> impl Strategy<Value = u32> {
    prop_oneof![Just(5u32), Just(10), Just(30), Just(100)]
}

fn protocol_fee_bps_strategy() -> impl Strategy<Value = u32> {
    0u32..=2_000
}

fn lp_rebate_bps_strategy() -> impl Strategy<Value = u32> {
    0u32..=5_000
}

fn reserve_strategy() -> impl Strategy<Value = i128> {
    100_000i128..=10_000_000
}

fn reserves_strategy() -> impl Strategy<Value = (i128, i128)> {
    (reserve_strategy(), reserve_strategy())
}

/// A single AMM operation description, independent of pool state.
#[derive(Debug, Clone)]
enum AmmOp {
    Swap {
        pool_idx: usize,
        a_to_b: bool,
        amount_in: i128,
    },
    AddLiquidity {
        pool_idx: usize,
        /// Fraction of the smaller reserve side to add, in basis points.
        fraction_bps: u32,
    },
    RemoveLiquidity {
        pool_idx: usize,
        /// Fraction of owned LP shares to remove, in basis points.
        fraction_bps: u32,
    },
}

fn amm_op_strategy(num_pools: usize) -> impl Strategy<Value = AmmOp> {
    let pool_idx = 0usize..num_pools;
    prop_oneof![
        (pool_idx.clone(), any::<bool>(), 1_000i128..=1_000_000).prop_map(
            |(pool_idx, a_to_b, amount_in)| AmmOp::Swap {
                pool_idx,
                a_to_b,
                amount_in,
            }
        ),
        (pool_idx.clone(), 1u32..=1_000).prop_map(|(pool_idx, fraction_bps)| {
            AmmOp::AddLiquidity {
                pool_idx,
                fraction_bps,
            }
        }),
        (pool_idx, 1u32..=1_000).prop_map(|(pool_idx, fraction_bps)| {
            AmmOp::RemoveLiquidity {
                pool_idx,
                fraction_bps,
            }
        }),
    ]
}

fn amm_batch_strategy(num_pools: usize) -> impl Strategy<Value = std::vec::Vec<AmmOp>> {
    prop::collection::vec(amm_op_strategy(num_pools), 1..=6)
}

// ---------------------------------------------------------------------------
// Op materialization
// ---------------------------------------------------------------------------

/// Convert a high-level `AmmOp` into a concrete `BatchOp` given the current
/// simulated pool state and the trader's current LP share balance.
fn materialize_amm_op(
    op: &AmmOp,
    sim: &SimPoolState,
    trader_shares: &[i128],
) -> BatchOp {
    match op {
        AmmOp::Swap {
            pool_idx,
            a_to_b,
            amount_in,
        } => {
            let pool_id = sim.pool_ids[*pool_idx];
            BatchOp::Swap {
                pool_id,
                token_in: if *a_to_b {
                    sim.pool_tokens[*pool_idx].0.clone()
                } else {
                    sim.pool_tokens[*pool_idx].1.clone()
                },
                amount_in: *amount_in,
                min_amount_out: 0,
            }
        }
        AmmOp::AddLiquidity {
            pool_idx,
            fraction_bps,
        } => {
            let pool_id = sim.pool_ids[*pool_idx];
            let (reserve_a, reserve_b) = sim.reserves(*pool_idx);
            // Proportional add: scale both sides by the same fraction.
            let amount_a = (reserve_a * (*fraction_bps as i128)) / 10_000;
            let amount_b = (reserve_b * (*fraction_bps as i128)) / 10_000;
            BatchOp::AddLiquidity {
                pool_id,
                amount_a: amount_a.max(1),
                amount_b: amount_b.max(1),
                min_shares: 0,
            }
        }
        AmmOp::RemoveLiquidity {
            pool_idx,
            fraction_bps,
        } => {
            let pool_id = sim.pool_ids[*pool_idx];
            let owned = trader_shares[*pool_idx];
            let shares = ((owned * (*fraction_bps as i128)) / 10_000).max(1);
            let shares = shares.min(owned);
            BatchOp::RemoveLiquidity {
                pool_id,
                shares,
                min_amount_a: 0,
                min_amount_b: 0,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Property 1: AMM-only batches
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    #[test]
    fn amm_only_simulate_matches_execute(
        num_pools in 1usize..=2,
        fee_bps in prop::collection::vec(fee_bps_strategy(), 2),
        protocol_fee_bps in prop::collection::vec(protocol_fee_bps_strategy(), 2),
        lp_rebate_bps in prop::collection::vec(lp_rebate_bps_strategy(), 2),
        reserves in prop::collection::vec(reserves_strategy(), 2),
        ops in amm_batch_strategy(2),
    ) {
        let env = Env::default();
        let mut harness = Harness::new(
            env,
            num_pools,
            &fee_bps,
            &protocol_fee_bps,
            &lp_rebate_bps,
            &reserves,
        );

        // Build the simulated pool state mirroring the harness.
        let mut sim = SimPoolState::new(&harness.env);
        for i in 0..num_pools {
            let (token_a, token_b) = harness.pool_tokens[i].clone();
            let (reserve_a, reserve_b) = reserves[i];
            sim.add_pool(
                harness.pool_ids[i],
                token_a,
                token_b,
                reserve_a,
                reserve_b,
                fee_bps[i],
                protocol_fee_bps[i],
                lp_rebate_bps[i],
            );
        }

        // Track trader LP shares per pool as we materialize ops.
        let mut trader_shares = vec![0i128; num_pools];

        // Materialize ops sequentially, updating the simulated state so that
        // subsequent ops (e.g. RemoveLiquidity) are bounded by owned shares.
        let mut batch_ops: Vec<BatchOp> = Vec::new(&harness.env);
        for op in &ops {
            let pool_idx = match op {
                AmmOp::Swap { pool_idx, .. } => *pool_idx,
                AmmOp::AddLiquidity { pool_idx, .. } => *pool_idx,
                AmmOp::RemoveLiquidity { pool_idx, .. } => *pool_idx,
            };
            if pool_idx >= num_pools {
                continue;
            }
            // Skip RemoveLiquidity when the trader owns no shares yet.
            if let AmmOp::RemoveLiquidity { .. } = op {
                if trader_shares[pool_idx] <= 0 {
                    continue;
                }
            }
            let batch_op = materialize_amm_op(op, &sim, &trader_shares);
            // Update simulated state and trader shares so the next op sees
            // the post-op state.
            let result = sim.apply(&batch_op);
            if let Ok(res) = result {
                match (&batch_op, res) {
                    (BatchOp::AddLiquidity { .. }, SimResult::AddLiquidity { shares, .. }) => {
                        trader_shares[pool_idx] += shares;
                    }
                    (BatchOp::RemoveLiquidity { .. }, SimResult::RemoveLiquidity { shares, .. }) => {
                        trader_shares[pool_idx] -= shares;
                    }
                    _ => {}
                }
                batch_ops.push_back(batch_op);
            }
        }

        if batch_ops.is_empty() {
            return Ok(());
        }

        // Snapshot balances and reserves before execution.
        let mut trader_before: std::vec::Vec<(i128, i128)> = std::vec::Vec::new();
        let mut reserves_before: std::vec::Vec<(i128, i128)> = std::vec::Vec::new();
        for i in 0..num_pools {
            let (token_a, token_b) = &harness.pool_tokens[i];
            trader_before.push((
                harness.token_balance(token_a, &harness.trader),
                harness.token_balance(token_b, &harness.trader),
            ));
            reserves_before.push(harness.pool_reserves(harness.pool_ids[i]));
        }
        let router_before_a: std::vec::Vec<i128> = (0..num_pools)
            .map(|i| harness.token_balance(&harness.pool_tokens[i].0, &harness.router_id))
            .collect();
        let router_before_b: std::vec::Vec<i128> = (0..num_pools)
            .map(|i| harness.token_balance(&harness.pool_tokens[i].1, &harness.router_id))
            .collect();

        // simulate_batch must succeed and match execute_batch element-for-element.
        let sim_results = harness
            .router
            .simulate_batch(&batch_ops)
            .expect("simulate_batch should succeed");
        let exec_results = harness
            .router
            .execute_batch(&harness.trader, &batch_ops, &harness.deadline);
        prop_assert_eq!(sim_results, exec_results);

        // validate_batch must agree with simulate_batch.
        harness
            .router
            .validate_batch(&batch_ops, &harness.deadline);

        // Conservation: trader balances and pool reserves must change by the
        // exact amounts reported in exec_results.
        let mut expected_trader_delta: std::vec::Vec<(i128, i128)> =
            vec![(0i128, 0i128); num_pools];
        let mut expected_reserve_delta: std::vec::Vec<(i128, i128)> =
            vec![(0i128, 0i128); num_pools];

        for (op, res) in batch_ops.iter().zip(exec_results.iter()) {
            let pool_idx = match op {
                BatchOp::Swap { pool_id, .. } => harness
                    .pool_ids
                    .iter()
                    .position(|id| *id == *pool_id)
                    .unwrap(),
                BatchOp::AddLiquidity { pool_id, .. } => harness
                    .pool_ids
                    .iter()
                    .position(|id| *id == *pool_id)
                    .unwrap(),
                BatchOp::RemoveLiquidity { pool_id, .. } => harness
                    .pool_ids
                    .iter()
                    .position(|id| *id == *pool_id)
                    .unwrap(),
                _ => continue,
            };
            match (op, res) {
                (
                    BatchOp::Swap {
                        token_in,
                        amount_in,
                        ..
                    },
                    SimResult::Swap {
                        amount_in: res_in,
                        amount_out,
                        ..
                    },
                ) => {
                    prop_assert_eq!(*amount_in, *res_in);
                    let (token_a, _token_b) = &harness.pool_tokens[pool_idx];
                    if token_in == token_a {
                        expected_trader_delta[pool_idx].0 -= *res_in;
                        expected_trader_delta[pool_idx].1 += *amount_out;
                        expected_reserve_delta[pool_idx].0 += *res_in;
                        expected_reserve_delta[pool_idx].1 -= *amount_out;
                    } else {
                        expected_trader_delta[pool_idx].1 -= *res_in;
                        expected_trader_delta[pool_idx].0 += *amount_out;
                        expected_reserve_delta[pool_idx].1 += *res_in;
                        expected_reserve_delta[pool_idx].0 -= *amount_out;
                    }
                }
                (
                    BatchOp::AddLiquidity {
                        amount_a,
                        amount_b,
                        ..
                    },
                    SimResult::AddLiquidity {
                        amount_a: res_a,
                        amount_b: res_b,
                        ..
                    },
                ) => {
                    prop_assert_eq!(*amount_a, *res_a);
                    prop_assert_eq!(*amount_b, *res_b);
                    expected_trader_delta[pool_idx].0 -= *res_a;
                    expected_trader_delta[pool_idx].1 -= *res_b;
                    expected_reserve_delta[pool_idx].0 += *res_a;
                    expected_reserve_delta[pool_idx].1 += *res_b;
                }
                (
                    BatchOp::RemoveLiquidity { .. },
                    SimResult::RemoveLiquidity {
                        amount_a,
                        amount_b,
                        ..
                    },
                ) => {
                    expected_trader_delta[pool_idx].0 += *amount_a;
                    expected_trader_delta[pool_idx].1 += *amount_b;
                    expected_reserve_delta[pool_idx].0 -= *amount_a;
                    expected_reserve_delta[pool_idx].1 -= *amount_b;
                }
                _ => {}
            }
        }

        for i in 0..num_pools {
            let (token_a, token_b) = &harness.pool_tokens[i];
            let trader_after_a = harness.token_balance(token_a, &harness.trader);
            let trader_after_b = harness.token_balance(token_b, &harness.trader);
            prop_assert_eq!(
                trader_after_a - trader_before[i].0,
                expected_trader_delta[i].0
            );
            prop_assert_eq!(
                trader_after_b - trader_before[i].1,
                expected_trader_delta[i].1
            );

            let (reserve_after_a, reserve_after_b) = harness.pool_reserves(harness.pool_ids[i]);
            prop_assert_eq!(
                reserve_after_a - reserves_before[i].0,
                expected_reserve_delta[i].0
            );
            prop_assert_eq!(
                reserve_after_b - reserves_before[i].1,
                expected_reserve_delta[i].1
            );

            // No leftover balances on BatchRouter beyond the pool reserves.
            let router_after_a = harness.token_balance(token_a, &harness.router_id);
            let router_after_b = harness.token_balance(token_b, &harness.router_id);
            prop_assert_eq!(
                router_after_a - router_before_a[i],
                expected_reserve_delta[i].0
            );
            prop_assert_eq!(
                router_after_b - router_before_b[i],
                expected_reserve_delta[i].1
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Property 2: Mixed AMM + CL batches (at most one CL swap per CL pool)
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    #[test]
    fn mixed_amm_and_cl_simulate_matches_execute(
        num_amm_pools in 1usize..=2,
        fee_bps in prop::collection::vec(fee_bps_strategy(), 2),
        protocol_fee_bps in prop::collection::vec(protocol_fee_bps_strategy(), 2),
        lp_rebate_bps in prop::collection::vec(lp_rebate_bps_strategy(), 2),
        reserves in prop::collection::vec(reserves_strategy(), 2),
        amm_ops in amm_batch_strategy(2),
        cl_amount_in in 1_000i128..=500_000,
        cl_a_to_b in any::<bool>(),
    ) {
        let env = Env::default();
        let mut harness = Harness::new(
            env,
            num_amm_pools,
            &fee_bps,
            &protocol_fee_bps,
            &lp_rebate_bps,
            &reserves,
        );

        // Register a single CL pool.
        let cl_token_a = harness
            .env
            .register_stellar_asset_contract_v2(Address::generate(&harness.env))
            .address();
        let cl_token_b = harness
            .env
            .register_stellar_asset_contract_v2(Address::generate(&harness.env))
            .address();
        let cl_pool_id = harness.router.register_cl_pool(
            &cl_token_a,
            &cl_token_b,
            &1_000_000i128,
            &1_000_000i128,
            &30u32,
        );
        StellarAssetClient::new(&harness.env, &cl_token_a)
            .mint(&harness.router_id, &1_000_000i128);
        StellarAssetClient::new(&harness.env, &cl_token_b)
            .mint(&harness.router_id, &1_000_000i128);
        StellarAssetClient::new(&harness.env, &cl_token_a)
            .mint(&harness.trader, &1_000_000_000_000i128);
        StellarAssetClient::new(&harness.env, &cl_token_b)
            .mint(&harness.trader, &1_000_000_000_000i128);

        // Build the simulated pool state for AMM pools.
        let mut sim = SimPoolState::new(&harness.env);
        for i in 0..num_amm_pools {
            let (token_a, token_b) = harness.pool_tokens[i].clone();
            let (reserve_a, reserve_b) = reserves[i];
            sim.add_pool(
                harness.pool_ids[i],
                token_a,
                token_b,
                reserve_a,
                reserve_b,
                fee_bps[i],
                protocol_fee_bps[i],
                lp_rebate_bps[i],
            );
        }

        let mut trader_shares = vec![0i128; num_amm_pools];
        let mut batch_ops: Vec<BatchOp> = Vec::new(&harness.env);

        for op in &amm_ops {
            let pool_idx = match op {
                AmmOp::Swap { pool_idx, .. } => *pool_idx,
                AmmOp::AddLiquidity { pool_idx, .. } => *pool_idx,
                AmmOp::RemoveLiquidity { pool_idx, .. } => *pool_idx,
            };
            if pool_idx >= num_amm_pools {
                continue;
            }
            if let AmmOp::RemoveLiquidity { .. } = op {
                if trader_shares[pool_idx] <= 0 {
                    continue;
                }
            }
            let batch_op = materialize_amm_op(op, &sim, &trader_shares);
            if let Ok(res) = sim.apply(&batch_op) {
                match (&batch_op, res) {
                    (BatchOp::AddLiquidity { .. }, SimResult::AddLiquidity { shares, .. }) => {
                        trader_shares[pool_idx] += shares;
                    }
                    (BatchOp::RemoveLiquidity { .. }, SimResult::RemoveLiquidity { shares, .. }) => {
                        trader_shares[pool_idx] -= shares;
                    }
                    _ => {}
                }
                batch_ops.push_back(batch_op);
            }
        }

        // Append exactly one CL swap for the CL pool.
        batch_ops.push_back(BatchOp::ClSwap {
            pool_id: cl_pool_id,
            token_in: if cl_a_to_b {
                cl_token_a.clone()
            } else {
                cl_token_b.clone()
            },
            amount_in: cl_amount_in,
            min_amount_out: 0,
        });

        // Snapshot balances and reserves before execution.
        let mut trader_before: std::vec::Vec<(i128, i128)> = std::vec::Vec::new();
        let mut reserves_before: std::vec::Vec<(i128, i128)> = std::vec::Vec::new();
        for i in 0..num_amm_pools {
            let (token_a, token_b) = &harness.pool_tokens[i];
            trader_before.push((
                harness.token_balance(token_a, &harness.trader),
                harness.token_balance(token_b, &harness.trader),
            ));
            reserves_before.push(harness.pool_reserves(harness.pool_ids[i]));
        }
        let cl_trader_before = (
            harness.token_balance(&cl_token_a, &harness.trader),
            harness.token_balance(&cl_token_b, &harness.trader),
        );
        let cl_reserves_before = harness.router.get_cl_pool_reserves(&cl_pool_id);
        let router_before_a: std::vec::Vec<i128> = (0..num_amm_pools)
            .map(|i| harness.token_balance(&harness.pool_tokens[i].0, &harness.router_id))
            .collect();
        let router_before_b: std::vec::Vec<i128> = (0..num_amm_pools)
            .map(|i| harness.token_balance(&harness.pool_tokens[i].1, &harness.router_id))
            .collect();

        let sim_results = harness
            .router
            .simulate_batch(&batch_ops)
            .expect("simulate_batch should succeed");
        let exec_results = harness
            .router
            .execute_batch(&harness.trader, &batch_ops, &harness.deadline);
        prop_assert_eq!(sim_results, exec_results);

        harness
            .router
            .validate_batch(&batch_ops, &harness.deadline);

        // Conservation for AMM pools.
        let mut expected_trader_delta: std::vec::Vec<(i128, i128)> =
            vec![(0i128, 0i128); num_amm_pools];
        let mut expected_reserve_delta: std::vec::Vec<(i128, i128)> =
            vec![(0i128, 0i128); num_amm_pools];

        let mut cl_expected_trader_delta = (0i128, 0i128);
        let mut cl_expected_reserve_delta = (0i128, 0i128);

        for (op, res) in batch_ops.iter().zip(exec_results.iter()) {
            match (op, res) {
                (
                    BatchOp::Swap {
                        pool_id,
                        token_in,
                        amount_in,
                        ..
                    },
                    SimResult::Swap {
                        amount_in: res_in,
                        amount_out,
                        ..
                    },
                ) => {
                    let pool_idx = harness
                        .pool_ids
                        .iter()
                        .position(|id| *id == *pool_id)
                        .unwrap();
                    prop_assert_eq!(*amount_in, *res_in);
                    let (token_a, _token_b) = &harness.pool_tokens[pool_idx];
                    if token_in == token_a {
                        expected_trader_delta[pool_idx].0 -= *res_in;
                        expected_trader_delta[pool_idx].1 += *amount_out;
                        expected_reserve_delta[pool_idx].0 += *res_in;
                        expected_reserve_delta[pool_idx].1 -= *amount_out;
                    } else {
                        expected_trader_delta[pool_idx].1 -= *res_in;
                        expected_trader_delta[pool_idx].0 += *amount_out;
                        expected_reserve_delta[pool_idx].1 += *res_in;
                        expected_reserve_delta[pool_idx].0 -= *amount_out;
                    }
                }
                (
                    BatchOp::AddLiquidity {
                        pool_id,
                        amount_a,
                        amount_b,
                        ..
                    },
                    SimResult::AddLiquidity {
                        amount_a: res_a,
                        amount_b: res_b,
                        ..
                    },
                ) => {
                    let pool_idx = harness
                        .pool_ids
                        .iter()
                        .position(|id| *id == *pool_id)
                        .unwrap();
                    prop_assert_eq!(*amount_a, *res_a);
                    prop_assert_eq!(*amount_b, *res_b);
                    expected_trader_delta[pool_idx].0 -= *res_a;
                    expected_trader_delta[pool_idx].1 -= *res_b;
                    expected_reserve_delta[pool_idx].0 += *res_a;
                    expected_reserve_delta[pool_idx].1 += *res_b;
                }
                (
                    BatchOp::RemoveLiquidity { pool_id, .. },
                    SimResult::RemoveLiquidity {
                        amount_a,
                        amount_b,
                        ..
                    },
                ) => {
                    let pool_idx = harness
                        .pool_ids
                        .iter()
                        .position(|id| *id == *pool_id)
                        .unwrap();
                    expected_trader_delta[pool_idx].0 += *amount_a;
                    expected_trader_delta[pool_idx].1 += *amount_b;
                    expected_reserve_delta[pool_idx].0 -= *amount_a;
                    expected_reserve_delta[pool_idx].1 -= *amount_b;
                }
                (
                    BatchOp::ClSwap {
                        token_in,
                        amount_in,
                        ..
                    },
                    SimResult::ClSwap {
                        amount_in: res_in,
                        amount_out,
                        ..
                    },
                ) => {
                    prop_assert_eq!(*amount_in, *res_in);
                    if token_in == &cl_token_a {
                        cl_expected_trader_delta.0 -= *res_in;
                        cl_expected_trader_delta.1 += *amount_out;
                        cl_expected_reserve_delta.0 += *res_in;
                        cl_expected_reserve_delta.1 -= *amount_out;
                    } else {
                        cl_expected_trader_delta.1 -= *res_in;
                        cl_expected_trader_delta.0 += *amount_out;
                        cl_expected_reserve_delta.1 += *res_in;
                        cl_expected_reserve_delta.0 -= *amount_out;
                    }
                }
                _ => {}
            }
        }

        for i in 0..num_amm_pools {
            let (token_a, token_b) = &harness.pool_tokens[i];
            let trader_after_a = harness.token_balance(token_a, &harness.trader);
            let trader_after_b = harness.token_balance(token_b, &harness.trader);
            prop_assert_eq!(
                trader_after_a - trader_before[i].0,
                expected_trader_delta[i].0
            );
            prop_assert_eq!(
                trader_after_b - trader_before[i].1,
                expected_trader_delta[i].1
            );

            let (reserve_after_a, reserve_after_b) = harness.pool_reserves(harness.pool_ids[i]);
            prop_assert_eq!(
                reserve_after_a - reserves_before[i].0,
                expected_reserve_delta[i].0
            );
            prop_assert_eq!(
                reserve_after_b - reserves_before[i].1,
                expected_reserve_delta[i].1
            );

            let router_after_a = harness.token_balance(token_a, &harness.router_id);
            let router_after_b = harness.token_balance(token_b, &harness.router_id);
            prop_assert_eq!(
                router_after_a - router_before_a[i],
                expected_reserve_delta[i].0
            );
            prop_assert_eq!(
                router_after_b - router_before_b[i],
                expected_reserve_delta[i].1
            );
        }

        // Conservation for the CL pool.
        let cl_trader_after = (
            harness.token_balance(&cl_token_a, &harness.trader),
            harness.token_balance(&cl_token_b, &harness.trader),
        );
        prop_assert_eq!(
            cl_trader_after.0 - cl_trader_before.0,
            cl_expected_trader_delta.0
        );
        prop_assert_eq!(
            cl_trader_after.1 - cl_trader_before.1,
            cl_expected_trader_delta.1
        );

        let cl_reserves_after = harness.router.get_cl_pool_reserves(&cl_pool_id);
        prop_assert_eq!(
            cl_reserves_after.0 - cl_reserves_before.0,
            cl_expected_reserve_delta.0
        );
        prop_assert_eq!(
            cl_reserves_after.1 - cl_reserves_before.1,
            cl_expected_reserve_delta.1
        );
    }
}