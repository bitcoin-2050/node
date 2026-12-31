//! Each algorithm of the selection against every subset of a small pool, drawn from fixed seeds: what it finds is the
//! best there is, and it finds something whenever there is something, in the five families.

use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionOutput, Txid};

use super::*;
use crate::mempool::fee_rate::FeeRate;
use crate::wallet::model::coins::WalletCoin;
use crate::wallet::spend::selection::{CandidateCoin, FeePayer, MempoolFootprint};

const POOL_SIZE: u8 = 9;
const SEEDS: std::ops::Range<u64> = 0..150;
/// For the knapsack, a thousand times slower than the others.
const FEW_SEEDS: std::ops::Range<u64> = 0..15;
const HIGH_LIMIT: i64 = 400_000;

/// A pool of coins of few amounts and sizes, so that ties are common.
struct Pool {
    groups: Vec<OutputGroup>,
    target_sats: i64,
    random: NodeRandom,
}

impl Pool {
    fn draw(seed: u64) -> Pool {
        let mut random = NodeRandom::seeded(seed);
        let mut groups = Vec::new();
        for index in 0..POOL_SIZE {
            let amount_sats = 1_000 * draw_below(&mut random, 40);
            let input_vbytes = 40 + 30 * draw_below(&mut random, 4);
            groups.push(group_of(index, amount_sats, input_vbytes));
        }
        let target_sats = 1_000 * draw_below(&mut random, 120);
        Pool {
            groups,
            target_sats,
            random,
        }
    }

    /// The subsets that bring `lowest` satoshis at least and weigh `max_weight` at most.
    fn subsets(&self, lowest_sats: i64, max_weight: i64) -> Vec<Subset> {
        let mut subsets = Vec::new();
        for members in 1_u32..1 << POOL_SIZE {
            let subset = Subset::with_members(&self.groups, members);
            if subset.sats >= lowest_sats && subset.weight <= max_weight {
                subsets.push(subset);
            }
        }
        subsets
    }
}

/// One subset of the pool.
#[derive(Debug, Clone, Copy)]
struct Subset {
    sats: i64,
    weight: i64,
    fee_waste_sats: i64,
}

impl Subset {
    fn with_members(groups: &[OutputGroup], members: u32) -> Subset {
        let mut subset = Subset {
            sats: 0,
            weight: 0,
            fee_waste_sats: 0,
        };
        for (position, group) in groups.iter().enumerate() {
            if members & (1 << position) != 0 {
                subset.sats += group.selection_amount_sats();
                subset.weight += group.weight;
                subset.fee_waste_sats += group.fee_waste_sats();
            }
        }
        subset
    }
}

/// Between one and `limit`.
fn draw_below(random: &mut NodeRandom, limit: u64) -> i64 {
    i64::try_from(1 + random.random_range(limit)).unwrap()
}

/// A group of one coin, spent at four times the usual rate.
fn group_of(index: u8, amount_sats: i64, input_vbytes: i64) -> OutputGroup {
    let coin = WalletCoin {
        outpoint: OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([index; 32])),
            output_index: 0,
        },
        output: TransactionOutput {
            value: SerializedAmount(amount_sats),
            script_pubkey: vec![0x51].into(),
        },
        depth: 6,
        is_safe: true,
        time: 0,
        is_from_me: false,
    };
    let candidate = CandidateCoin::new(
        coin,
        input_vbytes,
        FeeRate::per_kilo_vbyte(4_000),
        FeeRate::per_kilo_vbyte(1_000),
    );
    OutputGroup::single(candidate, FeePayer::Sender, MempoolFootprint::default())
}

/// The coins worth more than their fee, which the exact searches ask for.
fn positive(groups: &[OutputGroup]) -> Vec<OutputGroup> {
    let is_positive = |group: &&OutputGroup| group.selection_amount_sats() > 0;
    groups.iter().filter(is_positive).cloned().collect()
}

/// The lightest payment with a change is the one found.
#[test]
fn passing_the_grinder_finds_the_lightest_subset() {
    for seed in SEEDS {
        let mut pool = Pool::draw(seed);
        pool.groups = positive(&pool.groups);
        let needed_sats = pool.target_sats + 5_000;

        let found = coin_grinder(
            &mut pool.groups.clone(),
            pool.target_sats,
            5_000,
            HIGH_LIMIT,
        );

        let subsets = pool.subsets(needed_sats, HIGH_LIMIT);
        let lightest = subsets.iter().map(|subset| subset.weight).min();
        assert_eq!(found.map(|result| result.weight()).ok(), lightest, "{seed}");
    }
}

/// Without a change, the least waste is the one found: the fees above the usual rate, and what is
/// given to the miner.
#[test]
fn passing_the_exact_search_finds_the_least_waste() {
    const COST_OF_CHANGE_SATS: i64 = 900;
    let mut found_count = 0;
    for seed in SEEDS {
        let mut pool = Pool::draw(seed);
        pool.groups = positive(&pool.groups);
        let target_sats = pool.target_sats;

        let found = branch_and_bound(
            &mut pool.groups.clone(),
            target_sats,
            COST_OF_CHANGE_SATS,
            HIGH_LIMIT,
        );

        let waste_of = |subset: &Subset| subset.fee_waste_sats + subset.sats - target_sats;
        let mut subsets = pool.subsets(target_sats, HIGH_LIMIT);
        subsets.retain(|subset| subset.sats <= target_sats + COST_OF_CHANGE_SATS);
        let least = subsets.iter().map(waste_of).min();
        let waste = found.ok().map(|result| {
            let mut chosen = Subset {
                sats: 0,
                weight: 0,
                fee_waste_sats: 0,
            };
            for coin in result.coins() {
                chosen.sats += coin.effective_value_sats;
                chosen.fee_waste_sats += coin.fee_sats - coin.long_term_fee_sats;
            }
            waste_of(&chosen)
        });
        assert_eq!(waste, least, "{seed}");
        found_count += usize::from(waste.is_some());
    }
    assert!(found_count > 10, "{found_count}");
}

/// A limit of weight that rules out the best subset: the best of the others is found, and when none
/// is light enough, that is what is said.
#[test]
fn breaking_a_subset_too_heavy_is_never_chosen() {
    const LOW_LIMIT: i64 = 900;
    let mut too_heavy_count = 0;
    for seed in SEEDS {
        let mut pool = Pool::draw(seed);
        pool.groups = positive(&pool.groups);
        let subsets = pool.subsets(pool.target_sats, LOW_LIMIT);
        let has_heavier = !pool.subsets(pool.target_sats, HIGH_LIMIT).is_empty();

        let found = coin_grinder(&mut pool.groups.clone(), pool.target_sats, 0, LOW_LIMIT);

        let lightest = subsets.iter().map(|subset| subset.weight).min();
        let expected = match lightest {
            Some(weight) => Ok(weight),
            None if has_heavier => Err(SelectionFailure::MaxWeightExceeded),
            None => Err(SelectionFailure::NoSolution),
        };
        too_heavy_count += usize::from(expected == Err(SelectionFailure::MaxWeightExceeded));
        assert_eq!(found.map(|result| result.weight()), expected, "{seed}");
    }
    assert!(too_heavy_count > 10, "{too_heavy_count}");
}

/// Drawn at random, a selection still pays the target and its change, and weighs what it may.
#[test]
fn neutral_a_random_draw_keeps_to_the_target_and_to_the_weight() {
    const LOW_LIMIT: i64 = 900;
    for seed in SEEDS {
        let mut pool = Pool::draw(seed);
        for group in &mut pool.groups {
            group.effective_value_sats *= 10;
        }
        let needed_sats = pool.target_sats + CHANGE_LOWER_SATS + 500;

        let drawn = single_random_draw(
            &pool.groups,
            pool.target_sats,
            500,
            &mut pool.random,
            LOW_LIMIT,
        );

        // Each of these pools pays, and is light enough: a refusal would be wrong.
        let result = drawn.unwrap();
        let value_of = |coin: &&CandidateCoin| coin.effective_value_sats * 10;
        let drawn_sats: i64 = result.coins().iter().map(value_of).sum();
        assert!(drawn_sats >= needed_sats, "{seed}");
        assert!(result.weight() <= LOW_LIMIT, "{seed}");
    }
}

/// The knapsack finds a payment when there is one, and nothing when there is none.
#[test]
fn inverse_the_knapsack_finds_nothing_only_when_nothing_pays() {
    for seed in FEW_SEEDS {
        let mut pool = Pool::draw(seed);
        pool.groups = positive(&pool.groups);
        let subsets = pool.subsets(pool.target_sats, HIGH_LIMIT);

        let found = knapsack(
            &mut pool.groups.clone(),
            pool.target_sats,
            2_000,
            &mut pool.random,
            HIGH_LIMIT,
        );

        match found {
            Ok(result) => assert!(result.selected_effective_value_sats() >= pool.target_sats),
            Err(failure) => {
                assert_eq!(failure, SelectionFailure::NoSolution, "{seed}");
                assert_eq!(subsets.len(), 0, "{seed}");
            }
        }
        let everything_sats: i64 = pool
            .groups
            .iter()
            .map(OutputGroup::selection_amount_sats)
            .sum();
        let nothing_pays = knapsack(
            &mut pool.groups.clone(),
            everything_sats + 1,
            2_000,
            &mut pool.random,
            HIGH_LIMIT,
        );
        assert_eq!(
            nothing_pays.err(),
            Some(SelectionFailure::NoSolution),
            "{seed}"
        );
    }
}

/// One seed, one selection: a payment refused can be looked at again.
#[test]
fn derived_the_same_draw_gives_the_same_coins() {
    for seed in FEW_SEEDS {
        let run = || {
            let mut pool = Pool::draw(seed);
            let limit = HIGH_LIMIT;
            knapsack(
                &mut pool.groups,
                pool.target_sats,
                2_000,
                &mut pool.random,
                limit,
            )
        };

        assert_eq!(run(), run(), "{seed}");
    }
}
