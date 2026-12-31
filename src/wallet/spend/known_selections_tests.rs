//! The choices of coins that nodes check their wallets against: for each pool and each target, the coins taken, and for the searches of a tree the
//! number of selections tried, which tells whether the same branches are cut. Where these values come from is in the `NOTICE` file at the
//! root.

use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionOutput, Txid};

use super::*;
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::policy::MAX_STANDARD_TRANSACTION_WEIGHT_UNITS;
use crate::wallet::model::coins::WalletCoin;
use crate::wallet::spend::selection::{CandidateCoin, FeePayer, MempoolFootprint};

const COIN: i64 = 100_000_000;
const CENT: i64 = 1_000_000;
/// The virtual bytes of an input and of an output of a segwit key.
const INPUT_VBYTES: i64 = 68;
const OUTPUT_VBYTES: i64 = 31;
/// The rates that each choice is tried at, in satoshis per 1,000 virtual bytes: from none to one never seen.
const TRIED_RATES: [i64; 10] = [0, 1, 99, 100, 315, 1_000, 2_345, 10_292, 59_764, 1_500_000];
const USUAL_RATE: i64 = 5_000;
const HIGH_RATE: i64 = 25_000;
const LONG_TERM_RATE: i64 = 10_000;
const DISCARD_RATE: i64 = 3_000;
/// The draws of each choice that chance has a part in.
const SEEDS: std::ops::Range<u64> = 0..20;

fn no_limit() -> i64 {
    i64::try_from(MAX_STANDARD_TRANSACTION_WEIGHT_UNITS).unwrap()
}

/// The fees of a payment at one rate.
#[derive(Clone, Copy)]
struct Fees {
    rate: FeeRate,
    long_term_rate: FeeRate,
    change_fee_sats: i64,
    cost_of_change_sats: i64,
}

impl Fees {
    fn at_rate(sats_per_kilo_vbyte: i64) -> Fees {
        let rate = FeeRate::per_kilo_vbyte(sats_per_kilo_vbyte);
        let change_fee_sats = rate.fee_for(OUTPUT_VBYTES);
        let spent_later_sats = FeeRate::per_kilo_vbyte(DISCARD_RATE).fee_for(INPUT_VBYTES);
        Fees {
            rate,
            long_term_rate: FeeRate::per_kilo_vbyte(LONG_TERM_RATE),
            change_fee_sats,
            cost_of_change_sats: change_fee_sats + spent_later_sats,
        }
    }
}

/// The coins of a wallet, each in its group.
#[derive(Default)]
struct Pool {
    groups: Vec<OutputGroup>,
}

impl Pool {
    fn coin(&self, amount_sats: i64, input_vbytes: i64, fees: Fees) -> CandidateCoin {
        let mut txid = [0; 32];
        txid[..8].copy_from_slice(&self.groups.len().to_le_bytes());
        let coin = WalletCoin {
            outpoint: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes(txid)),
                output_index: 0,
            },
            output: TransactionOutput {
                value: SerializedAmount(amount_sats),
                script_pubkey: vec![0x51].into(),
            },
            depth: 1,
            is_safe: true,
            time: 0,
            is_from_me: false,
        };
        CandidateCoin::new(coin, input_vbytes, fees.rate, fees.long_term_rate)
    }

    fn push(&mut self, coin: CandidateCoin) {
        let group = OutputGroup::single(coin, FeePayer::Sender, MempoolFootprint::default());
        self.groups.push(group);
    }

    /// Adds `count` coins that bring `effective_sats` once their fee is paid.
    fn add_worth(&mut self, count: usize, effective_sats: i64, input_vbytes: i64, fees: Fees) {
        for _ in 0..count {
            let amount_sats = effective_sats + fees.rate.fee_for(input_vbytes);
            let coin = self.coin(amount_sats, input_vbytes, fees);
            self.push(coin);
        }
    }

    /// A pool of coins of the usual size that bring these amounts.
    fn worth(amounts_sats: &[i64], fees: Fees) -> Pool {
        let mut pool = Pool::default();
        for amount_sats in amounts_sats {
            pool.add_worth(1, *amount_sats, INPUT_VBYTES, fees);
        }
        pool
    }

    /// The best choice without change: its coins and the selections tried.
    fn exact(&mut self, target_sats: i64, max_weight: i64, fees: Fees) -> Choice {
        branch_and_bound(
            &mut self.groups,
            target_sats,
            fees.cost_of_change_sats,
            max_weight,
        )
        .map(|result| choice_of(&result))
    }

    /// The lightest choice that leaves `change_sats` at least: its coins and the selections tried.
    fn lightest(&mut self, target_sats: i64, change_sats: i64, max_weight: i64) -> Choice {
        coin_grinder(&mut self.groups, target_sats, change_sats, max_weight)
            .map(|result| choice_of(&result))
    }
}

/// What the coins chosen bring, the smallest first, and how many selections were tried.
type Choice = Result<(Vec<i64>, usize), SelectionFailure>;

fn choice_of(result: &SelectionResult) -> (Vec<i64>, usize) {
    let coins = result.coins().into_iter();
    let mut worth: Vec<i64> = coins.map(|coin| coin.effective_value_sats).collect();
    worth.sort_unstable();
    (worth, result.selections_evaluated())
}

const NO_SOLUTION: Choice = Err(SelectionFailure::NoSolution);
const TOO_HEAVY: Choice = Err(SelectionFailure::MaxWeightExceeded);

#[test]
fn passing_every_known_exact_choice_is_made_at_every_rate() {
    let two_inputs = 4 * 2 * INPUT_VBYTES;
    for rate in TRIED_RATES {
        let fees = Fees::at_rate(rate);
        let over = fees.cost_of_change_sats;
        let mut pool = Pool::worth(&[CENT, 3 * CENT, 5 * CENT], fees);
        let known = [
            (CENT, no_limit(), Ok((vec![CENT], 3))),
            (3 * CENT, no_limit(), Ok((vec![3 * CENT], 3))),
            (5 * CENT, no_limit(), Ok((vec![5 * CENT], 2))),
            (4 * CENT, no_limit(), Ok((vec![CENT, 3 * CENT], 4))),
            (
                9 * CENT,
                no_limit(),
                Ok((vec![CENT, 3 * CENT, 5 * CENT], 5)),
            ),
            // As much above the target as a change would cost, and not one satoshi more.
            (4 * CENT - over, no_limit(), Ok((vec![CENT, 3 * CENT], 4))),
            (4 * CENT - over - 1, no_limit(), NO_SOLUTION),
            (4 * CENT, two_inputs, Ok((vec![CENT, 3 * CENT], 4))),
            (4 * CENT, two_inputs - 1, TOO_HEAVY),
            (CENT / 2, no_limit(), NO_SOLUTION),
            (7 * CENT, no_limit(), NO_SOLUTION),
            (10 * CENT, no_limit(), NO_SOLUTION),
        ];
        for (target_sats, max_weight, expected) in known {
            let choice = pool.exact(target_sats, max_weight, fees);
            assert_eq!(choice, expected, "{target_sats} at {rate}");
        }
        assert_eq!(Pool::default().exact(CENT, no_limit(), fees), NO_SOLUTION);
    }
}

/// Fifty thousand coins of the same worth count for one.
#[test]
fn neutral_coins_of_the_same_worth_are_not_tried_again() {
    let fees = Fees::at_rate(USUAL_RATE);
    let mut pool = Pool::worth(&[2 * CENT, 7 * CENT, 7 * CENT], fees);
    pool.add_worth(50_000, 5 * CENT, INPUT_VBYTES, fees);
    let choice = pool.exact(16 * CENT, no_limit(), fees);
    assert_eq!(choice, Ok((vec![2 * CENT, 7 * CENT, 7 * CENT], 16)));
}

/// The hardest pools: the only answer comes last, and the search ends after 100,000 selections.
#[test]
fn breaking_a_search_without_end_stops_at_100000_selections() {
    let fees = Fees::at_rate(USUAL_RATE);
    let smallest: Vec<i64> = (0..8).map(|index| CENT + index).collect();
    for (pool_size, expected) in [
        (17, Ok((smallest.clone(), 51_765))),
        (18, Ok((smallest.clone(), 87_957))),
        (19, NO_SOLUTION),
    ] {
        let mut amounts = smallest.clone();
        amounts.extend((8..pool_size).map(|index| CENT + fees.cost_of_change_sats + index));
        let mut pool = Pool::worth(&amounts, fees);
        assert_eq!(
            pool.exact(8 * CENT, no_limit(), fees),
            expected,
            "{pool_size}"
        );
    }

    // An answer that is not the best is given all the same, and said to be so.
    let amounts: Vec<i64> = (0..19).map(|index| 100_000 + index).collect();
    let mut pool = Pool::worth(&amounts, fees);
    let cost = fees.cost_of_change_sats;
    let result = branch_and_bound(&mut pool.groups, 800_000, cost, no_limit()).unwrap();
    assert!(result.selected_effective_value_sats() > 800_028);
    assert_eq!(
        (result.input_count(), result.selections_evaluated()),
        (8, 100_000)
    );
    assert!(!result.is_algorithm_completed());
}

#[test]
fn inverse_many_coins_are_spent_when_fees_are_low_and_few_when_they_are_high() {
    let amounts = [2, 3, 5, 10].map(|cents| cents * CENT);
    let known = [
        (
            USUAL_RATE,
            (vec![2 * CENT, 3 * CENT, 5 * CENT], 6),
            (vec![6 * CENT, 7 * CENT], 18),
        ),
        (
            HIGH_RATE,
            (vec![10 * CENT], 5),
            (vec![3 * CENT, 10 * CENT], 9),
        ),
    ];
    for (rate, for_ten, for_thirteen) in known {
        let fees = Fees::at_rate(rate);
        let mut pool = Pool::worth(&amounts, fees);
        assert_eq!(pool.exact(10 * CENT, no_limit(), fees), Ok(for_ten));
        // Two inputs much heavier than the others.
        pool.add_worth(1, 6 * CENT, 500, fees);
        pool.add_worth(1, 7 * CENT, 500, fees);
        assert_eq!(pool.exact(13 * CENT, no_limit(), fees), Ok(for_thirteen));
    }
}

/// The recipients pay the fee: the coins count whole. One is too heavy for any transaction, and comes after a light one of the same amount.
#[test]
fn breaking_a_coin_too_heavy_is_left_even_when_it_makes_the_sum() {
    let fees = Fees {
        long_term_rate: FeeRate::per_kilo_vbyte(0),
        ..Fees::at_rate(USUAL_RATE)
    };
    let mut pool = Pool::default();
    let sizes = [
        (10, INPUT_VBYTES),
        (9, INPUT_VBYTES),
        (8, INPUT_VBYTES),
        (5, no_limit()),
        (3, INPUT_VBYTES),
        (1, INPUT_VBYTES),
    ];
    for (cents, input_vbytes) in sizes {
        let coin = pool.coin(cents * CENT, input_vbytes, fees);
        pool.push(coin);
    }
    let whole = |coins: &mut Pool| {
        for group in &mut coins.groups {
            group.fee_payer = FeePayer::Recipients;
        }
        branch_and_bound(&mut coins.groups, 16 * CENT, 0, no_limit()).map(|result| {
            let amounts = result.coins().into_iter().map(CandidateCoin::amount_sats);
            let mut amounts: Vec<i64> = amounts.collect();
            amounts.sort_unstable();
            (amounts, result.selections_evaluated())
        })
    };
    assert_eq!(whole(&mut pool), TOO_HEAVY);
    let lighter = pool.coin(5 * CENT, INPUT_VBYTES, fees);
    pool.push(lighter);
    assert_eq!(
        whole(&mut pool),
        Ok((vec![3 * CENT, 5 * CENT, 8 * CENT], 22))
    );
}

fn drawn(
    pool: &Pool,
    target_sats: i64,
    max_weight: i64,
    fees: Fees,
    seed: u64,
) -> Result<SelectionResult, SelectionFailure> {
    let mut random = NodeRandom::seeded(seed);
    single_random_draw(
        &pool.groups,
        target_sats,
        fees.change_fee_sats,
        &mut random,
        max_weight,
    )
}

#[test]
fn passing_every_known_draw_pays_the_target_and_its_change_at_every_rate() {
    for (rate, seed) in TRIED_RATES
        .into_iter()
        .flat_map(|rate| SEEDS.map(move |seed| (rate, seed)))
    {
        let fees = Fees::at_rate(rate);
        let least_change = fees.change_fee_sats + CHANGE_LOWER_SATS;
        let mut pool = Pool::worth(&[CENT, 3 * CENT, 5 * CENT], fees);
        let largest = 9 * CENT - least_change;
        for target_sats in [21_000, CENT, 3_125_000, 4 * CENT, 7 * CENT, largest] {
            let result = drawn(&pool, target_sats, no_limit(), fees, seed).unwrap();
            assert!(result.selected_effective_value_sats() >= target_sats + least_change);
        }
        for target_sats in [largest + 1, 9 * CENT, 9 * CENT + 1] {
            let refused = drawn(&pool, target_sats, no_limit(), fees, seed).err();
            assert_eq!(refused, Some(SelectionFailure::NoSolution), "{target_sats}");
        }
        let nothing = drawn(&Pool::default(), CENT, no_limit(), fees, seed).err();
        assert_eq!(nothing, Some(SelectionFailure::NoSolution));

        pool.add_worth(100, 5 * CENT, INPUT_VBYTES, fees);
        pool.add_worth(3, 7 * CENT, INPUT_VBYTES, fees);
        let limit = 4 * 4 * (INPUT_VBYTES - 1);
        let result = drawn(&pool, 20 * CENT, limit, fees, seed).unwrap();
        assert!(result.weight() <= limit);
        assert!(result.selected_effective_value_sats() >= 20 * CENT + least_change);
        let too_heavy = drawn(&pool, 25 * CENT, 4 * 3 * INPUT_VBYTES, fees, seed).err();
        assert_eq!(too_heavy, Some(SelectionFailure::MaxWeightExceeded));
        let lower_limit = 4 * 3 * (INPUT_VBYTES - 1);
        let lighter = drawn(&pool, 9 * CENT, lower_limit, fees, seed).unwrap();
        assert!(lighter.weight() <= lower_limit);
    }
}

/// A pool of coins of whole bitcoins, or parts of one, each with the size of its input.
fn pool_of(coins: &[(usize, i64, i64)], fees: Fees) -> Pool {
    let mut pool = Pool::default();
    for (count, amount_sats, input_vbytes) in coins {
        for _ in 0..*count {
            let coin = pool.coin(*amount_sats, *input_vbytes, fees);
            pool.push(coin);
        }
    }
    pool
}

/// The amounts of the lightest choice, the smallest first, and the selections tried.
fn lightest_amounts(
    pool: &mut Pool,
    target_sats: i64,
    change_sats: i64,
    max_weight: i64,
) -> Choice {
    let result = coin_grinder(&mut pool.groups, target_sats, change_sats, max_weight)?;
    let amounts = result.coins().into_iter().map(CandidateCoin::amount_sats);
    let mut amounts: Vec<i64> = amounts.collect();
    amounts.sort_unstable();
    Ok((amounts, result.selections_evaluated()))
}

#[test]
fn passing_every_known_lightest_choice_is_found_in_as_many_tries() {
    let fees = Fees::at_rate(USUAL_RATE);
    let third = 33 * CENT;
    let mixed: Vec<(usize, i64, i64)> = (0..5)
        .flat_map(|step| {
            [(3, 350), (2, 250), (1, 150)].map(|(first, size)| (1, (first + 3 * step) * COIN, size))
        })
        .collect();
    let mut clones = vec![
        (1, 4 * COIN, 100),
        (1, 3 * COIN, 100),
        (1, 2 * COIN, 100),
        (1, COIN, 100),
    ];
    clones.extend([
        (100, 8 * COIN, 1_000),
        (100, 7 * COIN, 800),
        (100, 6 * COIN, 600),
        (100, 5 * COIN, 400),
    ]);
    let mut tiny = vec![(1, 180 * CENT, 2_500), (2, COIN, 1_000)];
    tiny.extend((0..100).map(|index| (1, CENT + index, 110)));
    let known = [
        (
            vec![(60, third, INPUT_VBYTES), (10, 2 * COIN, INPUT_VBYTES)],
            2_533 * CENT,
            10_000,
            [vec![third; 17], vec![2 * COIN; 10]].concat(),
            37,
        ),
        (
            vec![(1, 2 * COIN, 148), (2, COIN, 68)],
            190 * CENT,
            400_000,
            vec![COIN; 2],
            3,
        ),
        (
            mixed,
            30 * COIN,
            400_000,
            vec![4 * COIN, 13 * COIN, 14 * COIN],
            92,
        ),
        (
            clones,
            990 * CENT,
            400_000,
            vec![COIN, 2 * COIN, 3 * COIN, 4 * COIN],
            38,
        ),
        (tiny, 190 * CENT, 40_000, vec![COIN; 2], 7),
    ];
    for (coins, target_sats, max_weight, amounts, tries) in known {
        let mut pool = pool_of(&coins, fees);
        let choice = lightest_amounts(&mut pool, target_sats, CENT, max_weight);
        assert_eq!(choice, Ok((amounts, tries)), "{target_sats}");
    }
}

#[test]
fn breaking_the_lightest_choice_fails_without_money_without_room_and_without_end() {
    let fees = Fees::at_rate(USUAL_RATE);
    let thirty = [(10, COIN, INPUT_VBYTES), (10, 2 * COIN, INPUT_VBYTES)];
    let mut pool = pool_of(&thirty, fees);
    assert_eq!(pool.lightest(4_950 * CENT, CENT, 10_000), NO_SOLUTION);
    assert_eq!(pool.lightest(2_950 * CENT, CENT, 3_000), TOO_HEAVY);

    let free = Fees::at_rate(0);
    let much_alike = |count: i64| {
        let coins: Vec<_> = (0..count)
            .map(|index| (1, COIN + index, 96 + index))
            .collect();
        pool_of(&coins, free)
    };
    let smallest: Vec<i64> = (0..8).map(|index| COIN + index).collect();
    let found = much_alike(18).lightest(8 * COIN, 0, 3_200);
    assert_eq!(found, Ok((smallest, 87_525)));
    assert_eq!(much_alike(19).lightest(8 * COIN, 0, 3_200), TOO_HEAVY);
}

/// The coins that a knapsack takes from `amounts`, in all and how many, `None` when it finds nothing.
fn packed(amounts: &[i64], target_sats: i64, seed: u64) -> Option<(i64, usize)> {
    let free = Fees::at_rate(0);
    let mut pool = Pool::worth(amounts, free);
    let mut random = NodeRandom::seeded(seed);
    let result = knapsack(&mut pool.groups, target_sats, CENT, &mut random, no_limit()).ok()?;
    Some((result.selected_value_sats(), result.input_count()))
}

/// The coins of a wallet, the sum wanted, and what fills it: the sum of the coins taken, and their number when every draw takes as many.
type KnownFill = (Vec<i64>, i64, Option<(i64, Option<usize>)>);

/// The same in cents, with the number of coins.
type FillInCents<'coins> = (&'coins [i64], i64, Option<(i64, usize)>);

fn cents(amounts: &[i64]) -> Vec<i64> {
    amounts.iter().map(|amount| amount * CENT).collect()
}

fn tenths_of_a_cent(amounts: &[i64]) -> Vec<i64> {
    amounts.iter().map(|amount| amount * CENT / 10).collect()
}

fn known_fills_of_a_few_coins() -> Vec<KnownFill> {
    let few = cents(&[1, 2, 5, 10, 20]);
    let close = cents(&[6, 7, 8, 20, 30]);
    let closer = cents(&[6, 7, 8, 20, 30, 5]);
    let tied = cents(&[6, 7, 8, 20, 30, 5, 18]);
    let large = cents(&[6, 7, 8, 20, 30, 5, 18, 100, 200, 300, 400]);
    let known: [FillInCents<'_>; 16] = [
        (&[], 1, None),
        (&few[..1], 1, Some((1, 1))),
        (&few[..2], 3, Some((3, 2))),
        (&few, 38, Some((38, 5))),
        (&few, 34, Some((35, 3))),
        (&few, 7, Some((7, 2))),
        (&few, 8, Some((8, 3))),
        (&few, 9, Some((10, 1))),
        (&close, 71, Some((71, 5))),
        (&close, 72, None),
        (&close, 16, Some((20, 1))),
        (&closer, 16, Some((18, 3))),
        // One coin rather than three of the same sum.
        (&tied, 16, Some((18, 1))),
        (&tied, 11, Some((11, 2))),
        (&large, 95, Some((100, 1))),
        (&large, 195, Some((200, 1))),
    ];
    let in_satoshis = known.into_iter().map(|(amounts, wanted, filled)| {
        let filled = filled.map(|(sum, count)| (sum * CENT, Some(count)));
        (amounts.to_vec(), wanted * CENT, filled)
    });
    in_satoshis.collect()
}

/// A change too small is avoided, unless there is no other way.
fn known_fills_beside_a_small_change() -> Vec<KnownFill> {
    let any_number = |sum: i64| Some((sum, None));
    let exactly = |sum: i64, count: usize| Some((sum, Some(count)));
    let small_and_large = vec![CENT / 20, CENT, 100 * CENT];
    vec![
        (tenths_of_a_cent(&[1, 2, 3, 4, 5]), CENT, any_number(CENT)),
        (
            tenths_of_a_cent(&[1, 2, 3, 4, 5, 11_110]),
            CENT,
            any_number(CENT),
        ),
        (
            tenths_of_a_cent(&[1, 2, 3, 4, 5, 11_110, 6, 7]),
            CENT,
            any_number(CENT),
        ),
        (
            vec![50_000 * COIN; 20],
            500_000 * COIN,
            exactly(500_000 * COIN, 10),
        ),
        (
            tenths_of_a_cent(&[5, 6, 7, 11_110]),
            CENT,
            exactly(1_111 * CENT, 1),
        ),
        (tenths_of_a_cent(&[4, 6, 8, 11_110]), CENT, exactly(CENT, 2)),
        (
            small_and_large.clone(),
            10_001 * CENT / 100,
            exactly(10_105 * CENT / 100, 3),
        ),
        (small_and_large, 9_990 * CENT / 100, exactly(101 * CENT, 2)),
    ]
}

#[test]
fn passing_every_known_knapsack_is_filled_the_same_way() {
    let known = [
        known_fills_of_a_few_coins(),
        known_fills_beside_a_small_change(),
    ]
    .concat();
    for seed in SEEDS {
        for (amounts, wanted_sats, expected) in &known {
            let filled = packed(amounts, *wanted_sats, seed);
            let context = format!("{wanted_sats} of {amounts:?}, draw {seed}");
            let sum = filled.map(|(sum_sats, _)| sum_sats);
            assert_eq!(sum, expected.map(|(sum_sats, _)| sum_sats), "{context}");
            if let Some((_, Some(coin_count))) = expected {
                assert_eq!(
                    filled.map(|(_, taken)| taken),
                    Some(*coin_count),
                    "{context}"
                );
            }
        }
    }
}

/// Hundreds of equal coins: as many as the change needs. Then one small coin among a thousand large ones.
#[test]
fn derived_a_knapsack_of_equal_coins_takes_as_few_as_it_can() {
    for (amount_sats, count) in [
        (1_500, 668),
        (15_000, 67),
        (150_000, 7),
        (1_500_000, 1),
        (15_000_000, 1),
    ] {
        let filled = packed(&[amount_sats; 676], 2_000, 0);
        assert_eq!(
            filled,
            Some((amount_sats * i64::try_from(count).unwrap(), count))
        );
    }
    let mut amounts = vec![1_000 * COIN; 1_000];
    amounts.push(3 * COIN);
    assert_eq!(packed(&amounts, 1_003 * COIN, 0), Some((1_003 * COIN, 2)));
}

const INPUT_FEE: i64 = 100;
const CHANGE_COST: i64 = 125;
/// What two coins of one and of two bitcoins bring, their fees paid.
const WHOLE: i64 = 3 * COIN - 2 * INPUT_FEE;

/// Two coins of one and of two bitcoins, whose inputs would cost `later` satoshis each at the rate of later, and what their parents miss.
fn two_coins(target_sats: i64, later_sats: i64, parent_fees_sats: [i64; 2]) -> SelectionResult {
    let mut pool = Pool::default();
    for (amount_sats, parent_fee_sats) in [COIN, 2 * COIN].into_iter().zip(parent_fees_sats) {
        let mut coin = pool.coin(amount_sats, 148, Fees::at_rate(0));
        coin.parent_fee_sats = parent_fee_sats;
        coin.fee_sats = INPUT_FEE + parent_fee_sats;
        coin.effective_value_sats = amount_sats - coin.fee_sats;
        coin.long_term_fee_sats = later_sats;
        pool.push(coin);
    }
    let mut result = SelectionResult::new(target_sats, SelectionAlgorithm::Manual);
    for group in &pool.groups {
        result.add_group(group);
    }
    result
}

#[test]
fn derived_every_known_choice_wastes_its_known_sum() {
    let waste = |target_sats: i64, later_sats: i64, change_cost_sats: i64| {
        let mut result = two_coins(target_sats, later_sats, [0, 0]);
        result.recalculate_waste(300, change_cost_sats, 30);
        result.waste_sats().unwrap()
    };
    let known = [
        // With a change: its cost, and what the inputs cost more, or less, than later.
        (2 * COIN, 60, CHANGE_COST, 80 + CHANGE_COST),
        (2 * COIN, 140, CHANGE_COST, -80 + CHANGE_COST),
        (2 * COIN, 100, CHANGE_COST, CHANGE_COST),
        (2 * COIN, 140, 80, 0),
        (2 * COIN, 190, CHANGE_COST, -55),
        // Without one: what is given too much takes the place of its cost.
        (WHOLE - 80, 60, CHANGE_COST, 160),
        (WHOLE - 80, 140, CHANGE_COST, 0),
        (WHOLE - 80, 100, CHANGE_COST, 80),
        (WHOLE, 100, CHANGE_COST, 0),
        (WHOLE, 140, CHANGE_COST, -80),
    ];
    for (target_sats, later_sats, change_cost_sats, expected) in known {
        let wasted = waste(target_sats, later_sats, change_cost_sats);
        assert_eq!(
            wasted, expected,
            "{target_sats}, {later_sats}, {change_cost_sats}"
        );
    }
}

/// What the parents of the coins miss is paid once when they are the same: that is less waste with a change, and the same without.
#[test]
fn neutral_parents_paid_once_do_not_change_the_waste_without_a_change() {
    for (target_sats, alone, together) in [(2 * COIN, 105, 75), (WHOLE - 100, 20, 20)] {
        let mut result = two_coins(target_sats, 140, [20, 40]);
        result.recalculate_waste(200, CHANGE_COST, 35);
        assert_eq!(result.waste_sats(), Some(alone));
        result.share_parent_fees(&|_coins| 30);
        result.recalculate_waste(200, CHANGE_COST, 35);
        assert_eq!(result.waste_sats(), Some(together));
    }
}

#[test]
fn passing_a_coin_is_worth_its_amount_less_the_fee_of_its_input() {
    let pool = Pool::default();
    for (rate, input_vbytes, worth_sats) in [
        (1_000, 148, 9_852),
        (1_000, -1, 10_000),
        (100_000, 148, -4_800),
    ] {
        let coin = pool.coin(10_000, input_vbytes, Fees::at_rate(rate));
        assert_eq!(coin.effective_value_sats, worth_sats);
    }
}
