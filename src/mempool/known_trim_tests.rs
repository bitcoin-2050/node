//! What nodes keep of a cluster too large, on the shapes that they check it with: the one transaction that ties the others is the one to go.
//! Where they come from is in the `NOTICE` file at the root.

use bitcoin2050_block_template::graph::ClusterLimits;
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::{Hash256, Txid};

use super::{TrimCandidate, transactions_beyond};
use crate::random::NodeRandom;

const WEIGHT_UNITS: i64 = 100;
/// More than any cluster of these shapes weighs.
const NO_WEIGHT_LIMIT: i64 = 10_000_000;

fn txid(number: usize) -> Txid {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&number.to_le_bytes());
    Txid::from_hash(Hash256::from_bytes(bytes))
}

fn txids(numbers: impl IntoIterator<Item = usize>) -> Vec<Txid> {
    numbers.into_iter().map(txid).collect()
}

/// The candidates of one shape: each has its number for a txid.
#[derive(Default)]
struct Shape {
    candidates: Vec<TrimCandidate>,
}

impl Shape {
    fn add(&mut self, fee_sats: i64, weight_units: i64, comes_after: &[usize]) -> usize {
        let number = self.candidates.len();
        self.candidates.push(TrimCandidate {
            txid: txid(number),
            chunk: FeeAndWeight::transaction(fee_sats, weight_units).unwrap(),
            weight_units,
            comes_after: comes_after.to_vec(),
        });
        number
    }

    fn beyond(&self, max_count: usize, max_weight_units: i64) -> Vec<Txid> {
        let limits = ClusterLimits::new(max_count, max_weight_units);
        transactions_beyond(limits, &self.candidates)
    }
}

fn sats(number: usize) -> i64 {
    i64::try_from(number).unwrap()
}

/// Forty-nine children, each of two of fifty parents in a row, where fifty are allowed: without the child in the middle, there are two rows of
/// forty-nine.
#[test]
fn breaking_a_row_too_long_is_cut_in_its_middle() {
    const CHILD_COUNT: usize = 49;
    let mut row = Shape::default();
    for number in 0..CHILD_COUNT {
        let parents = [CHILD_COUNT + number, CHILD_COUNT + number + 1];
        row.add(200 - sats(number), WEIGHT_UNITS, &parents);
    }
    for number in 0..=CHILD_COUNT {
        row.add(100 - sats(number), WEIGHT_UNITS, &[]);
    }

    assert_eq!(row.beyond(50, NO_WEIGHT_LIMIT), [txid(CHILD_COUNT / 2)]);
}

/// One child of a hundred parents, where fifty are allowed: the child goes, and every parent stays.
#[test]
fn neutral_the_parents_of_a_child_that_ties_too_many_all_stay() {
    const PARENT_COUNT: usize = 100;
    let mut flower = Shape::default();
    let parents: Vec<usize> = (1..=PARENT_COUNT).collect();
    let child = flower.add(1, WEIGHT_UNITS, &parents);
    for number in 0..PARENT_COUNT {
        flower.add(500 + sats(number), WEIGHT_UNITS, &[]);
    }

    assert_eq!(flower.beyond(50, NO_WEIGHT_LIMIT), [txid(child)]);
}

/// A thousand chains of sixty-four, as many as a cluster holds, that eleven children tie together: ninety-nine transactions of a hundred stay.
#[test]
fn derived_a_thousand_chains_tied_together_lose_what_ties_them() {
    const CHAIN_COUNT: usize = 1_000;
    const CHAIN_LENGTH: usize = 64;
    const MOST_PARENTS: usize = 100;
    const MOST_FEE_SATS: u64 = 1 << 27;
    let mut random = NodeRandom::seeded(2_050);
    let mut fee_sats = || i64::try_from(random.random_range(MOST_FEE_SATS)).unwrap() + 100;
    let mut tied = Shape::default();
    let mut ends = Vec::new();
    for _ in 0..CHAIN_COUNT {
        let mut last = tied.add(fee_sats(), 1, &[]);
        for _ in 1..CHAIN_LENGTH {
            last = tied.add(fee_sats(), 1, &[last]);
        }
        ends.push(last);
    }
    let mut child_count = 0;
    while ends.len() > 1 {
        let parents = ends.split_off(ends.len().saturating_sub(MOST_PARENTS));
        tied.add(fee_sats(), 1, &parents);
        // The chain that the next child ties to these ones.
        ends.push(parents[0]);
        child_count += 1;
    }
    assert_eq!(child_count, 11);

    let left_out = tied.beyond(CHAIN_LENGTH, NO_WEIGHT_LIMIT);

    let stay_count = tied.candidates.len() - left_out.len();
    assert!(stay_count >= CHAIN_COUNT * CHAIN_LENGTH * 99 / 100);
}

/// A hundred transactions that nothing ties: those that weigh more than a cluster may go, and no other.
#[test]
fn inverse_a_transaction_alone_goes_when_it_is_too_heavy() {
    const MOST_WEIGHT_UNITS: i64 = 100_000;
    let is_heavy = |number: usize| number == 88 || number.is_multiple_of(20);
    let mut alone = Shape::default();
    for number in 0..100 {
        let weight_units = if is_heavy(number) {
            MOST_WEIGHT_UNITS + 1
        } else {
            WEIGHT_UNITS
        };
        alone.add(500 + sats(number), weight_units, &[]);
    }

    let left_out = alone.beyond(64, MOST_WEIGHT_UNITS);

    assert_eq!(left_out, txids((0..100).filter(|number| is_heavy(*number))));
    assert_eq!(left_out.len(), 6);
}
