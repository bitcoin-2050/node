//! What a payment adds to its fee for the parents that pay too little, on the families of payments that nodes check their own wallets with.
//! Where they come from is in the `NOTICE` file at the root.

use std::cmp::Ordering;

use bitcoin2050_primitives::{OutPoint, Transaction, Txid};

use super::LowFeeParents;
use crate::mempool::Mempool;
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::options::MempoolOptions;
use crate::test_mempool::{TestChain, accept, confirmed_outpoint, output_of, spending};

const LOW_FEE_SATS: i64 = 50;
const MEDIUM_FEE_SATS: i64 = 500;
const HIGH_FEE_SATS: i64 = 10_000;
/// The rates asked, in satoshis for a thousand virtual bytes.
const RATES: [i64; 12] = [
    0, 500, 999, 1_000, 2_000, 2_500, 3_333, 7_800, 11_199, 23_330, 50_000, 5_000_000,
];

/// The payments of a mempool, in the order that they came.
struct Family {
    chain: TestChain,
    mempool: Mempool,
    members: Vec<Transaction>,
}

impl Family {
    fn new() -> Family {
        Family {
            chain: TestChain::with_coins(4),
            mempool: Mempool::new(MempoolOptions::default()),
            members: Vec::new(),
        }
    }

    /// A payment that spends the confirmed coin `coin`, shares it between two outputs and pays `fee_sats`.
    fn add_first(&mut self, coin: u8, fee_sats: i64) {
        self.add(&[confirmed_outpoint(coin)], 100_000, 2, fee_sats);
    }

    /// A payment that spends an output of each of `parents`, by their places.
    fn add_child(&mut self, parents: &[(usize, u32)], output_count: usize, fee_sats: i64) {
        let spent: Vec<OutPoint> = parents.iter().map(|output| self.output(*output)).collect();
        let worth: i64 = parents
            .iter()
            .map(|(parent, _)| self.members[*parent].outputs[0].value.0)
            .sum();
        self.add(&spent, worth, output_count, fee_sats);
    }

    fn add(&mut self, spent: &[OutPoint], worth_sats: i64, output_count: usize, fee_sats: i64) {
        let shared = u64::try_from(worth_sats - fee_sats).unwrap();
        let count = u64::try_from(output_count).unwrap();
        // What the division leaves would be a fee of its own.
        let mut values = vec![shared / count; output_count];
        values[output_count - 1] += shared % count;
        let member = spending(spent, &values);
        accept(&mut self.mempool, &self.chain, &member).unwrap();
        self.members.push(member);
    }

    fn output(&self, (member, output_index): (usize, u32)) -> OutPoint {
        output_of(&self.members[member], output_index)
    }

    fn txid(&self, member: usize) -> Txid {
        self.members[member].txid()
    }

    /// The fee and the size of these members together.
    fn total_of(&self, members: &[usize]) -> (i64, i64) {
        let mut total = (0, 0);
        for member in members {
            let entry = self.mempool.entry(&self.txid(*member)).unwrap();
            total.0 += self.mempool.counted_fee_of(entry);
            total.1 += i64::try_from(entry.vsize_vbytes).unwrap();
        }
        total
    }

    fn rate_of(&self, members: &[usize]) -> FeeRate {
        let (fee_sats, size_vbytes) = self.total_of(members);
        FeeRate::from_fee_and_size(fee_sats, size_vbytes)
    }

    /// What these members lack together to pay `rate`.
    fn lacks(&self, members: &[usize], rate: FeeRate) -> i64 {
        let (fee_sats, size_vbytes) = self.total_of(members);
        rate.fee_for(size_vbytes) - fee_sats
    }

    fn around(&self, outputs: &[(usize, u32)], rate: FeeRate) -> LowFeeParents {
        let outpoints: Vec<OutPoint> = outputs.iter().map(|output| self.output(*output)).collect();
        LowFeeParents::around(&self.mempool, &outpoints, rate)
    }

    fn missing(&self, parents: &LowFeeParents, member: usize) -> i64 {
        parents.missing_fee_of(&self.txid(member))
    }
}

/// Four parents with a child each: both pay the same; the child pays for its parent; the operator raises the child; the parent pays more
/// than its child.
fn four_pairs() -> Family {
    let mut family = Family::new();
    let pairs = [
        (MEDIUM_FEE_SATS, MEDIUM_FEE_SATS),
        (LOW_FEE_SATS, HIGH_FEE_SATS),
        (LOW_FEE_SATS, LOW_FEE_SATS),
        (HIGH_FEE_SATS, LOW_FEE_SATS),
    ];
    for ((parent_fee, child_fee), coin) in pairs.into_iter().zip(0..) {
        family.add_first(coin, parent_fee);
        let parent = family.members.len() - 1;
        family.add_child(&[(parent, 0)], 1, child_fee);
    }
    let raised = family.txid(5);
    family.mempool.prioritise(raised, 1_000).unwrap();
    family
}

/// A parent asks for nothing up to the rate that its child helps it to pay, and above, for its own part as if it had no child.
#[test]
fn passing_a_child_helps_its_parent_up_to_the_rate_of_both() {
    let family = four_pairs();
    let unspent = [
        (0, 1),
        (1, 0),
        (2, 1),
        (3, 0),
        (4, 1),
        (5, 0),
        (6, 1),
        (7, 0),
    ];
    for rate in RATES.map(FeeRate::per_kilo_vbyte) {
        let parents = family.around(&unspent, rate);
        for (parent, helped_by) in [(0, None), (2, Some(3)), (4, Some(5))] {
            let paid_together: Vec<usize> = [parent].into_iter().chain(helped_by).collect();
            let is_enough = rate.cmp(&family.rate_of(&paid_together)) != Ordering::Greater;
            let expected = if is_enough {
                0
            } else {
                family.lacks(&[parent], rate)
            };
            assert_eq!(
                family.missing(&parents, parent),
                expected,
                "{rate}, {parent}"
            );
        }
    }
}

/// A child about to be replaced helps nobody, whether the other outputs of its parent are looked at or not.
#[test]
fn inverse_a_child_about_to_be_replaced_no_longer_helps_its_parent() {
    let family = four_pairs();
    let spent = [(0, 0), (2, 0), (4, 0), (6, 0)];
    let every_output: Vec<(usize, u32)> = [0, 2, 4, 6]
        .into_iter()
        .flat_map(|parent| [(parent, 0), (parent, 1)])
        .collect();
    for rate in RATES.map(FeeRate::per_kilo_vbyte) {
        for outputs in [spent.as_slice(), &every_output] {
            let parents = family.around(outputs, rate);
            for parent in [0, 2, 4] {
                let expected = family.lacks(&[parent], rate).max(0);
                assert_eq!(
                    family.missing(&parents, parent),
                    expected,
                    "{rate}, {parent}"
                );
            }
        }
    }
}

/// Three parents of one child; and a grandparent, its child, and two grandchildren, of which one pays much more than the other.
fn two_families() -> Family {
    let mut family = Family::new();
    for (coin, fee_sats) in [(0, LOW_FEE_SATS), (1, MEDIUM_FEE_SATS), (2, HIGH_FEE_SATS)] {
        family.add_first(coin, fee_sats);
    }
    family.add_child(&[(0, 0), (1, 0), (2, 0)], 3, HIGH_FEE_SATS);
    family.add_first(3, HIGH_FEE_SATS);
    family.add_child(&[(4, 0)], 3, LOW_FEE_SATS);
    family.add_child(&[(5, 0)], 2, MEDIUM_FEE_SATS);
    family.add_child(&[(5, 1)], 2, HIGH_FEE_SATS);
    family
}

const FREE_OUTPUTS: [(usize, u32); 10] = [
    (0, 1),
    (1, 1),
    (2, 1),
    (3, 0),
    (3, 1),
    (3, 2),
    (4, 1),
    (5, 2),
    (6, 0),
    (7, 0),
];

/// Far above what anybody pays, each one asks for itself and all its ancestors, and two together count what they share once.
#[test]
fn derived_ancestors_are_paid_for_once() {
    let family = two_families();
    let rate = FeeRate::per_kilo_vbyte(100_000_000);
    let parents = family.around(&FREE_OUTPUTS, rate);
    let known: [(usize, &[usize]); 4] = [
        (0, &[0]),
        (3, &[0, 1, 2, 3]),
        (6, &[4, 5, 6]),
        (7, &[4, 5, 7]),
    ];
    for (member, with_ancestors) in known {
        let expected = family.lacks(with_ancestors, rate);
        assert_eq!(family.missing(&parents, member), expected, "{member}");
    }
    let of_one = parents.missing_fee_of_all([family.txid(3), family.txid(3)]);
    assert_eq!(of_one, family.lacks(&[0, 1, 2, 3], rate));
    let of_both = parents.missing_fee_of_all([family.txid(6), family.txid(7)]);
    assert_eq!(of_both, family.lacks(&[4, 5, 6, 7], rate));
}

/// Just below what the grandparent pays, it asks for nothing any more; and once a grandchild pays for its parent too, the other one asks for
/// itself alone.
#[test]
fn neutral_an_ancestor_that_pays_enough_is_left_out() {
    let family = two_families();
    let grandparent_rate = family.rate_of(&[4]).sats_per_kilo_vbyte();
    let just_below = FeeRate::per_kilo_vbyte(grandparent_rate - 5);
    let parents = family.around(&FREE_OUTPUTS, just_below);
    assert_eq!(family.missing(&parents, 4), 0);
    for (member, unpaid) in [(6, [5, 6]), (7, [5, 7])] {
        let expected = family.lacks(&unpaid, just_below);
        assert_eq!(family.missing(&parents, member), expected);
    }
    let of_both = parents.missing_fee_of_all([family.txid(6), family.txid(7)]);
    assert_eq!(of_both, family.lacks(&[5, 6, 7], just_below));

    let (medium_fee_sats, size_vbytes) = family.total_of(&[6]);
    let just_above = FeeRate::from_fee_and_size(medium_fee_sats + 10, size_vbytes);
    let once_paid = family.around(&FREE_OUTPUTS, just_above);
    assert_eq!(
        family.missing(&once_paid, 6),
        family.lacks(&[6], just_above)
    );
    assert_eq!(family.missing(&once_paid, 7), 0);
}
