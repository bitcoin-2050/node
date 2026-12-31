//! The best of the transactions that wait to be announced: the same ones, in the same order, whether they are sorted or found
//! in the order that the mempool holds already.

use std::sync::Arc;

use bitcoin2050_block_template::identifier_tables::IdentifierSet;
use bitcoin2050_primitives::{Hash256, OutPoint, Transaction, Txid, Wtxid};

use super::entry::MempoolEntry;
use super::options::MempoolOptions;
use super::{MOST_SORTED_AT_ONCE, Mempool, looks};
use crate::test_mempool::{
    FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, output_of, spending,
};

/// As many as the announcements take at once.
const TAKEN_AT_ONCE: usize = 140;

/// Numbers that look drawn at random, the same at each run.
struct Draw(u64);

impl Draw {
    /// A number below `bound`.
    fn below(&mut self, bound: u64) -> u64 {
        // The generator of Lehmer, of period 2³¹ − 2.
        self.0 = self.0 * 48_271 % 2_147_483_647;
        self.0 % bound
    }
}

/// A mempool of `count` transactions drawn by `draw`: some alone, some on others of the mempool, a few of the same fee rate.
fn drawn_mempool(draw: &mut Draw, count: usize) -> Mempool {
    const COIN_COUNT: u8 = 120;
    let chain = TestChain::with_coins(COIN_COUNT);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut unspent: Vec<(OutPoint, u64)> = (0..COIN_COUNT)
        .map(|index| (confirmed_outpoint(index), TEST_COIN_VALUE_SATS))
        .collect();
    while mempool.len() < count && !unspent.is_empty() {
        let place = usize::try_from(draw.below(unspent.len() as u64)).unwrap();
        let (outpoint, value_sats) = unspent.swap_remove(place);
        let fee_sats = FEE_SATS * (1 + draw.below(8));
        // A coin split too often is worth less than what its payment costs: it stays as it is.
        let Some(left_sats) = value_sats
            .checked_sub(fee_sats)
            .filter(|left| *left > FEE_SATS)
        else {
            continue;
        };
        let half_sats = left_sats / 2;
        let payment = spending(&[outpoint], &[half_sats, half_sats]);
        if accept(&mut mempool, &chain, &payment).is_ok() {
            unspent.push((output_of(&payment, 0), half_sats));
            unspent.push((output_of(&payment, 1), half_sats));
        }
    }
    mempool
}

/// A payment that spends a coin of its own.
fn payment(number: u32) -> Transaction {
    let mut hash = [7; 32];
    hash[..4].copy_from_slice(&number.to_le_bytes());
    let coin = OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(hash)),
        output_index: 0,
    };
    spending(&[coin], &[TEST_COIN_VALUE_SATS - FEE_SATS])
}

/// A mempool of `count` payments that nothing ties together, the later the better paid.
fn flooded_mempool(count: u32) -> (Mempool, Vec<Wtxid>) {
    let mut mempool = Mempool::new(MempoolOptions::default());
    let mut wtxids = Vec::new();
    for number in 0..count {
        let payment = payment(number);
        mempool.hold_for_tests(&payment);
        let priority_sats = i64::from(number);
        mempool.prioritise(payment.txid(), priority_sats).unwrap();
        wtxids.push(payment.wtxid());
    }
    (mempool, wtxids)
}

fn wtxids_of(entries: &[Arc<MempoolEntry>]) -> Vec<Wtxid> {
    entries.iter().map(|entry| entry.wtxid).collect()
}

/// Mempools and waiting ones drawn at random: what is found in the mempool's order is what the sort puts first.
#[test]
fn passing_the_first_in_the_mining_order_are_those_that_the_sort_puts_first() {
    let mut draw = Draw(20_260_104);
    let mut found_count = 0;
    for _ in 0..40 {
        let mempool = drawn_mempool(&mut draw, 300);
        let mut waiting = IdentifierSet::default();
        let one_in = 1 + draw.below(4);
        for entry in mempool.entries() {
            if draw.below(one_in) == 0 {
                waiting.insert(entry.wtxid);
            }
        }
        let count = usize::try_from(draw.below(80)).unwrap();
        let wtxids: Vec<Wtxid> = waiting.iter().copied().collect();
        let mut sorted = wtxids_of(&mempool.best_by_mining_score(&wtxids));
        sorted.truncate(count);

        let Some(found) = mempool.first_in_mining_order(&waiting, count) else {
            continue;
        };

        found_count += 1;
        assert_eq!(wtxids_of(&found), sorted);
    }
    assert!(
        found_count >= 20,
        "found in order {found_count} times of 40"
    );
}

/// A flood drained in several times: each transaction once, the best paid first, whichever way each part was taken.
#[test]
fn inverse_a_backlog_drained_gives_the_whole_sort() {
    let (mempool, wtxids) = flooded_mempool(3_000);
    let mut waiting: IdentifierSet<Wtxid> = wtxids.iter().copied().collect();
    let mut drained = Vec::new();

    // No more takings than it needs: one that took nothing out would go on for ever.
    for _ in 0..wtxids.len().div_ceil(TAKEN_AT_ONCE) {
        drained.extend(wtxids_of(&mempool.take_best(&mut waiting, TAKEN_AT_ONCE)));
    }

    assert_eq!(waiting.len(), 0);
    assert_eq!(drained, wtxids_of(&mempool.best_by_mining_score(&wtxids)));
}

/// Those that wait are all at the end of the order: it is no use to go on, and they are sorted as they always were.
#[test]
fn breaking_the_walk_is_given_up_when_the_waiting_ones_are_the_last() {
    let (mempool, wtxids) = flooded_mempool(4_000);
    let worst = &wtxids[..MOST_SORTED_AT_ONCE + 10];
    let mut waiting: IdentifierSet<Wtxid> = worst.iter().copied().collect();
    assert!(mempool.first_in_mining_order(&waiting, 5).is_none());

    let best = wtxids_of(&mempool.take_best(&mut waiting, 5));

    let expected: Vec<Wtxid> = worst.iter().rev().take(5).copied().collect();
    assert_eq!(best, expected);
    assert_eq!(waiting.len(), worst.len() - 5);
}

#[test]
fn neutral_nothing_taken_leaves_every_one_waiting() {
    let (mempool, wtxids) = flooded_mempool(30);
    let mut waiting: IdentifierSet<Wtxid> = wtxids.iter().copied().collect();

    assert_eq!(mempool.take_best(&mut waiting, 0).len(), 0);

    assert_eq!(waiting.len(), wtxids.len());
}

/// Blocks took them: they do not pile up among those that wait.
#[test]
fn derived_those_that_left_the_mempool_do_not_wait_for_ever() {
    let (mempool, held) = flooded_mempool(u32::try_from(MOST_SORTED_AT_ONCE).unwrap() + 500);
    let gone = (10_000..14_000).map(|number| payment(number).wtxid());
    let mut waiting: IdentifierSet<Wtxid> = held.iter().copied().chain(gone).collect();

    let best = mempool.take_best(&mut waiting, TAKEN_AT_ONCE);

    assert_eq!(best.len(), TAKEN_AT_ONCE);
    assert_eq!(waiting.len(), held.len() - TAKEN_AT_ONCE);
}

/// Sorted whole, each of them was looked at for the few that are taken: sixty milliseconds for ninety thousand, during which no
/// block is read.
#[test]
fn derived_no_more_of_a_flood_is_looked_at_than_is_taken() {
    let (mempool, wtxids) = flooded_mempool(5_000);
    let mut waiting: IdentifierSet<Wtxid> = wtxids.iter().copied().collect();

    let looks = looks::taken_by(|| {
        let best = mempool.take_best(&mut waiting, TAKEN_AT_ONCE);
        assert_eq!(best.len(), TAKEN_AT_ONCE);
    });

    assert_eq!(looks, TAKEN_AT_ONCE as u64);
}
