//! A download of small blocks, as at the start of the chain: round after round, every peer answers
//! all it was asked, and is asked again.

use std::collections::HashSet;

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::{BlockScheduler, MOST_WINDOW_GROWTH};
use crate::clock::Instant;
use crate::peer_pool::PeerId;

const WINDOW_BLOCKS: usize = 1_024;
const PER_PEER_BLOCKS: usize = 16;
const PEERS: u64 = 10;
/// The size of a block of the first year of the chain.
const FIRST_BLOCKS_BYTES: usize = 220;
const BLOCK_BYTES_OF_TODAY: usize = 1_800_000;

fn hashes(count: u32) -> Vec<BlockHash> {
    let mut block_hashes = Vec::new();
    for number in 0..count {
        let mut hash_bytes = [0_u8; 32];
        hash_bytes[..4].copy_from_slice(&number.to_le_bytes());
        block_hashes.push(BlockHash::from_hash(Hash256::from_bytes(hash_bytes)));
    }
    block_hashes
}

fn scheduler_of(block_count: u32, now: Instant) -> BlockScheduler<'static> {
    let mut scheduler = BlockScheduler::new(hashes(block_count), WINDOW_BLOCKS, PER_PEER_BLOCKS);
    for number in 0..PEERS {
        scheduler.add_peer(PeerId::for_tests(number), now);
    }
    scheduler
}

/// `sender` gives the oldest block it owes, of `block_bytes`, which passes its check.
fn give_oldest(scheduler: &mut BlockScheduler, sender: PeerId, block_bytes: usize, now: Instant) {
    let position = scheduler.oldest_in_flight(sender).unwrap();
    let block_hash = scheduler.hash_at(position).unwrap();
    scheduler.note_delivered_bytes(block_bytes);
    scheduler.receive(sender, &block_hash, now);
    scheduler.note_good_bytes(block_bytes);
}

/// The blocks asked in each round, once `rounds` rounds of answers of `block_bytes` came, every
/// block handed over as soon as it may be.
fn blocks_asked_each_round(
    scheduler: &mut BlockScheduler,
    rounds: usize,
    block_bytes: usize,
    now: Instant,
) -> Vec<usize> {
    let mut asked_each_round = Vec::new();
    for _round in 0..rounds {
        let requests = scheduler.plan_requests(now);
        asked_each_round.push(requests.iter().map(|(_peer, asked)| asked.len()).sum());
        for (peer, asked) in requests {
            for _block in asked {
                give_oldest(scheduler, peer, block_bytes, now);
            }
        }
        while scheduler.take_deliverable().is_some() {}
    }
    asked_each_round
}

#[test]
fn passing_small_blocks_are_asked_many_at_a_time_once_some_came() {
    let now = Instant::now();
    let mut scheduler = scheduler_of(10_000, now);

    let asked = blocks_asked_each_round(&mut scheduler, 4, FIRST_BLOCKS_BYTES, now);

    assert_eq!(asked, [160, 1_280, 1_280, 1_280]);
}

/// A peer that sends copies nobody found good yet does not change what the others are asked.
#[test]
fn breaking_small_copies_not_checked_yet_change_nothing() {
    let now = Instant::now();
    let mut scheduler = scheduler_of(10_000, now);
    for _copy in 0..1_000 {
        scheduler.note_delivered_bytes(FIRST_BLOCKS_BYTES);
    }

    let requests = scheduler.plan_requests(now);

    let asked: Vec<usize> = requests.iter().map(|(_peer, asked)| asked.len()).collect();
    assert_eq!(asked, [PER_PEER_BLOCKS; 10]);
}

#[test]
fn neutral_blocks_of_today_are_asked_sixteen_at_a_time() {
    let now = Instant::now();
    let mut scheduler = scheduler_of(10_000, now);

    let asked = blocks_asked_each_round(&mut scheduler, 4, BLOCK_BYTES_OF_TODAY, now);

    assert_eq!(asked, [160; 4]);
}

/// A peer that leaves with many small blocks asked of it gives them all back, those past the window
/// of larger blocks included.
#[test]
fn inverse_the_blocks_of_a_peer_that_left_are_asked_of_the_others() {
    let now = Instant::now();
    let mut scheduler = scheduler_of(4_000, now);
    let _asked = blocks_asked_each_round(&mut scheduler, 1, FIRST_BLOCKS_BYTES, now);
    let first_requests = scheduler.plan_requests(now);
    let (leaving, owed) = first_requests.last().unwrap().clone();
    assert_eq!(owed.len(), 128);
    // The blocks grow before it leaves: the window of large blocks ends before those it owes.
    let (first_peer, _first_blocks) = &first_requests[0];
    give_oldest(&mut scheduler, *first_peer, BLOCK_BYTES_OF_TODAY, now);
    // Every block before the window's end is asked: the search for the next one starts past them.
    assert_eq!(scheduler.plan_requests(now), []);

    scheduler.remove_peer(leaving);
    let mut asked_again = HashSet::new();
    for _round in 0..20 {
        for (_peer, asked) in scheduler.plan_requests(now) {
            asked_again.extend(asked);
        }
        for peer in scheduler.working_peers() {
            while scheduler.oldest_in_flight(peer).is_some() {
                give_oldest(&mut scheduler, peer, BLOCK_BYTES_OF_TODAY, now);
            }
        }
    }

    assert!(
        owed.iter()
            .all(|block_hash| asked_again.contains(block_hash))
    );
}

/// The blocks asked and not handed over stay within the window, however small they are.
#[test]
fn derived_the_window_of_small_blocks_has_an_end() {
    let now = Instant::now();
    let mut scheduler = scheduler_of(20_000, now);
    let _asked = blocks_asked_each_round(&mut scheduler, 1, FIRST_BLOCKS_BYTES, now);
    let handed_over = scheduler.next_delivery_position();
    let silent = PeerId::for_tests(0);

    // One peer keeps the first block; the others answer for as long as they are asked.
    let mut furthest = 0;
    for _round in 0..100 {
        for (peer, asked) in scheduler.plan_requests(now) {
            for block_hash in asked {
                furthest = furthest.max(scheduler.position_of(&block_hash).unwrap());
                if peer != silent {
                    give_oldest(&mut scheduler, peer, FIRST_BLOCKS_BYTES, now);
                }
            }
        }
    }

    assert_eq!(scheduler.next_delivery_position(), handed_over);
    assert_eq!(
        furthest,
        handed_over + MOST_WINDOW_GROWTH * WINDOW_BLOCKS - 1
    );
}
