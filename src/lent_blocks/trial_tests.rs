//! What a peer that has given no block yet is lent, and how long the borrower waits.

use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

use super::{Delivery, LentBlocks, PeerLoad};
use crate::clock::Instant;
use crate::peer_pool::PeerId;

const PER_PEER_BLOCKS: usize = 16;
const WANTED_BLOCKS: u32 = 40;
/// Large enough for one block to take one place.
const LARGE_BLOCK_BYTES: usize = 200_000;
const SMALL_BLOCK_BYTES: usize = 300;

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

/// The block at `height`, its hash and a `block` message of `size_bytes` that starts as it does.
fn block(height: u32, size_bytes: usize) -> (BlockHash, Vec<u8>) {
    let header = BlockHeader {
        version: 4,
        previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
        merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce: height,
    };
    let mut payload = header.encode();
    payload.resize(size_bytes, 0);
    (header.block_hash(), payload)
}

/// A loan that wants blocks of `size_bytes`, some of that size already come, from a peer that left since.
fn loan_of_blocks(size_bytes: usize) -> LentBlocks {
    let loan = LentBlocks::new();
    let (first_hash, first_payload) = block(0, size_bytes);
    loan.want(0, first_hash);
    assert_eq!(loan.lend_to(peer(99), 1, Instant::now()), [first_hash]);
    assert_eq!(loan.deliver(peer(99), first_payload), Delivery::Taken);
    loan.note_good_copy(size_bytes);
    for height in 1..=WANTED_BLOCKS {
        loan.want(height, block(height, size_bytes).0);
    }
    loan
}

/// How many blocks each of `numbers` is asked for in one round.
fn asked_in_a_round(loan: &LentBlocks, numbers: &[u64]) -> Vec<usize> {
    let peers: Vec<PeerLoad> = numbers
        .iter()
        .map(|number| PeerLoad {
            peer: peer(*number),
            active_in_flight: 0,
        })
        .collect();
    let requests = loan.lend_round(&peers, PER_PEER_BLOCKS, Instant::now());
    let count_of = |load: &PeerLoad| {
        let of_the_peer = requests.iter().filter(|request| request.peer == load.peer);
        of_the_peer.map(|request| request.block_hashes.len()).sum()
    };
    peers.iter().map(count_of).collect()
}

#[test]
fn passing_a_peer_on_trial_has_its_whole_budget_once_it_gave_a_block() {
    let loan = loan_of_blocks(LARGE_BLOCK_BYTES);
    loan.put_on_trial(peer(1));

    assert_eq!(asked_in_a_round(&loan, &[1]), [1]);
    assert_eq!(asked_in_a_round(&loan, &[1]), [0]);
    let (_, payload) = block(1, LARGE_BLOCK_BYTES);
    assert_eq!(loan.deliver(peer(1), payload), Delivery::Taken);

    assert_eq!(asked_in_a_round(&loan, &[1]), [PER_PEER_BLOCKS]);
}

/// A caller that gives nothing keeps one block, not sixteen; so does one that sends a block nobody asked.
#[test]
fn breaking_a_silent_peer_never_holds_more_than_one_block() {
    let loan = loan_of_blocks(LARGE_BLOCK_BYTES);
    loan.put_on_trial(peer(1));

    for _ in 0..5 {
        asked_in_a_round(&loan, &[1, 2]);
        let (_, never_asked) = block(1_000, LARGE_BLOCK_BYTES);
        let answer = loan.deliver(peer(1), never_asked.clone());
        assert_eq!(answer, Delivery::NotLent(never_asked));
    }

    assert_eq!(loan.lent_count_of(peer(1)), 1);
    assert_eq!(loan.lent_count_of(peer(2)), PER_PEER_BLOCKS);
}

/// Small blocks come sixty-four to a place: one on trial is lent one all the same.
#[test]
fn breaking_small_blocks_are_lent_one_at_a_time_on_trial_too() {
    let loan = loan_of_blocks(SMALL_BLOCK_BYTES);
    loan.put_on_trial(peer(1));

    let asked = asked_in_a_round(&loan, &[1, 2]);

    assert_eq!(asked[0], 1);
    assert!(asked[1] > PER_PEER_BLOCKS, "{asked:?}");
}

#[test]
fn neutral_a_peer_never_put_on_trial_has_its_whole_budget_at_once() {
    let loan = loan_of_blocks(LARGE_BLOCK_BYTES);
    loan.put_on_trial(peer(1));

    assert_eq!(asked_in_a_round(&loan, &[2]), [PER_PEER_BLOCKS]);
}

/// What it held goes to the others, and it starts again as any other.
#[test]
fn inverse_a_peer_that_left_on_trial_leaves_nothing_behind() {
    let loan = loan_of_blocks(LARGE_BLOCK_BYTES);
    loan.put_on_trial(peer(1));
    assert_eq!(asked_in_a_round(&loan, &[1]), [1]);

    loan.release_peer(peer(1));

    assert_eq!(loan.lent_count_of(peer(1)), 0);
    assert_eq!(asked_in_a_round(&loan, &[1]), [PER_PEER_BLOCKS]);
}

/// A peer that takes twenty seconds for a block holds two: one on its way and the next one asked. Another
/// peer holds all its own.
#[test]
fn passing_a_slow_peer_holds_fewer_blocks_than_a_fast_one() {
    let loan = loan_of_blocks(LARGE_BLOCK_BYTES);
    let twenty_seconds_ago = Instant::now().checked_sub(Duration::from_secs(20)).unwrap();
    let (asked_long_ago, payload) = block(1, LARGE_BLOCK_BYTES);
    assert_eq!(
        loan.lend_to(peer(1), 1, twenty_seconds_ago),
        [asked_long_ago]
    );
    assert_eq!(loan.deliver(peer(1), payload), Delivery::Taken);

    let asked = asked_in_a_round(&loan, &[1, 2]);

    assert_eq!(asked, [2, PER_PEER_BLOCKS]);
}

/// Waiting for a block that does not come counts, taking one that is there does not.
#[test]
fn derived_only_the_time_spent_waiting_for_a_block_is_counted() {
    const WAIT: Duration = Duration::from_millis(50);
    let loan = loan_of_blocks(LARGE_BLOCK_BYTES);

    assert!(loan.take_delivered(0, WAIT).is_some());
    let after_a_block_there = loan.borrower_waited();
    assert!(loan.take_delivered(1, WAIT).is_none());

    assert_eq!(after_a_block_there, Duration::ZERO);
    assert!(loan.borrower_waited() >= WAIT);
}
