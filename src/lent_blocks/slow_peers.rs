//! How many peers a historical block that holds the others back is asked of at once.

use std::collections::HashSet;
use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

use super::{HistoryPriority, LentBlocks, PeerLoad};
use crate::clock::Instant;
use crate::peer_pool::PeerId;

const MOST_PEERS_ASKED: usize = 3;
const SILENT_PEERS: u64 = 8;
const PER_PEER_BLOCKS: usize = 16;
/// Under the block timeout: no peer is late enough to be left.
const WATCHED_SECONDS: u64 = 500;

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

fn block(nonce: u32) -> (BlockHash, Vec<u8>) {
    let header = BlockHeader {
        version: 4,
        previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
        merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce,
    };
    let mut payload = header.encode();
    payload.push(0);
    (header.block_hash(), payload)
}

/// One block nobody gives, under others delivered: however long it lasts, three peers owe it at
/// most, the others being free for the blocks after it.
#[test]
fn derived_a_historical_block_is_asked_of_three_peers_at_most() {
    let start = Instant::now();
    let loan = LentBlocks::new();
    let (missing, _payload) = block(1);
    let (above, above_payload) = block(2);
    loan.want(1, missing);
    assert_eq!(loan.lend_to(peer(1), 1, start), vec![missing]);
    loan.want(2, above);
    assert_eq!(loan.lend_to(peer(9), 1, start), vec![above]);
    let _delivery = loan.deliver(peer(9), above_payload);
    let peers: Vec<PeerLoad> = (1..=SILENT_PEERS)
        .map(|number| PeerLoad {
            peer: peer(number),
            active_in_flight: 0,
        })
        .collect();

    let mut asked = vec![peer(1)];
    for second in 1..WATCHED_SECONDS {
        let now = start + Duration::from_secs(second);
        let requests = loan.lend_ahead(&peers, HistoryPriority::ActiveFirst, PER_PEER_BLOCKS, now);
        for request in requests {
            assert_eq!(request.block_hashes, vec![missing]);
            asked.push(request.peer);
        }
    }

    let owing = (1..=SILENT_PEERS).filter(|number| loan.lent_count_of(peer(*number)) > 0);
    assert_eq!(owing.count(), asked.len());
    assert!(asked.len() <= MOST_PEERS_ASKED, "asked of {asked:?}");
}

/// A historical block that every peer said it lacks waits for a new peer: that does not keep a
/// lower one, held back by a silent peer, from another that has it.
#[test]
fn breaking_a_block_every_peer_lacks_does_not_keep_the_one_held_back_from_others() {
    let start = Instant::now();
    let loan = LentBlocks::new();
    let blocks: Vec<(BlockHash, Vec<u8>)> = (0..=3).map(block).collect();
    let idle_peer = |number: u64| PeerLoad {
        peer: peer(number),
        active_in_flight: 0,
    };
    let peers = [idle_peer(1), idle_peer(2)];
    loan.want(1, blocks[1].0);
    assert_eq!(loan.lend_to(peer(1), 1, start), vec![blocks[1].0]);
    loan.want(2, blocks[2].0);
    assert_eq!(loan.lend_to(peer(2), 1, start), vec![blocks[2].0]);
    let _delivery = loan.deliver(peer(2), blocks[2].1.clone());
    loan.want(3, blocks[3].0);
    for number in [1, 2] {
        assert_eq!(loan.lend_to(peer(number), 1, start), vec![blocks[3].0]);
        assert_eq!(loan.not_found(peer(number), &[blocks[3].0]), 1);
    }

    let mut asked_of_peer_2 = Vec::new();
    for second in 1..100 {
        let now = start + Duration::from_secs(second);
        for request in loan.lend_ahead(&peers, HistoryPriority::ActiveFirst, 16, now) {
            asked_of_peer_2.extend(request.block_hashes);
        }
    }

    assert_eq!(asked_of_peer_2, vec![blocks[1].0]);
}

/// The history's lowest block, asked of a peer that gives nothing, while another peer still has
/// blocks above it to give.
#[test]
fn breaking_the_lowest_block_is_asked_again_while_blocks_above_it_remain() {
    const WANTED_BLOCKS: u32 = 900;
    const ENOUGH_SECONDS: u64 = 60;
    let start = Instant::now();
    let loan = LentBlocks::new();
    let (lowest, _payload) = block(1);
    loan.want(1, lowest);
    assert_eq!(loan.lend_to(peer(1), 1, start), vec![lowest]);
    for height in 2..=WANTED_BLOCKS {
        loan.want(height, block(height).0);
    }
    let peers: Vec<PeerLoad> = [1, 2]
        .map(|number| PeerLoad {
            peer: peer(number),
            active_in_flight: 0,
        })
        .to_vec();
    let mut owed_by_2: Vec<BlockHash> = Vec::new();
    let mut asked_again_after = None;
    for second in 1..=ENOUGH_SECONDS {
        let now = start + Duration::from_secs(second);
        let mut requests = loan.lend_ahead(&peers, HistoryPriority::ActiveFirst, 16, now);
        requests.extend(loan.lend_round(&peers, 16, now));
        for request in requests {
            if request.peer == peer(2) {
                owed_by_2.extend(request.block_hashes);
            }
        }
        if owed_by_2.contains(&lowest) {
            asked_again_after = Some(second);
            break;
        }
        let given = owed_by_2.remove(0);
        let height = (1..=WANTED_BLOCKS).find(|height| block(*height).0 == given);
        let _delivery = loan.deliver(peer(2), block(height.unwrap()).1);
    }

    assert!(asked_again_after.is_some(), "never in {ENOUGH_SECONDS} s");
}

/// Three peers of the history, each of which gives everything but one block, which it never answers
/// for: each is late with that one, and the two others gave it.
#[test]
fn breaking_peers_that_each_ignore_one_block_do_not_stop_the_history() {
    const WANTED_BLOCKS: u32 = 400;
    const WATCHED_LOOKS: u32 = 3_000;
    const LOOK_EVERY: Duration = Duration::from_millis(100);
    let start = Instant::now();
    let loan = LentBlocks::new();
    let blocks: Vec<(BlockHash, Vec<u8>)> = (0..=WANTED_BLOCKS).map(block).collect();
    for height in 1..=WANTED_BLOCKS {
        loan.want(height, blocks[usize::try_from(height).unwrap()].0);
    }
    let peers: Vec<PeerLoad> = [1, 2, 3]
        .map(|number| PeerLoad {
            peer: peer(number),
            active_in_flight: 0,
        })
        .to_vec();
    let mut ignored_by: Vec<(PeerId, Option<BlockHash>)> =
        peers.iter().map(|load| (load.peer, None)).collect();
    let mut next_height = 1;
    let mut last_taken_at = Duration::ZERO;
    let mut asked_twice = 0_u32;
    let mut asked = HashSet::new();
    for look in 1..=WATCHED_LOOKS {
        let now = start + LOOK_EVERY * look;
        let mut requests = loan.lend_ahead(&peers, HistoryPriority::ActiveFirst, 16, now);
        requests.extend(loan.lend_round(&peers, 16, now));
        for request in requests {
            for block_hash in request.block_hashes {
                asked_twice += u32::from(!asked.insert(block_hash));
                let ignored = &mut ignored_by
                    .iter_mut()
                    .find(|(ignoring, _)| *ignoring == request.peer)
                    .unwrap()
                    .1;
                if ignored.is_none() {
                    *ignored = Some(block_hash);
                    continue;
                }
                let payload = blocks.iter().find(|(hash, _)| *hash == block_hash);
                let _delivery = loan.deliver(request.peer, payload.unwrap().1.clone());
            }
        }
        while loan.take_delivered(next_height, Duration::ZERO).is_some() {
            next_height += 1;
            last_taken_at = LOOK_EVERY * look;
        }
    }

    println!(
        "{} of {WANTED_BLOCKS} blocks taken, the last after {last_taken_at:?}, {asked_twice} asked twice",
        next_height - 1
    );
    assert_eq!(next_height - 1, WANTED_BLOCKS);
}
