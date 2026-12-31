//! How far ahead blocks are asked while the validation has its next one: by their bytes, not by their count.

use crate::clock::Instant;

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::{BlockScheduler, MOST_BYTES_AHEAD};
use crate::peer_pool::PeerId;

const WINDOW_BLOCKS: usize = 1_024;
const LARGE_BLOCK_BYTES: usize = 2 * 1024 * 1024;
/// The large blocks that make the most bytes ahead.
const LARGE_BLOCKS_AHEAD: usize = MOST_BYTES_AHEAD / LARGE_BLOCK_BYTES;

/// A download of large blocks, longer than its window, from one peer with room for all of them.
struct LargeDownload {
    scheduler: BlockScheduler<'static>,
    peer: PeerId,
    now: Instant,
}

impl LargeDownload {
    fn of_blocks(block_bytes: usize) -> LargeDownload {
        let block_hashes = (0..4 * WINDOW_BLOCKS)
            .map(|index| {
                let mut bytes = [0_u8; 32];
                bytes[..8].copy_from_slice(&index.to_le_bytes());
                BlockHash::from_hash(Hash256::from_bytes(bytes))
            })
            .collect();
        let now = Instant::now();
        let peer = PeerId::for_tests(1);
        let mut scheduler = BlockScheduler::new(block_hashes, WINDOW_BLOCKS, 8 * WINDOW_BLOCKS);
        scheduler.note_delivered_bytes(block_bytes);
        scheduler.note_good_bytes(block_bytes);
        scheduler.add_peer(peer, now);
        LargeDownload {
            scheduler,
            peer,
            now,
        }
    }

    /// Asks the peer for what the rules let it be asked; how many blocks.
    fn ask(&mut self) -> usize {
        let requests = self.scheduler.plan_requests(self.now);
        requests
            .into_iter()
            .map(|(_peer, block_hashes)| block_hashes.len())
            .sum()
    }

    /// The peer sends its next `count` blocks.
    fn receive(&mut self, count: usize) {
        for _ in 0..count {
            let position = self.scheduler.oldest_in_flight(self.peer).unwrap();
            let block_hash = self.scheduler.hash_at(position).unwrap();
            self.scheduler.receive(self.peer, &block_hash, self.now);
        }
    }

    /// The validation takes `count` blocks.
    fn hand_over(&mut self, count: usize) {
        for _ in 0..count {
            self.scheduler.take_deliverable().unwrap();
        }
    }
}

/// The whole window came while the validation was busy: nothing more is asked until less than the most waits.
#[test]
fn passing_no_block_is_asked_while_enough_wait_for_the_validation() {
    let mut download = LargeDownload::of_blocks(LARGE_BLOCK_BYTES);
    assert_eq!(download.ask(), WINDOW_BLOCKS);
    download.receive(WINDOW_BLOCKS);

    download.hand_over(WINDOW_BLOCKS - LARGE_BLOCKS_AHEAD);
    assert_eq!(download.ask(), 0);
}

#[test]
fn inverse_the_blocks_taken_make_room_for_as_many() {
    let mut download = LargeDownload::of_blocks(LARGE_BLOCK_BYTES);
    download.ask();
    download.receive(WINDOW_BLOCKS);
    download.hand_over(WINDOW_BLOCKS - LARGE_BLOCKS_AHEAD);

    download.hand_over(10);
    assert_eq!(download.ask(), 10);
}

/// The next block is late: the other peers are not left idle behind it, and fill the window.
#[test]
fn breaking_a_missing_block_does_not_stop_the_others() {
    let mut download = LargeDownload::of_blocks(LARGE_BLOCK_BYTES);
    download.ask();
    download.receive(WINDOW_BLOCKS);
    download.hand_over(WINDOW_BLOCKS);

    assert_eq!(download.ask(), WINDOW_BLOCKS);
}

#[test]
fn neutral_small_blocks_are_asked_to_the_end_of_the_window() {
    let mut download = LargeDownload::of_blocks(MOST_BYTES_AHEAD / WINDOW_BLOCKS);
    download.ask();
    download.receive(WINDOW_BLOCKS);

    download.hand_over(100);
    assert_eq!(download.ask(), 100);
}

/// Larger than all that may wait: one is still asked.
#[test]
fn derived_a_size_larger_than_the_most_never_stops_the_download() {
    let mut download = LargeDownload::of_blocks(2 * MOST_BYTES_AHEAD);
    download.ask();
    download.receive(WINDOW_BLOCKS);

    download.hand_over(WINDOW_BLOCKS - 1);
    assert_eq!(download.ask(), 0);
    download.hand_over(1);
    assert_eq!(download.ask(), WINDOW_BLOCKS);
}
