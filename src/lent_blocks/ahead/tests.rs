//! The historical blocks delivered ahead of their turn, in memory then on disk: the thread that
//! writes them, a disk that refuses or damages them, and what the peers are asked for meanwhile.

use std::path::PathBuf;
use std::time::Duration;
use std::{fs, thread};

use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

use super::{
    AHEAD_DISK_BYTES, AHEAD_MEMORY_BYTES, AheadWriter, DELIVERED_MEMORY_BYTES, SharedSpill, Written,
};
use crate::block_download::DownloadError;
use crate::block_spill::{BlockSpill, SPILL_MEMORY_BUDGET_BYTES};
use crate::chainstate_share::{ChainstateShare, ChainstatesPhase};
use crate::clock::Instant;
use crate::coins_cache::CoinsCacheBudget;
use crate::lent_blocks::{DELIVERED_BUDGET_BYTES, Delivery, LentBlocks, PeerLoad};
use crate::misbehaviour::DropCause;
use crate::peer_pool::PeerId;

/// The blocks in flight from one peer.
const PER_PEER_BLOCKS: usize = 16;
const NO_WAIT: Duration = Duration::ZERO;
/// How long a test waits for the writing thread before it judges it stuck.
const WRITER_PATIENCE: Duration = Duration::from_secs(30);
/// Bytes of the small blocks of the tests.
const SMALL_BLOCK_BYTES: usize = 1_000;
/// Bytes of the large ones: sixty-four of them fill the budget of the way to the tip.
const LARGE_BLOCK_BYTES: usize = DELIVERED_BUDGET_BYTES / 64;

/// A directory of its own for one test, emptied first and removed at the end.
struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(name: &str) -> TestDirectory {
        let path = crate::test_folders::own_folder()
            .join(format!("node-blocks-ahead-{}-{name}", std::process::id()));
        // A directory left by an earlier run of the same process number, if any.
        let _was_left = fs::remove_dir_all(&path).is_ok();
        fs::create_dir_all(&path).unwrap();
        TestDirectory(path)
    }

    /// A spill in it, the blocks past `memory_budget_bytes` written there.
    fn spill(&self, memory_budget_bytes: usize) -> BlockSpill {
        BlockSpill::in_directory(&self.0)
            .unwrap()
            .with_memory_budget_bytes(memory_budget_bytes)
    }

    fn files(&self) -> Vec<PathBuf> {
        let entries = fs::read_dir(&self.0).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0).is_ok();
    }
}

/// The loan of a node whose active chainstate caught up with its peers.
fn loan_at_the_tip() -> LentBlocks {
    let loan = LentBlocks::new();
    loan.note_active_caught_up();
    loan
}

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

/// The block of `height` in the tests, a message of `size_bytes`.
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
    payload.resize(size_bytes, 0x51);
    (header.block_hash(), payload)
}

/// A loan that wants the blocks 1 to `wanted_count`, the first in flight from peer 1, which keeps
/// it, and the `delivered_count` after it delivered by peer 2.
fn loan_behind_a_hole(
    wanted_count: u32,
    delivered_count: u32,
    size_bytes: usize,
    loan: &LentBlocks,
) {
    let start = Instant::now();
    for height in 1..=wanted_count {
        loan.want(height, block(height, size_bytes).0);
    }
    assert_eq!(
        loan.lend_to(peer(1), 1, start),
        vec![block(1, size_bytes).0]
    );
    // Asked for all at once, before the first one fills any budget.
    let asked = loan.lend_to(peer(2), usize::try_from(delivered_count).unwrap(), start);
    assert_eq!(asked.len(), usize::try_from(delivered_count).unwrap());
    for height in 2..=delivered_count + 1 {
        let delivery = loan.deliver(peer(2), block(height, size_bytes).1);
        assert_eq!(delivery, Delivery::Taken);
    }
}

/// Waits until the blocks of `loan` in memory take at most `memory_bytes`.
fn wait_for_memory(loan: &LentBlocks, memory_bytes: usize) {
    let start = Instant::now();
    while loan.outstanding().delivered_bytes > memory_bytes {
        assert!(
            start.elapsed() < WRITER_PATIENCE,
            "the blocks stay in memory"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn idle_peers(numbers: std::ops::RangeInclusive<u64>) -> Vec<PeerLoad> {
    let mut loads = Vec::new();
    for number in numbers {
        loads.push(PeerLoad {
            peer: peer(number),
            active_in_flight: 0,
        });
    }
    loads
}

/// The blocks past the budget go to disk, the highest first, and every block comes back at its turn
/// with its bytes and its sender.
#[test]
fn passing_blocks_past_the_budget_wait_on_disk_and_come_back_at_their_turn() {
    const DELIVERED_COUNT: u32 = 6;
    const BLOCKS_IN_MEMORY: usize = 2;
    let directory = TestDirectory::new("passing");
    let loan = loan_at_the_tip();
    let memory_bytes = BLOCKS_IN_MEMORY * SMALL_BLOCK_BYTES;
    let writer = AheadWriter::start(&loan, directory.spill(memory_bytes));

    loan_behind_a_hole(7, DELIVERED_COUNT, SMALL_BLOCK_BYTES, &loan);
    wait_for_memory(&loan, memory_bytes);
    let outstanding = loan.outstanding();
    let files_while_waiting = directory.files().len();
    let _first = loan.deliver(peer(1), block(1, SMALL_BLOCK_BYTES).1);

    assert_eq!(outstanding.delivered_count, 6);
    assert_eq!(files_while_waiting, 1);
    for height in 1..=7 {
        let delivered = loan.take_delivered(height, NO_WAIT).unwrap();
        let (block_hash, payload) = block(height, SMALL_BLOCK_BYTES);
        let sender = if height == 1 { peer(1) } else { peer(2) };
        assert_eq!(
            (delivered.block_hash, delivered.payload, delivered.peer),
            (block_hash, payload, sender)
        );
    }
    drop(writer);
}

/// How many blocks a round asks of each of four peers, behind a missing block that peer 1 keeps,
/// once the blocks delivered above it fill the budget, `settle` waited for.
fn asked_behind_a_full_budget(loan: &LentBlocks, settle: impl Fn(&LentBlocks)) -> Vec<usize> {
    const WANTED_COUNT: u32 = 1_024;
    const DELIVERED_COUNT: u32 = 63;
    loan_behind_a_hole(WANTED_COUNT, DELIVERED_COUNT, LARGE_BLOCK_BYTES, loan);
    settle(loan);
    // Peer 2 gave the blocks above: on a busy machine it passes for a slow one, which gets fewer.
    let mut peers = idle_peers(1..=1);
    peers.extend(idle_peers(3..=5));
    let mut counts = Vec::new();
    for request in loan.lend_round(&peers, PER_PEER_BLOCKS, Instant::now()) {
        counts.push(request.block_hashes.len());
    }
    counts
}

/// Behind one missing block, with the whole budget of the way to the tip
/// delivered above it, every peer still keeps its sixteen blocks on their way.
#[test]
fn derived_every_peer_keeps_its_blocks_on_their_way_behind_a_missing_one() {
    let directory = TestDirectory::new("in-flight");
    let memory_bytes = 16 * LARGE_BLOCK_BYTES;
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(memory_bytes));

    let asked = asked_behind_a_full_budget(&loan, |loan| wait_for_memory(loan, memory_bytes));

    // Peer 1 still owes the missing block.
    assert_eq!(asked, vec![15, 16, 16, 16]);
    drop(writer);
}

/// On the way to the tip, the history stays within its memory, as before it had a disk: the line
/// and the disk are the active chainstate's. At the tip, it goes far ahead.
#[test]
fn neutral_on_the_way_to_the_tip_the_history_stays_within_its_memory() {
    let directory = TestDirectory::new("on-the-way");
    let memory_bytes = 16 * LARGE_BLOCK_BYTES;
    let loan = LentBlocks::new();
    let writer = AheadWriter::start(&loan, directory.spill(memory_bytes));

    let asked_on_the_way = asked_behind_a_full_budget(&loan, |_loan| {});
    let files_on_the_way = directory.files();
    loan.note_active_caught_up();
    wait_for_memory(&loan, memory_bytes);
    let requests_at_the_tip = loan.lend_round(&idle_peers(1..=4), PER_PEER_BLOCKS, Instant::now());

    assert_eq!(asked_on_the_way, Vec::<usize>::new());
    assert_eq!(files_on_the_way, Vec::<PathBuf>::new());
    assert_eq!(requests_at_the_tip.len(), 4);
    drop(writer);
}

/// The follower tells the share that the tip is reached, and the share its loan: the history goes
/// to disk from then on.
#[test]
fn derived_the_chainstates_share_opens_the_disk_to_the_history_at_the_tip() {
    let directory = TestDirectory::new("share");
    let (active, background) = ChainstateShare::pair(
        CoinsCacheBudget::of_bytes(1 << 30),
        ChainstatesPhase::ActiveInInitialDownload,
    );
    let loan = background.loan();
    let writer = AheadWriter::start(&loan, directory.spill(0));
    loan_behind_a_hole(2, 1, SMALL_BLOCK_BYTES, &loan);
    let memory_on_the_way = loan.outstanding().delivered_bytes;

    active.note_active_caught_up();
    wait_for_memory(&loan, 0);

    assert_eq!(memory_on_the_way, SMALL_BLOCK_BYTES);
    assert_eq!(directory.files().len(), 1);
    drop(writer);
}

/// Without a disk to write to, the memory stays bounded: nothing more is asked for behind the
/// missing block.
#[test]
fn neutral_without_a_spill_the_memory_still_bounds_what_is_asked_for() {
    let loan = loan_at_the_tip();

    let asked = asked_behind_a_full_budget(&loan, |_loan| {});

    assert_eq!(asked, Vec::<usize>::new());
}

/// A hundred peers, inbound ones included, are asked for no more than the memory could hold were
/// the disk to stop: the blocks in memory and those in flight count together.
#[test]
fn breaking_a_hundred_peers_are_asked_for_no_more_than_the_memory_would_hold() {
    let directory = TestDirectory::new("many-peers");
    let memory_bytes = 16 * LARGE_BLOCK_BYTES;
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(memory_bytes));
    loan_behind_a_hole(1_024, 63, LARGE_BLOCK_BYTES, &loan);
    wait_for_memory(&loan, memory_bytes);

    let mut asked_count = 0;
    for request in loan.lend_round(&idle_peers(1..=100), PER_PEER_BLOCKS, Instant::now()) {
        asked_count += request.block_hashes.len();
    }

    // Sixteen in memory, and the missing one already on its way.
    assert_eq!(asked_count, AHEAD_MEMORY_BYTES / LARGE_BLOCK_BYTES - 17);
    drop(writer);
}

/// The first round of a download, with nothing delivered yet, is bounded too: only the lowest block
/// awaited is asked for past the budget.
#[test]
fn breaking_the_first_round_asks_for_no_more_than_the_memory_would_hold() {
    let directory = TestDirectory::new("first-round");
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(0));
    for height in 1..=1_024 {
        loan.want(height, block(height, SMALL_BLOCK_BYTES).0);
    }

    let mut asked_count = 0;
    for request in loan.lend_round(&idle_peers(1..=100), PER_PEER_BLOCKS, Instant::now()) {
        asked_count += request.block_hashes.len();
    }

    // Before any block, each counts for a mebibyte.
    assert_eq!(asked_count, AHEAD_MEMORY_BYTES / (1024 * 1024));
    drop(writer);
}

/// Tiny false copies do not make the blocks in flight count for less than the good ones were: the
/// other peers are asked for no more than before.
#[test]
fn breaking_tiny_copies_do_not_make_room_for_more_blocks_in_flight() {
    const TINY_COPY_BYTES: usize = 80;
    let loan = loan_at_the_tip();
    loan.note_good_copy(LARGE_BLOCK_BYTES);
    loan_behind_a_hole(1_024, 40, TINY_COPY_BYTES, &loan);

    let mut asked_count = 0;
    for request in loan.lend_round(&idle_peers(1..=100), PER_PEER_BLOCKS, Instant::now()) {
        asked_count += request.block_hashes.len();
    }

    // In memory alone, the budget holds sixty-four large blocks: the missing one is on its way, and
    // the tiny copies take a few kilobytes.
    assert_eq!(asked_count, 62);
}

/// The blocks of a bad sender, all under the one an honest peer gave, are asked for again within
/// the memory: being holes does not make them pass the budget together.
#[test]
fn breaking_the_holes_a_bad_sender_leaves_are_asked_for_within_the_memory() {
    const COPIES_OF_THE_BAD_PEER: u32 = 1_000;
    const COPIES_A_ROUND: u32 = 250;
    const TINY_COPY_BYTES: usize = 80;
    let directory = TestDirectory::new("holes");
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(0));
    loan_behind_a_hole(1_024, COPIES_A_ROUND, TINY_COPY_BYTES, &loan);
    for height in COPIES_A_ROUND + 2..=COPIES_OF_THE_BAD_PEER + 1 {
        let (block_hash, tiny_copy) = block(height, TINY_COPY_BYTES);
        assert_eq!(loan.lend_to(peer(2), 1, Instant::now()), vec![block_hash]);
        let _tiny = loan.deliver(peer(2), tiny_copy);
    }
    let above = block(COPIES_OF_THE_BAD_PEER + 2, LARGE_BLOCK_BYTES);
    assert_eq!(loan.lend_to(peer(3), 1, Instant::now()), vec![above.0]);
    let _honest = loan.deliver(peer(3), above.1);
    wait_for_memory(&loan, 0);

    let bad_copy = loan.take_delivered(2, NO_WAIT).unwrap();
    loan.refuse_copy(bad_copy, DropCause::Download(DownloadError::HeightOverflow));
    let mut asked_count = 0;
    for request in loan.lend_round(&idle_peers(1..=100), PER_PEER_BLOCKS, Instant::now()) {
        asked_count += request.block_hashes.len();
    }

    // The missing block is still on its way.
    assert_eq!(asked_count, AHEAD_MEMORY_BYTES / LARGE_BLOCK_BYTES - 1);
    drop(writer);
}

/// Silent peers that hold the whole budget, with nothing delivered, do not hold the history until
/// they are left: past the wait, their blocks are asked of an honest peer.
#[test]
fn breaking_silent_peers_that_hold_the_whole_budget_do_not_hold_the_history() {
    const SILENT_PEERS: u64 = 4;
    let loan = LentBlocks::new();
    for height in 1..=200 {
        loan.want(height, block(height, SMALL_BLOCK_BYTES).0);
    }
    // A first block, taken at once, says how long blocks take to come.
    let first = block(1, LARGE_BLOCK_BYTES);
    let start = Instant::now();
    assert_eq!(loan.lend_to(peer(9), 1, start), vec![first.0]);
    let _first = loan.deliver(peer(9), first.1);
    let _taken = loan.take_delivered(1, NO_WAIT).unwrap();
    let silent = loan.lend_round(&idle_peers(1..=SILENT_PEERS), PER_PEER_BLOCKS, start);
    let everyone = idle_peers(1..=SILENT_PEERS + 1);

    let at_first = loan.lend_round(&everyone, PER_PEER_BLOCKS, start);
    let _wait_starts = loan.lend_round(&everyone, PER_PEER_BLOCKS, start + Duration::from_secs(1));
    let past_the_wait = loan.lend_round(&everyone, PER_PEER_BLOCKS, start + Duration::from_secs(4));

    assert_eq!(silent.len(), 4);
    assert_eq!(at_first, Vec::new());
    assert_eq!(past_the_wait.len(), 1);
    assert_eq!(past_the_wait[0].peer, peer(SILENT_PEERS + 1));
    assert_eq!(
        past_the_wait[0].block_hashes[0],
        block(2, LARGE_BLOCK_BYTES).0
    );
}

/// With the budget of the disk full, nothing more is asked for, but the block that holds all the
/// others back: the disk is always freed in the end.
#[test]
fn breaking_a_full_budget_of_disk_asks_only_for_the_block_that_frees_it() {
    let directory = TestDirectory::new("full-disk");
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(0));
    loan_behind_a_hole(40, 1, SMALL_BLOCK_BYTES, &loan);
    wait_for_memory(&loan, 0);
    loan.book().disk_bytes = AHEAD_DISK_BYTES;
    let missing = block(1, SMALL_BLOCK_BYTES).0;

    let asked_while_it_comes = loan.lend_to(peer(3), PER_PEER_BLOCKS, Instant::now());
    let _not_found = loan.not_found(peer(1), &[missing]);
    let asked_once_it_is_missing = loan.lend_to(peer(3), PER_PEER_BLOCKS, Instant::now());

    assert_eq!(asked_while_it_comes, Vec::new());
    assert_eq!(asked_once_it_is_missing, vec![missing]);
    drop(writer);
}

/// The first bad copy of a peer drops all its others, in memory and on disk, and their blocks are
/// asked of the other peers at once, never one refusal after the other.
#[test]
fn breaking_the_first_bad_copy_of_a_peer_drops_all_the_others_it_sent() {
    const DELIVERED_COUNT: u32 = 6;
    let directory = TestDirectory::new("bad-peer");
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(2 * SMALL_BLOCK_BYTES));
    loan_behind_a_hole(7, DELIVERED_COUNT, SMALL_BLOCK_BYTES, &loan);
    wait_for_memory(&loan, 2 * SMALL_BLOCK_BYTES);

    let bad_copy = loan.take_delivered(2, NO_WAIT).unwrap();
    loan.refuse_copy(bad_copy, DropCause::Download(DownloadError::HeightOverflow));
    let outstanding = loan.outstanding();
    let disk_bytes = loan.book().disk_bytes;
    let files = directory.files();
    let asked_of_the_same = loan.lend_to(peer(2), PER_PEER_BLOCKS, Instant::now());
    let asked_elsewhere = loan.lend_to(peer(3), PER_PEER_BLOCKS, Instant::now());

    assert_eq!(
        (outstanding.delivered_count, outstanding.delivered_bytes),
        (0, 0)
    );
    assert_eq!((disk_bytes, files), (0, Vec::new()));
    assert_eq!(asked_of_the_same, Vec::new());
    let blocks_of_the_peer: Vec<BlockHash> = (2..=DELIVERED_COUNT + 1)
        .map(|height| block(height, SMALL_BLOCK_BYTES).0)
        .collect();
    assert_eq!(asked_elsewhere, blocks_of_the_peer);
    assert_eq!(loan.take_bad_senders().len(), 1);
    drop(writer);
}

/// Under the budget, nothing is written: the disk is left alone.
#[test]
fn neutral_under_the_budget_no_block_goes_to_disk() {
    let directory = TestDirectory::new("neutral");
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(6 * SMALL_BLOCK_BYTES));

    loan_behind_a_hole(7, 6, SMALL_BLOCK_BYTES, &loan);
    // Stopped, the thread has looked at every block delivered.
    loan.stop_writing_ahead();

    assert_eq!(directory.files(), Vec::<PathBuf>::new());
    assert_eq!(loan.outstanding().delivered_bytes, 6 * SMALL_BLOCK_BYTES);
    drop(writer);
}

/// A disk that refuses the blocks costs speed alone: they stay in memory, all handed over, and the
/// budget of bytes bounds what is asked for, as without a spill.
#[test]
fn breaking_a_disk_that_refuses_the_blocks_leaves_them_in_memory_within_the_budget() {
    let directory = TestDirectory::new("refused");
    let loan = loan_at_the_tip();
    let spill = directory.spill(0);
    fs::remove_dir_all(&directory.0).unwrap();
    let writer = AheadWriter::start(&loan, spill);

    let block_bytes = DELIVERED_BUDGET_BYTES / 4;
    loan_behind_a_hole(40, 1, block_bytes, &loan);
    let start = Instant::now();
    while loan.book().takes_more_on_disk() {
        assert!(start.elapsed() < WRITER_PATIENCE, "the refusal is not seen");
        thread::sleep(Duration::from_millis(1));
    }
    let lent = loan.lend_to(peer(3), PER_PEER_BLOCKS, start);
    let _first = loan.deliver(peer(1), block(1, block_bytes).1);

    // One block of a quarter of the budget delivered, one in flight: room for two.
    assert_eq!(lent.len(), 2);
    assert_eq!(
        loan.take_delivered(1, NO_WAIT).unwrap().payload,
        block(1, block_bytes).1
    );
    assert_eq!(
        loan.take_delivered(2, NO_WAIT).unwrap().payload,
        block(2, block_bytes).1
    );
    drop(writer);
}

/// A block the disk damaged is never handed over: it is wanted again, of any peer, its sender not
/// blamed, and nothing more goes to that disk.
#[test]
fn breaking_a_block_that_does_not_read_back_is_asked_again_and_blames_nobody() {
    let directory = TestDirectory::new("damaged");
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(0));
    loan_behind_a_hole(2, 1, SMALL_BLOCK_BYTES, &loan);
    wait_for_memory(&loan, 0);
    for file in directory.files() {
        let mut bytes = fs::read(&file).unwrap();
        bytes[500] ^= 0x01;
        fs::write(&file, &bytes).unwrap();
    }

    let taken = loan.take_delivered(2, NO_WAIT);
    let asked_again = loan.lend_to(peer(2), PER_PEER_BLOCKS, Instant::now());

    assert_eq!(taken, None);
    assert_eq!(asked_again, vec![block(2, SMALL_BLOCK_BYTES).0]);
    assert_eq!(loan.take_bad_senders(), Vec::new());
    assert!(!loan.book().takes_more_on_disk());
    drop(writer);
}

/// A block taken from memory while the thread writes it is handed over at once, and its place on
/// disk let go of.
#[test]
fn breaking_a_block_taken_while_it_is_written_is_not_waited_for_on_disk() {
    let directory = TestDirectory::new("raced");
    let loan = loan_at_the_tip();
    let spill = SharedSpill::new(directory.spill(0));
    loan.start_writing_ahead(spill.clone());
    loan_behind_a_hole(2, 1, SMALL_BLOCK_BYTES, &loan);

    let next = loan.next_to_write().unwrap();
    let spilled = spill.write(&next.payload).unwrap();
    let taken = loan.take_delivered(2, NO_WAIT).unwrap();
    let written = loan.note_written(&next, spilled);

    assert_eq!(taken.payload, block(2, SMALL_BLOCK_BYTES).1);
    assert!(matches!(written, Written::NoLongerWaiting));
    assert_eq!(loan.outstanding().delivered_bytes, 0);
}

/// The end of a download, the other side of its start: the blocks on disk are wanted again, those
/// in memory still wait, and no file is left.
#[test]
fn inverse_the_end_of_the_spill_wants_its_blocks_again_and_leaves_no_file() {
    let directory = TestDirectory::new("inverse");
    let loan = loan_at_the_tip();
    let writer = AheadWriter::start(&loan, directory.spill(SMALL_BLOCK_BYTES));
    loan_behind_a_hole(4, 3, SMALL_BLOCK_BYTES, &loan);
    wait_for_memory(&loan, SMALL_BLOCK_BYTES);

    drop(writer);
    let asked_again = loan.lend_to(peer(3), PER_PEER_BLOCKS, Instant::now());

    assert_eq!(directory.files(), Vec::<PathBuf>::new());
    assert_eq!(
        asked_again,
        vec![block(3, SMALL_BLOCK_BYTES).0, block(4, SMALL_BLOCK_BYTES).0]
    );
    assert_eq!(
        loan.take_delivered(2, NO_WAIT).unwrap().payload,
        block(2, SMALL_BLOCK_BYTES).1
    );
}

/// The blocks of a mebibyte that fill the memory of the history.
const BLOCKS_IN_THE_BOUND: usize = AHEAD_MEMORY_BYTES / LARGE_BLOCK_BYTES;
/// Those that stay in memory whatever is in flight.
const BLOCKS_KEPT_AT_LEAST: usize = SPILL_MEMORY_BUDGET_BYTES / LARGE_BLOCK_BYTES;

/// More blocks than stay in memory whatever is in flight.
const BLOCKS_DELIVERED: u32 = 63;

/// Delivers [`BLOCKS_DELIVERED`] blocks of a mebibyte behind a missing one, then asks another peer
/// for `in_flight_count` blocks, the missing one first.
fn deliver_and_ask(loan: &LentBlocks, in_flight_count: usize) {
    loan_behind_a_hole(1_024, BLOCKS_DELIVERED, LARGE_BLOCK_BYTES, loan);
    let asked = loan.lend_round(&idle_peers(3..=3), in_flight_count, Instant::now());
    assert_eq!(asked[0].block_hashes.len(), in_flight_count);
}

/// The loan and the spill of the node's own download, without the thread that writes.
fn loan_that_fills_the_memory(directory: &TestDirectory) -> LentBlocks {
    let loan = loan_at_the_tip();
    let spill = directory.spill(SPILL_MEMORY_BUDGET_BYTES);
    loan.start_writing_ahead(SharedSpill::new(spill));
    loan.fill_the_memory();
    loan
}

#[test]
fn passing_blocks_that_fit_beside_those_in_flight_stay_in_memory() {
    let directory = TestDirectory::new("fits-in-memory");
    let loan = loan_that_fills_the_memory(&directory);
    deliver_and_ask(&loan, 160);
    assert!(loan.book().next_past_the_budget().is_none());
}

/// Behind a validation that waits for the disk, nothing is in flight and the blocks delivered pile
/// up: they keep to their share.
#[test]
fn breaking_blocks_delivered_never_take_more_than_their_own_share() {
    let directory = TestDirectory::new("own-share");
    let loan = loan_that_fills_the_memory(&directory);
    let blocks_in_the_share = u32::try_from(DELIVERED_MEMORY_BYTES / LARGE_BLOCK_BYTES).unwrap();

    loan_behind_a_hole(1_024, blocks_in_the_share, LARGE_BLOCK_BYTES, &loan);
    assert!(loan.book().next_past_the_budget().is_none());
    let one_more = loan.lend_to(peer(3), 1, Instant::now());
    let _taken = loan.deliver(peer(3), block(blocks_in_the_share + 2, LARGE_BLOCK_BYTES).1);

    assert_eq!(one_more.len(), 1);
    assert!(loan.book().next_past_the_budget().is_some());
}

/// More blocks in flight leave less memory to those delivered: the highest go to the disk, as soon
/// as they are asked for and without waiting for another delivery.
#[test]
fn breaking_blocks_that_no_longer_fit_beside_those_in_flight_go_to_disk() {
    let directory = TestDirectory::new("no-longer-fits");
    let loan = loan_at_the_tip();
    let spill = directory.spill(SPILL_MEMORY_BUDGET_BYTES);
    let writer = AheadWriter::start(&loan, spill);
    writer.fill_the_memory();

    let blocks_delivered = usize::try_from(BLOCKS_DELIVERED).unwrap();
    deliver_and_ask(&loan, BLOCKS_IN_THE_BOUND - blocks_delivered);

    wait_for_memory(&loan, BLOCKS_KEPT_AT_LEAST * LARGE_BLOCK_BYTES);
    drop(writer);
}

/// Filled or not, the memory of the blocks delivered and of those in flight has the same bound.
#[test]
fn neutral_the_bound_of_the_memory_and_the_flight_together_does_not_move() {
    let directory = TestDirectory::new("same-bound");
    let loan = loan_that_fills_the_memory(&directory);
    loan_behind_a_hole(1_024, BLOCKS_DELIVERED, LARGE_BLOCK_BYTES, &loan);
    let requests = loan.lend_round(&idle_peers(3..=60), PER_PEER_BLOCKS, Instant::now());
    let asked: usize = requests
        .iter()
        .map(|request| request.block_hashes.len())
        .sum();
    let blocks_delivered = usize::try_from(BLOCKS_DELIVERED).unwrap();
    assert_eq!(asked + blocks_delivered, BLOCKS_IN_THE_BOUND);
}
