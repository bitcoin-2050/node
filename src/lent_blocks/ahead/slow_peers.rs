//! The history's blocks kept on disk ahead of their turn.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{fs, thread};

use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};
use bitcoin2050_validation::test_support::SeededRandom;

use super::{AHEAD_MEMORY_BYTES, AheadWriter, WaitingBytes};
use crate::block_download::DownloadError;
use crate::block_spill::BlockSpill;
use crate::clock::Instant;
use crate::lent_blocks::{DELIVERED_BUDGET_BYTES, HistoryPriority, LentBlocks, PeerLoad};
use crate::misbehaviour::DropCause;
use crate::peer_pool::PeerId;

mod liveness;

const PER_PEER_BLOCKS: usize = 16;
/// Eight peers it chose and two it may have been given: the node's outbound peers.
const OUTBOUND_PEERS: u64 = 10;
/// With the inbound ones that serve the whole chain.
const EVERY_PEER: u64 = 100;
const MEBIBYTE: usize = 1 << 20;
const NO_WAIT: Duration = Duration::ZERO;
/// `BLOCK_DOWNLOAD_WINDOW`, which bounds the blocks named to the loan.
const WINDOW_BLOCKS: u32 = 1_024;
const LONGEST_CHAIN_BLOCKS: u32 = 2_000;
/// The scenes of three threads, each from its seed.
const THREAD_SCENES: u64 = 60;
/// Past it, a test of threads is judged stuck.
const PATIENCE: Duration = Duration::from_secs(120);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(name: &str) -> TestDirectory {
        TestDirectory::within(&crate::test_folders::own_folder(), name)
    }

    fn within(parent: &Path, name: &str) -> TestDirectory {
        let path = parent.join(format!("history-ahead-{}-{name}", std::process::id()));
        let _was_left = fs::remove_dir_all(&path).is_ok();
        fs::create_dir_all(&path).unwrap();
        TestDirectory(path)
    }

    fn spill(&self, memory_budget_bytes: usize) -> BlockSpill {
        BlockSpill::in_directory(&self.0)
            .unwrap()
            .with_memory_budget_bytes(memory_budget_bytes)
    }

    fn file_count(&self) -> usize {
        fs::read_dir(&self.0).unwrap().count()
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _was_removed = fs::remove_dir_all(&self.0).is_ok();
    }
}

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

fn header_of(height: u32) -> BlockHeader {
    BlockHeader {
        version: 4,
        previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
        merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce: height,
    }
}

/// The hashes of the blocks of the tests, and where each one is: worked out once.
struct TestChain {
    hashes: Vec<BlockHash>,
    heights: HashMap<BlockHash, u32>,
}

static TEST_CHAIN: LazyLock<TestChain> = LazyLock::new(|| {
    let mut chain = TestChain {
        hashes: Vec::new(),
        heights: HashMap::new(),
    };
    for height in 0..=LONGEST_CHAIN_BLOCKS {
        let block_hash = header_of(height).block_hash();
        chain.hashes.push(block_hash);
        chain.heights.insert(block_hash, height);
    }
    chain
});

fn hash_of(height: u32) -> BlockHash {
    let position = usize::try_from(height).unwrap();
    *TEST_CHAIN.hashes.get(position).unwrap()
}

fn height_of(block_hash: BlockHash) -> u32 {
    *TEST_CHAIN.heights.get(&block_hash).unwrap()
}

/// The bytes the tests take for the block at `height`: its header, then its height repeated.
fn payload_of(height: u32, size_bytes: usize) -> Vec<u8> {
    let mut payload = header_of(height).encode();
    while payload.len() < size_bytes {
        payload.extend_from_slice(&height.to_le_bytes());
    }
    payload.truncate(size_bytes);
    payload
}

fn loan_at_the_tip(wanted_count: u32) -> LentBlocks {
    let loan = LentBlocks::new();
    loan.note_active_caught_up();
    for height in 1..=wanted_count {
        loan.want(height, hash_of(height));
    }
    loan
}

fn idle(numbers: std::ops::RangeInclusive<u64>) -> Vec<PeerLoad> {
    numbers
        .map(|number| PeerLoad {
            peer: peer(number),
            active_in_flight: 0,
        })
        .collect()
}

/// The disk stands still, as a disk in sleep or under another program does, and every block on its
/// way comes: the memory stays within its bound, however many peers give blocks.
#[test]
fn breaking_the_memory_stays_bounded_while_the_disk_stands_still() {
    let directory = TestDirectory::new("still-disk");
    let loan = loan_at_the_tip(WINDOW_BLOCKS);
    let writer = AheadWriter::start(&loan, directory.spill(DELIVERED_BUDGET_BYTES / 2));
    let still_disk = writer.spill().lock();

    let start = Instant::now();
    for _round in 0..4 {
        let requests = loan.lend_round(&idle(1..=EVERY_PEER), PER_PEER_BLOCKS, start);
        for request in requests {
            for block_hash in request.block_hashes {
                let height = height_of(block_hash);
                let _delivery = loan.deliver(request.peer, payload_of(height, MEBIBYTE));
            }
        }
    }
    let memory_bytes = loan.outstanding().delivered_bytes;
    drop(still_disk);
    drop(writer);

    println!("{} MiB in memory", memory_bytes / MEBIBYTE);
    // The block that holds the others back is asked for past the bound.
    assert!(memory_bytes <= AHEAD_MEMORY_BYTES + MEBIBYTE);
}

/// The blocks on their way are counted at the mean size of the last ones that came.
#[test]
fn breaking_tiny_false_copies_do_not_widen_what_the_others_are_asked_for() {
    const HOSTILE_ROUNDS: usize = 13;
    let directory = TestDirectory::new("tiny-copies");
    let loan = loan_at_the_tip(WINDOW_BLOCKS);
    let writer = AheadWriter::start(&loan, directory.spill(DELIVERED_BUDGET_BYTES / 2));
    let start = Instant::now();
    for _round in 0..HOSTILE_ROUNDS {
        for block_hash in loan.lend_to(peer(1), PER_PEER_BLOCKS, start) {
            let height = height_of(block_hash);
            let _delivery = loan.deliver(peer(1), header_of(height).encode());
        }
    }

    let mut asked_count = 0_usize;
    for request in loan.lend_round(&idle(2..=EVERY_PEER), PER_PEER_BLOCKS, start) {
        asked_count += request.block_hashes.len();
    }
    drop(writer);

    println!("{asked_count} blocks on their way at once, a mebibyte each on the main network");
    assert!(asked_count * MEBIBYTE <= AHEAD_MEMORY_BYTES);
}

/// A peer that answers at once with a true header and a false body is found out at the turn of its
/// first copy.
#[test]
fn breaking_the_other_copies_of_a_sender_found_bad_are_wanted_again_at_once() {
    const HOSTILE: u64 = 1;
    const ROUNDS: usize = 100;
    let directory = TestDirectory::new("bad-sender");
    let loan = loan_at_the_tip(WINDOW_BLOCKS);
    let writer = AheadWriter::start(&loan, directory.spill(DELIVERED_BUDGET_BYTES / 2));
    let start = Instant::now();
    let mut false_copies = 0_usize;
    for _round in 0..ROUNDS {
        for request in loan.lend_round(&idle(1..=OUTBOUND_PEERS), PER_PEER_BLOCKS, start) {
            if request.peer != peer(HOSTILE) {
                // The honest peers' blocks are on their way.
                continue;
            }
            for block_hash in request.block_hashes {
                let height = height_of(block_hash);
                let _delivery = loan.deliver(peer(HOSTILE), header_of(height).encode());
                false_copies += 1;
            }
        }
    }

    let first_false = loan.take_lowest_delivered().unwrap();
    assert_eq!(first_false.peer, peer(HOSTILE));
    loan.refuse_copy(
        first_false,
        DropCause::Download(DownloadError::HeightOverflow),
    );
    loan.release_peer(peer(HOSTILE));
    let still_waiting = loan.outstanding().delivered_count;
    drop(writer);

    println!("{false_copies} false copies taken, {still_waiting} still wait for their turn");
    assert_eq!(still_waiting, 0);
}

/// The copies of a sender found bad go all at once, and their blocks lie under the ones the others
/// gave: they are asked for again within the memory, not all of them at once.
#[test]
fn breaking_the_blocks_of_a_bad_sender_are_asked_for_again_within_the_memory() {
    const HOSTILE_ROUNDS: usize = 63;
    let directory = TestDirectory::new("asked-again");
    let loan = loan_at_the_tip(WINDOW_BLOCKS);
    let writer = AheadWriter::start(&loan, directory.spill(DELIVERED_BUDGET_BYTES / 2));
    let start = Instant::now();
    for _round in 0..HOSTILE_ROUNDS {
        for block_hash in loan.lend_to(peer(1), PER_PEER_BLOCKS, start) {
            let height = height_of(block_hash);
            let _delivery = loan.deliver(peer(1), header_of(height).encode());
        }
    }
    let above = loan.lend_to(peer(2), PER_PEER_BLOCKS, start);
    let highest = height_of(*above.last().unwrap());
    let _delivery = loan.deliver(peer(2), payload_of(highest, MEBIBYTE));

    let first_false = loan.take_lowest_delivered().unwrap();
    let cause = DropCause::Download(DownloadError::HeightOverflow);
    loan.refuse_copy(first_false, cause);
    loan.release_peer(peer(1));
    let mut asked_count = 0_usize;
    for request in loan.lend_round(&idle(2..=EVERY_PEER), PER_PEER_BLOCKS, start) {
        asked_count += request.block_hashes.len();
    }
    drop(writer);

    println!("{asked_count} blocks asked for again at once, a mebibyte each");
    assert!(asked_count * MEBIBYTE <= AHEAD_MEMORY_BYTES + MEBIBYTE);
}

/// The bytes the book counts are those of the blocks that wait, in memory and on disk.
fn assert_true_counts(loan: &LentBlocks, seed: u64) {
    let book = loan.book();
    let (mut memory_bytes, mut disk_bytes) = (0_usize, 0_usize);
    for waiting in book.delivered.values() {
        match &waiting.bytes {
            WaitingBytes::InMemory(payload) => memory_bytes += payload.len(),
            WaitingBytes::OnDisk(spilled) => disk_bytes += spilled.length_bytes(),
        }
    }
    let counted = (book.delivered_bytes, book.disk_bytes);
    drop(book);
    assert_eq!(counted, (memory_bytes, disk_bytes), "seed {seed}");
}

fn assert_nothing_waits(loan: &LentBlocks, seed: u64) {
    let outstanding = loan.outstanding();
    let left = (outstanding.delivered_count, outstanding.delivered_bytes);
    assert_eq!(left, (0, 0), "seed {seed}");
}

/// How a scene of three threads goes: from a seed.
struct Scene {
    last_height: u32,
    memory_budget_bytes: usize,
    downloads: usize,
}

impl Scene {
    fn drawn(random: &mut SeededRandom) -> Scene {
        Scene {
            last_height: 100 + u32::try_from(random.below(500)).unwrap(),
            memory_budget_bytes: random.below(40_000),
            downloads: random.between_one_and(5),
        }
    }
}

fn size_of_block(height: u32) -> usize {
    81 + usize::try_from(height.wrapping_mul(2_654_435_761) >> 20).unwrap()
}

/// The lender: lends to four peers and gives what they were asked for, in a random order, now and
/// then a block nobody has.
fn lend_until(loan: &LentBlocks, is_over: &AtomicBool, seed: u64) {
    let mut random = SeededRandom::new(seed);
    let peers = idle(1..=4);
    let mut owed = Vec::new();
    while !is_over.load(Ordering::Acquire) {
        let now = Instant::now();
        let mut requests = loan.lend_ahead(&peers, HistoryPriority::HalfThePeers, 16, now);
        requests.extend(loan.lend_round(&peers, 16, now));
        for request in requests {
            for block_hash in request.block_hashes {
                owed.push((request.peer, block_hash));
            }
        }
        if owed.is_empty() {
            thread::yield_now();
            continue;
        }
        let (sender, block_hash) = owed.swap_remove(random.below(owed.len()));
        let height = height_of(block_hash);
        let _delivery = loan.deliver(sender, payload_of(height, size_of_block(height)));
    }
}

/// Every block comes to the borrower once, in order, with its own bytes, whatever the writer and
/// the lender do meanwhile, over several downloads of one loan, each with a spill of its own, some
/// copies refused.
#[test]
fn derived_every_block_comes_at_its_turn_whatever_the_three_threads_do() {
    for seed in 0..THREAD_SCENES {
        let mut random = SeededRandom::new(seed + 1);
        let scene = Scene::drawn(&mut random);
        let directory = TestDirectory::new(&format!("threads-{seed}"));
        let loan = LentBlocks::new();
        loan.note_active_caught_up();
        let is_over = AtomicBool::new(false);
        let started = Instant::now();
        thread::scope(|scope| {
            let lender = scope.spawn(|| lend_until(&loan, &is_over, seed + 99));
            let mut next_height = 1;
            for download in 0..scene.downloads {
                let writer = AheadWriter::start(&loan, directory.spill(scene.memory_budget_bytes));
                loan.discard_below(next_height);
                let is_last = download + 1 == scene.downloads;
                let share = u32::try_from(random.below(200)).unwrap();
                let end = if is_last {
                    scene.last_height
                } else {
                    (next_height + share).min(scene.last_height)
                };
                while next_height <= end {
                    let window_end = (next_height + 300).min(scene.last_height);
                    for height in next_height..=window_end {
                        loan.want(height, hash_of(height));
                    }
                    assert!(
                        started.elapsed() < PATIENCE,
                        "seed {seed}: stuck at {next_height}"
                    );
                    let wait = Duration::from_millis(5);
                    let Some(delivered) = loan.take_delivered(next_height, wait) else {
                        continue;
                    };
                    let expected = payload_of(next_height, size_of_block(next_height));
                    assert_eq!(delivered.payload, expected, "seed {seed}, {next_height}");
                    assert_true_counts(&loan, seed);
                    // Two of the four peers send bad copies: the two others have every block.
                    let is_from_a_bad_one = delivered.peer <= peer(2);
                    if random.one_in(40) && is_from_a_bad_one {
                        let cause = DropCause::Download(DownloadError::HeightOverflow);
                        loan.refuse_copy(delivered, cause);
                        continue;
                    }
                    next_height += 1;
                }
                drop(writer);
                assert_eq!(directory.file_count(), 0, "seed {seed}");
                assert_true_counts(&loan, seed);
                assert_eq!(loan.book().disk_bytes, 0, "seed {seed}");
            }
            is_over.store(true, Ordering::Release);
            lender.join().unwrap();
        });
        loan.discard_below(scene.last_height + 1);
        assert_nothing_waits(&loan, seed);
    }
}

/// The room the spill takes, on a small volume: it leaves some to the rest of the node, which stops
/// when it cannot write.
#[test]
#[ignore = "needs TEST_SMALL_VOLUME, a directory of an empty volume of about a hundred megabytes"]
fn neutral_the_spill_leaves_room_on_a_nearly_full_disk() {
    const ROOM_LEFT_BYTES: u64 = 16 << 20;
    let volume = PathBuf::from(std::env::var_os("TEST_SMALL_VOLUME").unwrap());
    let directory = TestDirectory::within(&volume, "small-volume");
    let loan = loan_at_the_tip(WINDOW_BLOCKS);
    let spill = directory.spill(4 * MEBIBYTE).leaving_free(ROOM_LEFT_BYTES);
    let writer = AheadWriter::start(&loan, spill);
    let start = Instant::now();
    let mut given = BTreeSet::new();
    // Peer 1 keeps the first blocks: the history stands behind them.
    let _kept = loan.lend_to(peer(1), 1, start);
    while loan.book().takes_more_on_disk() && given.len() < 300 {
        for request in loan.lend_round(&idle(2..=5), PER_PEER_BLOCKS, start) {
            for block_hash in request.block_hashes {
                let height = height_of(block_hash);
                given.insert(height);
                let _delivery = loan.deliver(request.peer, payload_of(height, MEBIBYTE));
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    let state = directory.0.join("state-of-the-active-chain");
    let written = fs::write(&state, vec![7; 4 * MEBIBYTE]);

    println!(
        "{} blocks of a mebibyte given; four more for the node: {written:?}",
        given.len()
    );
    let first = loan
        .take_delivered(2, NO_WAIT)
        .map(|delivered| delivered.payload.len());
    drop(writer);
    assert_eq!(first, Some(MEBIBYTE));
    assert!(written.is_ok(), "{written:?}");
}
