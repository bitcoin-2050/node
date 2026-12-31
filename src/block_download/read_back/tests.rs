#![allow(
    clippy::unwrap_used,
    reason = "tests: a failure is the test failure, with its location"
)]

use std::io;
use std::net::TcpListener;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::block_times::BlockTimes;
use bitcoin2050_validation::chain::{BatchLimits, ChainError, ChainValidator, ReceivedBatch};
use bitcoin2050_validation::check::{CheckError, CheckedRules, ReceiptChecks};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{BlockError, PipelineOptions, ScriptVerifier, UndoRetention};

use super::{BLOCKS_AHEAD_PER_THREAD, ReadBackThreads, ReadyBlock, decode_again};
use crate::address_book::{AddressBook, StrangerDialing};
use crate::block_download::{
    BlocksToDownload, ContextOnReceipt, DownloadError, DownloadOptions, PoolDownload,
    ReceivedBlock, SpillFaultCause, header_hash_of, waiting_bytes_of,
};
use crate::block_memory::waiting_copy_bytes;
use crate::block_rules::CheckedDownloadError;
use crate::block_spill::{BlockSpill, SpillError, SpilledContent};
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::job_threads::JobThreads;
use crate::peer_pool::{CandidateOrder, PeerPool, PoolOptions};
use crate::receipt_check::{ReceivedCopy, WaitingCopy};
use crate::test_blocks::genesis_bytes;

const BLOCK_COUNT: usize = 20;
const READING_THREADS: usize = 2;
/// The blocks two threads bring back at once.
const BLOCKS_AHEAD: usize = READING_THREADS * BLOCKS_AHEAD_PER_THREAD;
/// Where the nonce starts in a header.
const NONCE_OFFSET: usize = 76;
/// Generous on purpose: a loaded machine is slow, and no assertion depends on it.
const PATIENCE: Duration = Duration::from_secs(60);

/// Blocks that differ by their nonce alone: nothing here looks at their work.
pub(super) fn blocks() -> Vec<Vec<u8>> {
    let mut blocks = Vec::new();
    for number in 0..BLOCK_COUNT {
        let mut bytes = genesis_bytes();
        bytes[NONCE_OFFSET] = u8::try_from(number).unwrap();
        blocks.push(bytes);
    }
    blocks
}

pub(super) fn hash_of(block_bytes: &[u8]) -> BlockHash {
    header_hash_of(block_bytes).unwrap()
}

/// The copy a peer would have given of `block_bytes`.
fn copy_of(block_bytes: &[u8]) -> ReceivedCopy {
    let content = SpilledContent {
        block_bytes: block_bytes.to_vec(),
        identifiers: None,
    };
    decode_again(content, hash_of(block_bytes)).unwrap()
}

/// The same copy, as it waits for its turn.
fn waiting_copy_of(block_bytes: &[u8]) -> WaitingCopy {
    WaitingCopy {
        bytes: block_bytes.to_vec(),
        identifiers: copy_of(block_bytes).decoded.identifiers().to_vec(),
    }
}

/// A pool whose only peer accepts the connection and never says a word, and a directory for the
/// blocks set aside.
pub(super) struct Scene {
    pool: PeerPool,
    pub(super) directory: PathBuf,
    _silent_peer: TcpListener,
}

impl Scene {
    pub(super) fn new(name: &str) -> Scene {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-read-back-{}-{name}", std::process::id()));
        // A directory left by an earlier run of the same process number, if any.
        let _was_left = std::fs::remove_dir_all(&directory).is_ok();
        std::fs::create_dir_all(&directory).unwrap();
        let silent_peer = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut book = AddressBook::with_default_port(ChainName::Regtest.default_port())
            .with_stranger_dialing(StrangerDialing::Never);
        book.add_operator_address(silent_peer.local_addr().unwrap());
        let options = PoolOptions {
            chain: ChainName::Regtest,
            outbound_peers: NonZeroUsize::MIN,
            connect_timeout: PATIENCE,
            handshake_timeout: PATIENCE,
            start_height: 0,
        };
        let mut pool = PeerPool::new(options, book, CandidateOrder::OperatorFirst);
        pool.fill_connections();
        Scene {
            pool,
            directory,
            _silent_peer: silent_peer,
        }
    }

    /// The download of `blocks`, all received already, the last one first, and all on the disk.
    fn download_set_aside(&mut self, blocks: &[Vec<u8>]) -> PoolDownload<'_> {
        let download = self.download_received(blocks, 0);
        let on_disk = |received: &ReceivedBlock| matches!(received, ReceivedBlock::Spilled(_));
        assert!(download.received.values().all(on_disk));
        download
    }

    /// The same, all in memory.
    fn download_in_memory(&mut self, blocks: &[Vec<u8>]) -> PoolDownload<'_> {
        let download = self.download_received(blocks, usize::MAX);
        let in_memory = |received: &ReceivedBlock| matches!(received, ReceivedBlock::Waiting(_));
        assert!(download.received.values().all(in_memory));
        download
    }

    /// The download of `blocks`, all received already, the last one first, those past
    /// `memory_budget_bytes` on the disk.
    fn download_received(
        &mut self,
        blocks: &[Vec<u8>],
        memory_budget_bytes: usize,
    ) -> PoolDownload<'_> {
        let mut download = self.download_within(blocks, memory_budget_bytes);
        for (position, bytes) in blocks.iter().enumerate().rev() {
            assert!(download.scheduler.take_kept(position));
            let waiting = download.keep_or_spill(waiting_copy_of(bytes));
            download.received.insert(position, waiting);
        }
        download
    }

    /// The download of `blocks`, none received yet.
    pub(super) fn download_of(&mut self, blocks: &[Vec<u8>]) -> PoolDownload<'_> {
        self.download_within(blocks, usize::MAX)
    }

    fn download_within(
        &mut self,
        blocks: &[Vec<u8>],
        memory_budget_bytes: usize,
    ) -> PoolDownload<'_> {
        let to_download = BlocksToDownload {
            chain: ChainName::Regtest,
            block_hashes: blocks.iter().map(|bytes| hash_of(bytes)).collect(),
            first_height: 0,
            context: ContextOnReceipt::GenesisBlock,
        };
        let window = NonZeroUsize::new(BLOCK_COUNT).unwrap();
        let options = DownloadOptions::new(window, NonZeroUsize::MIN, PATIENCE)
            .with_receipt_check_threads(NonZeroUsize::new(READING_THREADS).unwrap());
        let limits = BatchLimits {
            target_bytes: usize::MAX,
            max_blocks: BLOCK_COUNT,
        };
        let spill = BlockSpill::in_directory(&self.directory)
            .unwrap()
            .with_memory_budget_bytes(memory_budget_bytes);
        PoolDownload::new(&mut self.pool, to_download, options, limits).spilling_to(spill)
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.directory).is_ok();
    }
}

/// How many blocks the threads make ready, and how many are.
fn blocks_coming_and_back(download: &PoolDownload<'_>) -> (usize, usize) {
    let mut coming = 0;
    let mut back = 0;
    for received in download.received.values() {
        match received {
            ReceivedBlock::ComingBack(_) | ReceivedBlock::BeingDecoded(_) => coming += 1,
            ReceivedBlock::Accepted(_) => back += 1,
            ReceivedBlock::Waiting(_)
            | ReceivedBlock::BeingRead
            | ReceivedBlock::Spilled(_)
            | ReceivedBlock::RuleBroken(_) => {}
        }
    }
    (coming, back)
}

/// Every block the download hands over, in the order it does.
pub(super) fn blocks_handed_over(download: &mut PoolDownload<'_>) -> Vec<Vec<u8>> {
    let mut handed_over = Vec::new();
    while let Some(batch) = download.next_received_batch() {
        handed_over.extend(batch.unwrap().batch.blocks().iter().cloned());
    }
    handed_over
}

#[test]
fn passing_the_blocks_set_aside_are_handed_over_in_their_order() {
    let mut scene = Scene::new("passing");
    let blocks = blocks();
    let mut download = scene.download_set_aside(&blocks);

    assert_eq!(blocks_handed_over(&mut download), blocks);
    assert_eq!(download.in_memory_bytes, 0);
    drop(download);
    let files_left = std::fs::read_dir(&scene.directory).unwrap().count();
    assert_eq!(files_left, 0);
}

#[test]
fn passing_the_blocks_waiting_in_memory_are_handed_over_in_their_order() {
    let mut scene = Scene::new("memory");
    let blocks = blocks();
    let mut download = scene.download_in_memory(&blocks);

    assert_eq!(blocks_handed_over(&mut download), blocks);
    assert_eq!(download.in_memory_bytes, 0);
}

#[test]
fn breaking_a_block_damaged_on_the_disk_ends_the_download_as_a_storage_fault() {
    let mut scene = Scene::new("damaged");
    let blocks = blocks();
    let segment = scene
        .directory
        .join(crate::block_spill::segment_file_name(0));
    let mut download = scene.download_set_aside(&blocks);
    // Written last, the first block is the last of the file.
    let mut on_disk = std::fs::read(&segment).unwrap();
    *on_disk.last_mut().unwrap() ^= 0x01;
    std::fs::write(&segment, &on_disk).unwrap();

    let refused = download.next_received_batch().unwrap();

    let fault = DownloadError::SpillFault {
        height: 0,
        block_hash: hash_of(&blocks[0]),
        cause: SpillFaultCause::Storage(SpillError {
            path: segment,
            operation: "checking a block read back",
            kind: io::ErrorKind::InvalidData,
        }),
    };
    assert_eq!(refused.err(), Some(CheckedDownloadError::Download(fault)));
}

/// The system may refuse every thread: the download then reads its blocks itself.
#[test]
fn breaking_without_a_reading_thread_the_blocks_come_back_all_the_same() {
    let mut scene = Scene::new("no-thread");
    let blocks = blocks();
    let mut download = scene.download_set_aside(&blocks);
    download.read_back_threads = Some(ReadBackThreads {
        threads: JobThreads::without_threads(),
        blocks_ahead: BLOCKS_AHEAD,
    });

    assert_eq!(blocks_handed_over(&mut download), blocks);
}

/// Blocks in memory are decoded all the same, whether the system refused the threads or the download
/// has none.
#[test]
fn breaking_without_a_thread_the_blocks_in_memory_are_decoded_by_the_download() {
    let mut scene = Scene::new("no-thread-memory");
    let blocks = blocks();
    let refused = ReadBackThreads {
        threads: JobThreads::without_threads(),
        blocks_ahead: BLOCKS_AHEAD,
    };
    for read_back_threads in [Some(refused), None] {
        let mut download = scene.download_in_memory(&blocks);
        download.read_back_threads = read_back_threads;

        assert_eq!(blocks_handed_over(&mut download), blocks);
        assert_eq!(download.in_memory_bytes, 0);
    }
}

/// The outcome of a download already over reaches the next one, on the same channel.
#[test]
fn neutral_a_block_read_back_that_nobody_awaits_changes_nothing() {
    let mut scene = Scene::new("late");
    let blocks = blocks();
    let mut download = scene.download_set_aside(&blocks);
    let copy = copy_of(&blocks[3]);
    let from_memory = ReadyBlock::FromMemory {
        decoded: copy.decoded.as_ref().clone(),
        checked_rules: None,
    };
    for ready in [ReadyBlock::FromDisk(copy.into()), from_memory] {
        let late = super::BlockReadBack {
            position: 3,
            block_hash: hash_of(&blocks[3]),
            outcome: Ok(ready),
        };

        download.take_read_back(late).unwrap();
    }

    assert_eq!(blocks_coming_and_back(&download), (0, 0));
    assert_eq!(download.in_memory_bytes, 0);
}

/// A node that stops keeps the blocks received for its next start, those on their way back included.
#[test]
fn inverse_a_stop_gives_the_bytes_of_a_block_on_its_way_back() {
    let mut scene = Scene::new("stop");
    let blocks = blocks();
    let mut download = scene.download_set_aside(&blocks);

    download.bring_back_next_blocks().unwrap();

    assert_eq!(blocks_coming_and_back(&download), (BLOCKS_AHEAD, 0));
    assert_eq!(download.take_waiting_bytes(0), Some(blocks[0].clone()));
}

/// The same for blocks in memory: one being decoded, and one that waits as it came.
#[test]
fn inverse_a_stop_gives_the_bytes_of_the_blocks_in_memory() {
    let mut scene = Scene::new("stop-memory");
    let blocks = blocks();
    let mut download = scene.download_in_memory(&blocks);

    download.bring_back_next_blocks().unwrap();

    assert_eq!(blocks_coming_and_back(&download), (BLOCKS_AHEAD, 0));
    for position in [0, BLOCKS_AHEAD] {
        let kept = download.take_waiting_bytes(position);
        assert_eq!(kept.as_ref(), Some(&blocks[position]));
    }
}

/// The memory stays bounded, and the download's thread never waits for a block: it is told that the
/// next one is not there yet, and goes on with its peers.
#[test]
fn derived_only_the_next_blocks_are_brought_back_and_none_is_waited_for() {
    let mut scene = Scene::new("bounded");
    let blocks = blocks();
    let mut download = scene.download_set_aside(&blocks);

    assert_eq!(download.take_ready_position(), None);
    download.bring_back_next_blocks().unwrap();
    assert_eq!(download.take_ready_position(), None);
    let deadline = Instant::now() + PATIENCE;
    while blocks_coming_and_back(&download) != (0, BLOCKS_AHEAD) {
        assert!(Instant::now() < deadline, "the blocks never came back");
        download.tend();
    }

    assert_eq!(download.take_ready_position(), Some(0));
}

/// Lets the threads make the next blocks of `download` ready.
fn wait_until_ready(download: &mut PoolDownload<'_>) {
    let deadline = Instant::now() + PATIENCE;
    while blocks_coming_and_back(download) != (0, BLOCKS_AHEAD) {
        assert!(Instant::now() < deadline, "the blocks never came back");
        download.tend();
    }
}

/// The identifiers computed on receipt come back with the block, and as they were: the block is hashed
/// once, wherever it waited.
#[test]
fn derived_a_block_comes_back_as_it_was_received() {
    let blocks = blocks();
    for memory_budget_bytes in [0, usize::MAX] {
        let mut scene = Scene::new("same-copy");
        let mut download = scene.download_received(&blocks, memory_budget_bytes);

        wait_until_ready(&mut download);

        let Some(ReceivedBlock::Accepted(first)) = download.received.get(&0) else {
            panic!("the first block is not back");
        };
        assert_eq!(first.copy, copy_of(&blocks[0]));
    }
}

/// The validator of a chain that starts with the first block it is given.
fn validate(received: &ReceivedBatch) -> Result<(), ChainError> {
    let verifier = ScriptVerifier::new();
    let mut validator = ChainValidator::resuming(
        PreparedSet::new(),
        BlockTimes::default(),
        ChainName::Regtest.rule_chain(),
        &verifier,
        PipelineOptions::with_threads(NonZeroUsize::MIN),
    )
    .with_receipt_checks(ReceiptChecks::MerkleRootAndWitnessCommitment);
    validator
        .validate_batch(received, UndoRetention::Discard)
        .map(|_no_undo| ())
}

/// Wherever a block waited, the rules it passed ahead of its turn are those the validation asks for: it
/// takes them, and does not run them again.
#[test]
fn passing_the_rules_a_block_passed_ahead_are_taken_by_the_validation() {
    let blocks = [genesis_bytes()];
    for memory_budget_bytes in [0, usize::MAX] {
        let mut scene = Scene::new("rules-taken");
        let mut download = scene.download_received(&blocks, memory_budget_bytes);
        let received = download.next_received_batch().unwrap().unwrap();

        validate(&received).unwrap();

        let decoded_blocks = received.decoded_blocks.unwrap();
        assert_eq!(decoded_blocks.reused_rules_count(), 1);
    }
}

/// A block that breaks a rule is handed over like the others, without its rules: the validation runs
/// them, and names the one it breaks.
#[test]
fn breaking_a_block_that_breaks_a_rule_is_refused_by_the_validation_itself() {
    // On regtest, one hash out of two is above the target: its highest bit is set.
    let is_without_work =
        |block_bytes: &Vec<u8>| hash_of(block_bytes).as_hash().as_bytes()[31] >= 0x80;
    let without_work = blocks().into_iter().find(is_without_work).unwrap();
    let blocks = [without_work];
    let mut scene = Scene::new("rule-broken");
    let mut download = scene.download_in_memory(&blocks);
    let received = download.next_received_batch().unwrap().unwrap();

    let refused = validate(&received).unwrap_err();

    let ChainError::InvalidBlock(invalid) = refused else {
        panic!("not refused as invalid: {refused:?}");
    };
    assert!(matches!(
        invalid.error,
        BlockError::Check(CheckError::ProofOfWork(_))
    ));
    let decoded_blocks = received.decoded_blocks.unwrap();
    assert_eq!(decoded_blocks.reused_rules_count(), 0);
}

/// A block far from its turn takes the memory of its bytes and of its identifiers: only the next ones
/// have a decoded form.
#[test]
fn derived_the_memory_counted_is_that_of_the_form_each_block_has() {
    let mut scene = Scene::new("memory-counted");
    let blocks = blocks();
    let mut download = scene.download_in_memory(&blocks);
    let as_received = waiting_copy_bytes(&waiting_copy_of(&blocks[0]));
    assert_eq!(download.in_memory_bytes, BLOCK_COUNT * as_received);

    wait_until_ready(&mut download);

    let mut ready_bytes = 0;
    for (position, block_bytes) in blocks.iter().enumerate().take(BLOCKS_AHEAD) {
        let Some(ReceivedBlock::Accepted(ready)) = download.received.get(&position) else {
            panic!("block {position} is not ready");
        };
        let rules_bytes = ready.checked_rules.as_ref().map(CheckedRules::held_bytes);
        let decoded_bytes = waiting_bytes_of(&copy_of(block_bytes));
        assert!(decoded_bytes > as_received);
        ready_bytes += decoded_bytes + rules_bytes.unwrap_or_default();
    }
    let still_waiting_bytes = (BLOCK_COUNT - BLOCKS_AHEAD) * as_received;
    assert_eq!(download.in_memory_bytes, ready_bytes + still_waiting_bytes);
}

/// Identifiers that are not one for each transaction are of another block.
#[test]
fn breaking_identifiers_of_another_number_are_refused() {
    let block = genesis_bytes();
    let of_its_only_transaction = copy_of(&block).decoded.identifiers()[0];
    let content = SpilledContent {
        block_bytes: block.clone(),
        identifiers: Some(vec![of_its_only_transaction; 2]),
    };

    let refused = decode_again(content, hash_of(&block));

    assert_eq!(refused, Err(SpillFaultCause::OtherBytes));
}
