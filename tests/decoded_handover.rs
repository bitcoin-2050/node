//! One decoding per block: the download hands each batch over with its blocks decoded on receipt,
//! the very blocks the owned decoder gives from the bytes, which the validation takes instead of
//! decoding the bytes again.

mod support;

use std::time::Duration;

use bitcoin2050::address_book::{AddressBook, StrangerDialing};
use bitcoin2050::block_download::{
    BlocksToDownload, ContextOnReceipt, DownloadError, DownloadOptions, PoolDownload,
    SpillFaultCause, read_back_spilled,
};
use bitcoin2050::block_rules::{CheckedDownloadError, ContextualFacts, ReceiptRefusal};
use bitcoin2050::block_spill::{BlockSpill, SpillError, SpillPeaks, segment_file_name};
use bitcoin2050::chain::ChainName;
use bitcoin2050::header_rules::network_parameters_of;
use bitcoin2050::peer_pool::{CandidateOrder, PeerPool, PoolOptions};
use bitcoin2050::sync::{BLOCK_DOWNLOAD_WINDOW, BLOCK_TIMEOUT, REQUEST_GROUP_BLOCKS};
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_validation::chain::{BatchLimits, ChainValidator, ReceivedBatch};
use bitcoin2050_validation::check::ReceiptChecks;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{ScriptVerifier, UndoRetention};
use support::{
    PeerBehaviour, RegtestChain, coins_of_set, expected_coins, our_block_hash, serve, test_options,
};

/// Batches of at most this many blocks: a chain of 104 blocks makes several.
const BLOCKS_PER_BATCH: usize = 10;

/// A pool of one connection to the test peer at `address`.
fn pool_of(address: std::net::SocketAddr) -> PeerPool {
    let mut book = AddressBook::with_default_port(ChainName::Regtest.default_port())
        .with_stranger_dialing(StrangerDialing::Never);
    book.add_operator_address(address);
    let options = PoolOptions {
        chain: ChainName::Regtest,
        outbound_peers: std::num::NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(60),
        start_height: 0,
    };
    let mut pool = PeerPool::new(options, book, CandidateOrder::OperatorFirst);
    pool.fill_connections();
    pool
}

/// The blocks of `chain` after its genesis block, with `context`.
fn blocks_after_genesis(chain: &RegtestChain, context: ContextOnReceipt) -> BlocksToDownload {
    let mut block_hashes = Vec::new();
    for block in chain.blocks.iter().skip(1) {
        block_hashes.push(our_block_hash(block.block_hash()));
    }
    BlocksToDownload {
        chain: ChainName::Regtest,
        block_hashes,
        first_height: 1,
        context,
    }
}

/// Regtest's contextual facts for `block_count` blocks. The test chains' transactions lock nothing,
/// so any median time past leaves BIP113 satisfied; BIP34 reads the height.
fn regtest_facts(block_count: usize) -> ContextOnReceipt {
    let facts = ContextualFacts {
        network: network_parameters_of(ChainName::Regtest),
        parent_median_time_past: Some(UnixTimeSeconds::new(0)),
    };
    ContextOnReceipt::Blocks(vec![facts; block_count])
}

/// What a download handed over: its batches, its first error if any, and the most its spill held,
/// if it had one.
struct Downloaded {
    batches: Vec<ReceivedBatch>,
    failure: Option<CheckedDownloadError>,
    spill_peaks: Option<SpillPeaks>,
}

/// Every batch the download of `blocks` from a test peer serving `chain` hands over, then its first
/// error, if any.
fn download(
    chain: &RegtestChain,
    blocks: BlocksToDownload,
) -> (Vec<ReceivedBatch>, Option<CheckedDownloadError>) {
    let downloaded = download_with(chain, blocks, None);
    (downloaded.batches, downloaded.failure)
}

/// The same, copies past `spill`'s memory budget spilled to it.
fn download_with(
    chain: &RegtestChain,
    blocks: BlocksToDownload,
    spill: Option<BlockSpill>,
) -> Downloaded {
    let (address, peer) = serve(chain, PeerBehaviour::Honest);
    let mut pool = pool_of(address);
    let options = DownloadOptions::new(BLOCK_DOWNLOAD_WINDOW, REQUEST_GROUP_BLOCKS, BLOCK_TIMEOUT);
    let limits = BatchLimits {
        target_bytes: usize::MAX,
        max_blocks: BLOCKS_PER_BATCH,
    };
    let mut downloading = PoolDownload::new(&mut pool, blocks, options, limits);
    if let Some(spill) = spill {
        downloading = downloading.spilling_to(spill);
    }
    let mut batches = Vec::new();
    let mut failure = None;
    while let Some(next) = downloading.next_received_batch() {
        match next {
            Ok(batch) => batches.push(batch),
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    let spill_peaks = downloading.spill_peaks();
    drop(downloading);
    drop(pool);
    peer.join();
    Downloaded {
        batches,
        failure,
        spill_peaks,
    }
}

/// A directory of its own for one test, emptied first and removed at the end.
struct SpillDirectory(std::path::PathBuf);

impl SpillDirectory {
    fn new(name: &str) -> SpillDirectory {
        let path = support::test_folders::own_folder().join(format!(
            "node-decoded-handover-{}-{name}",
            std::process::id()
        ));
        // A directory left by an earlier run of the same process number, if any.
        let _was_left = std::fs::remove_dir_all(&path).is_ok();
        std::fs::create_dir_all(&path).unwrap();
        SpillDirectory(path)
    }
}

impl Drop for SpillDirectory {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0).is_ok();
    }
}

/// Every block spilled to disk and read back at its turn: the batches hand over the same blocks,
/// decoded, in the same order, as a download that keeps them all in memory.
#[test]
fn derived_spilling_every_block_changes_neither_the_blocks_nor_their_order() {
    let chain = RegtestChain::with_spends();
    let block_count = chain.blocks.len() - 1;
    let directory = SpillDirectory::new("spill-all");
    let spill = BlockSpill::in_directory(&directory.0)
        .unwrap()
        .with_memory_budget_bytes(0);

    let in_memory = download_with(
        &chain,
        blocks_after_genesis(&chain, regtest_facts(block_count)),
        None,
    );
    let spilled = download_with(
        &chain,
        blocks_after_genesis(&chain, regtest_facts(block_count)),
        Some(spill),
    );

    assert_eq!(spilled.failure, None);
    assert!(
        spilled.spill_peaks.unwrap().blocks > 0,
        "nothing was spilled"
    );
    let blocks_of = |batches: &[ReceivedBatch]| -> Vec<Vec<u8>> {
        batches
            .iter()
            .flat_map(|batch| batch.batch.blocks().iter().cloned())
            .collect()
    };
    assert_eq!(blocks_of(&spilled.batches), blocks_of(&in_memory.batches));
    let decoded_counts: Vec<usize> = spilled.batches.iter().map(decoded_count_of).collect();
    assert_eq!(decoded_counts.iter().sum::<usize>(), block_count);
    assert!(!directory.0.join(segment_file_name(0)).exists());
}

/// Under the memory budget nothing goes to disk: a regtest chain fits many times over.
#[test]
fn neutral_under_the_memory_budget_nothing_is_spilled() {
    let chain = RegtestChain::with_spends();
    let block_count = chain.blocks.len() - 1;
    let directory = SpillDirectory::new("spill-none");
    let spill = BlockSpill::in_directory(&directory.0).unwrap();

    let downloaded = download_with(
        &chain,
        blocks_after_genesis(&chain, regtest_facts(block_count)),
        Some(spill),
    );

    assert_eq!(downloaded.failure, None);
    assert_eq!(downloaded.spill_peaks, Some(SpillPeaks::default()));
}

/// The bytes of block `height` of `chain`, as a download hands them over.
fn block_bytes_at(chain: &RegtestChain, height: usize) -> Vec<u8> {
    let block_count = chain.blocks.len() - 1;
    let (batches, failure) = download(
        chain,
        blocks_after_genesis(chain, regtest_facts(block_count)),
    );
    assert_eq!(failure, None);
    batches
        .iter()
        .flat_map(|batch| batch.batch.blocks().iter().cloned())
        .nth(height - 1)
        .unwrap()
}

/// A spilled copy damaged on disk is refused at its read back as a fault of the local storage:
/// never handed to the validation, never an invalid block, never a peer's fault.
#[test]
fn breaking_a_spilled_copy_damaged_on_disk_is_a_storage_fault_not_an_invalid_block() {
    let chain = RegtestChain::with_spends();
    let bytes = block_bytes_at(&chain, 5);
    let block_hash = our_block_hash(chain.blocks[5].block_hash());
    let directory = SpillDirectory::new("spill-damaged");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let spilled = spill.write(&bytes).unwrap();
    let spill_path = spill.segment_path(0);
    let mut on_disk = std::fs::read(&spill_path).unwrap();
    let last = on_disk.len() - 1;
    on_disk[last] ^= 0x01;
    std::fs::write(&spill_path, &on_disk).unwrap();

    let refused = read_back_spilled(&mut spill, spilled, block_hash, 5);

    assert_eq!(
        refused.err(),
        Some(DownloadError::SpillFault {
            height: 5,
            block_hash,
            cause: SpillFaultCause::Storage(SpillError {
                path: spill_path,
                operation: "checking a block read back",
                kind: std::io::ErrorKind::InvalidData,
            }),
        })
    );
}

/// The bytes of another block read back for a block are refused, never validated as it.
#[test]
fn breaking_a_spilled_copy_of_another_block_is_refused_at_its_read_back() {
    let chain = RegtestChain::with_spends();
    let other_bytes = block_bytes_at(&chain, 6);
    let block_hash = our_block_hash(chain.blocks[5].block_hash());
    let directory = SpillDirectory::new("spill-other");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let spilled = spill.write(&other_bytes).unwrap();

    let refused = read_back_spilled(&mut spill, spilled, block_hash, 5);

    assert_eq!(
        refused.err(),
        Some(DownloadError::SpillFault {
            height: 5,
            block_hash,
            cause: SpillFaultCause::OtherBytes,
        })
    );
}

/// The blocks a batch hands over decoded, all still to be taken by the validation: one per block of
/// the batch.
fn decoded_count_of(batch: &ReceivedBatch) -> usize {
    let decoded_blocks = batch.decoded_blocks.as_ref().unwrap();
    assert_eq!(decoded_blocks.len(), batch.batch.len());
    assert_eq!(decoded_blocks.remaining_count(), decoded_blocks.len());
    decoded_blocks.len()
}

/// Each batch carries its blocks decoded, one per block.
#[test]
fn passing_each_batch_carries_its_blocks_decoded_once() {
    let chain = RegtestChain::with_spends();
    let block_count = chain.blocks.len() - 1;

    let (batches, failure) = download(
        &chain,
        blocks_after_genesis(&chain, regtest_facts(block_count)),
    );

    assert_eq!(failure, None);
    let mut handed_over = 0;
    for batch in &batches {
        handed_over += decoded_count_of(batch);
    }
    assert_eq!(handed_over, block_count);
}

/// A block whose coinbase claims another height breaks BIP34 on receipt: the blocks before it are
/// handed over, then its refusal with the reason, and it never is.
#[test]
fn breaking_a_block_breaking_bip34_ends_the_batches_after_the_blocks_before_it() {
    let mut chain = RegtestChain::with_spends();
    let refused_height = chain.tip_height() + 1;
    chain.mine_claiming_height(refused_height + 1);
    let block_count = chain.blocks.len() - 1;

    let (batches, failure) = download(
        &chain,
        blocks_after_genesis(&chain, regtest_facts(block_count)),
    );

    let mut handed_over = 0;
    for batch in &batches {
        handed_over += batch.batch.len();
    }
    assert_eq!(handed_over, block_count - 1);
    let Some(CheckedDownloadError::Refused(refusal)) = failure else {
        panic!("not refused on receipt: {failure:?}");
    };
    let ReceiptRefusal::RuleBroken { height, .. } = &refusal else {
        panic!("not a rule broken: {refusal:?}");
    };
    assert_eq!(*height, refused_height);
    assert_eq!(refusal.reason(), Some("bad-cb-height"));
}

/// The same block downloaded as the genesis block is (without contextual facts) passes: the rules
/// are not run where the node does not run them.
#[test]
fn neutral_without_contextual_facts_the_same_block_passes() {
    let mut chain = RegtestChain::with_spends();
    chain.mine_claiming_height(chain.tip_height() + 2);
    let block_count = chain.blocks.len() - 1;

    let (batches, failure) = download(
        &chain,
        blocks_after_genesis(&chain, ContextOnReceipt::GenesisBlock),
    );

    assert_eq!(failure, None);
    let mut handed_over = 0;
    for batch in &batches {
        handed_over += batch.batch.len();
    }
    assert_eq!(handed_over, block_count);
}

/// Contextual facts missing for a block are a fault of the node, named with its height, never a
/// block checked without its rules.
#[test]
fn inverse_facts_missing_for_a_block_stop_the_download_as_the_nodes_fault() {
    let chain = RegtestChain::with_spends();

    let (_, failure) = download(&chain, blocks_after_genesis(&chain, regtest_facts(0)));

    let missing = DownloadError::MissingContext { height: 1 };
    assert_eq!(failure, Some(CheckedDownloadError::Download(missing)));
}

/// The validation takes every block handed over decoded, none is decoded a second time, and the set
/// reached is the chain's.
#[test]
fn derived_the_validation_takes_every_decoded_block_and_reaches_the_chains_set() {
    let chain = RegtestChain::with_spends();
    let block_count = chain.blocks.len() - 1;
    let (batches, failure) = download(
        &chain,
        blocks_after_genesis(&chain, regtest_facts(block_count)),
    );
    assert_eq!(failure, None);
    let verifier = ScriptVerifier::new();
    let genesis_bytes = bitcoin::consensus::serialize(&chain.blocks[0]);
    let mut validator = ChainValidator::starting_at_genesis(
        PreparedSet::new(),
        &genesis_bytes,
        ChainName::Regtest.parameters(),
        &verifier,
        test_options(2).assembly.pipeline,
    )
    .unwrap()
    .with_receipt_checks(ReceiptChecks::MerkleRootAndWitnessCommitment);

    for batch in &batches {
        let decoded_blocks = batch.decoded_blocks.as_ref().unwrap();
        validator
            .validate_batch(batch, UndoRetention::Keep)
            .unwrap();
        assert_eq!(decoded_blocks.remaining_count(), 0);
    }

    let set = validator.finish().unwrap().set;
    assert_eq!(coins_of_set(&set), expected_coins(&chain.blocks));
}
