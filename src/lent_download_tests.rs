//! The background chainstate's download through the loan, served by a lender on its own thread as
//! the active chainstate's download serves it.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050_consensus::BlockHeight;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, OutPoint, SerializedAmount, Transaction, TransactionEncoding,
    TransactionInput, TransactionOutput, Witness, compute_merkle_root,
};
use bitcoin2050_validation::chain::{BatchLimits, BatchSource};

use super::LentDownload;
use crate::block_download::{
    BatchRoom, CheckpointHeights, DownloadError, DownloadStop, HeaderChainBlocks,
};
use crate::block_rules::{CheckedDownloadError, ReceiptRefusal};
use crate::block_spill::BlockSpill;
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::header_rules::network_parameters_of;
use crate::kept_blocks::KeptBlocks;
use crate::lent_blocks::{Delivery, LentBlocks, PeerLoad};
use crate::misbehaviour::DropCause;
use crate::peer_pool::PeerId;

/// Blocks of the test chain after the genesis block.
const BLOCK_COUNT: u32 = 6;
/// Seconds between two blocks of the test chain.
const BLOCK_SPACING_SECONDS: u32 = 600;
/// Regtest's easiest target.
const REGTEST_BITS: u32 = 0x207f_ffff;
/// BIP9's top bits.
const BLOCK_VERSION: i32 = 0x2000_0000;
/// Regtest's subsidy before its first halving.
const SUBSIDY_SATS: i64 = 5_000_000_000;
/// Batches large enough to hold the whole test chain.
const WHOLE_CHAIN_BATCHES: BatchLimits = BatchLimits {
    target_bytes: 1 << 30,
    max_blocks: 1 << 20,
};
/// Batch memory large enough to hold the whole test chain.
const WHOLE_CHAIN_MEMORY_BYTES: usize = 1 << 30;
/// How often the test lender runs a round.
const LENDER_ROUND_PAUSE: Duration = Duration::from_millis(1);
/// The budget of blocks in flight the test lender gives each peer.
const PER_PEER_LIMIT: usize = 16;

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

/// A coinbase whose script pushes `pushed_height` (BIP34), paying the subsidy to `OP_TRUE`.
fn coinbase_pushing(pushed_height: u32) -> Transaction {
    let mut script_sig = bitcoin2050_consensus::height_push(BlockHeight::new(pushed_height));
    script_sig.push(0x00);
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(SUBSIDY_SATS),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

/// The block on `parent` holding `coinbase` alone, mined at regtest's target.
fn mined_block(parent: &BlockHeader, coinbase: Transaction) -> Block {
    let merkle_root = compute_merkle_root(&[coinbase.txid()]).root();
    let mut header = BlockHeader {
        version: BLOCK_VERSION,
        previous_block_hash: parent.block_hash(),
        merkle_root,
        time: parent.time + BLOCK_SPACING_SECONDS,
        bits: REGTEST_BITS,
        nonce: 0,
    };
    while check_proof_of_work(&header, ChainName::Regtest.p2p_network()).is_err() {
        header.nonce += 1;
    }
    Block {
        header,
        transactions: vec![coinbase],
    }
}

/// A test chain: its header chain from the genesis block and each block's bytes by hash.
struct TestChain {
    header_chain: HeaderChain,
    payloads: HashMap<BlockHash, Vec<u8>>,
}

/// `BLOCK_COUNT` blocks on regtest's genesis block; the block at `bad_height`, if any, pushes
/// another height in its coinbase, against BIP34.
fn test_chain(bad_height: Option<u32>) -> TestChain {
    let network = ChainName::Regtest.p2p_network();
    let mut header_chain = HeaderChain::new(network);
    let mut payloads = HashMap::new();
    let mut parent = network.genesis_header();
    for height in 1..=BLOCK_COUNT {
        let pushed_height = if bad_height == Some(height) {
            height + 100
        } else {
            height
        };
        let block = mined_block(&parent, coinbase_pushing(pushed_height));
        header_chain.append(&[block.header]).unwrap();
        payloads.insert(
            block.header.block_hash(),
            block.encode(TransactionEncoding::WithWitness),
        );
        parent = block.header;
    }
    TestChain {
        header_chain,
        payloads,
    }
}

/// The download of the test chain's blocks through `loan`.
fn download_of<'chain>(
    loan: &LentBlocks,
    chain: &'chain TestChain,
    batch_limits: BatchLimits,
) -> LentDownload<'chain> {
    let blocks = HeaderChainBlocks {
        chain: ChainName::Regtest,
        header_chain: &chain.header_chain,
        network: network_parameters_of(ChainName::Regtest),
        first_height: 1,
        block_count: usize::try_from(BLOCK_COUNT).unwrap(),
    };
    LentDownload::along_header_chain(
        loan.clone(),
        blocks,
        batch_limits,
        BatchRoom::of_memory(WHOLE_CHAIN_MEMORY_BYTES),
    )
}

/// A lender on its own thread, serving the loan from two peers as the active download serves it:
/// peer 1 sends the copy `first_copies` holds for a block, when it holds one.
struct TestLender {
    is_stopping: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl TestLender {
    fn start(
        loan: &LentBlocks,
        payloads: HashMap<BlockHash, Vec<u8>>,
        first_copies: HashMap<BlockHash, Vec<u8>>,
    ) -> TestLender {
        let is_stopping = Arc::new(AtomicBool::new(false));
        let stop_seen = Arc::clone(&is_stopping);
        let loan = loan.clone();
        let thread = thread::spawn(move || {
            let loads = [peer(1), peer(2)].map(|lender_peer| PeerLoad {
                peer: lender_peer,
                active_in_flight: 0,
            });
            while !stop_seen.load(Ordering::Relaxed) {
                for request in loan.lend_round(&loads, PER_PEER_LIMIT, Instant::now()) {
                    for block_hash in request.block_hashes {
                        let first_copy = first_copies.get(&block_hash);
                        let copy = match first_copy {
                            Some(bad_copy) if request.peer == peer(1) => bad_copy,
                            Some(_) | None => &payloads[&block_hash],
                        };
                        let _delivery = loan.deliver(request.peer, copy.clone());
                    }
                }
                thread::sleep(LENDER_ROUND_PAUSE);
            }
        });
        TestLender {
            is_stopping,
            thread,
        }
    }

    fn stop(self) {
        self.is_stopping.store(true, Ordering::Relaxed);
        self.thread.join().unwrap();
    }
}

/// Every batch of `download` until it ends or fails: each batch's first height and its block
/// hashes, then the failure if one came.
fn drain(
    download: &mut LentDownload<'_>,
) -> (Vec<(u32, Vec<BlockHash>)>, Option<CheckedDownloadError>) {
    let mut batches = Vec::new();
    while let Some(next) = download.next_batch() {
        match next {
            Ok(received) => {
                let batch = &received.batch;
                batches.push((batch.first_height(), batch.block_hashes().to_vec()));
            }
            Err(failure) => return (batches, Some(failure)),
        }
    }
    (batches, None)
}

fn hashes_between(chain: &TestChain, first_height: u32, last_height: u32) -> Vec<BlockHash> {
    (first_height..=last_height)
        .map(|height| chain.header_chain.hash_at(height).unwrap())
        .collect()
}

/// The blocks a lender delivers reach the validation in one batch, in height order, as the active
/// download hands its own over.
#[test]
fn passing_the_lent_blocks_are_handed_over_in_height_order() {
    let chain = test_chain(None);
    let loan = LentBlocks::new();
    let lender = TestLender::start(&loan, chain.payloads.clone(), HashMap::new());
    let mut download = download_of(&loan, &chain, WHOLE_CHAIN_BATCHES);

    let (batches, failure) = drain(&mut download);
    lender.stop();

    assert_eq!(batches, vec![(1, hashes_between(&chain, 1, BLOCK_COUNT))]);
    assert!(failure.is_none());
    assert_eq!(loan.outstanding().block_count, 0);
}

/// Every block received waiting on disk, the batches are the same as from memory, and no file is
/// left once the download is over.
#[test]
fn neutral_blocks_that_wait_on_disk_make_the_same_batches() {
    let chain = test_chain(None);
    let directory =
        crate::test_folders::own_folder().join(format!("node-lent-spill-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let spill = BlockSpill::in_directory(&directory)
        .unwrap()
        .with_memory_budget_bytes(0);
    let loan = LentBlocks::new();
    loan.note_active_caught_up();
    let lender = TestLender::start(&loan, chain.payloads.clone(), HashMap::new());
    let mut download = download_of(&loan, &chain, WHOLE_CHAIN_BATCHES).spilling_to(spill);

    let (batches, failure) = drain(&mut download);
    lender.stop();
    drop(download);

    assert_eq!(batches, vec![(1, hashes_between(&chain, 1, BLOCK_COUNT))]);
    assert!(failure.is_none());
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The node's own download writes to the disk what the memory has no room for, and nothing else.
#[test]
fn derived_the_download_of_the_history_fills_its_memory_first() {
    let chain = test_chain(None);
    let directory =
        crate::test_folders::own_folder().join(format!("node-lent-fills-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let loan = LentBlocks::new();

    let download = download_of(&loan, &chain, WHOLE_CHAIN_BATCHES).spilling_in(&directory);

    assert!(download.ahead_writer.is_some());
    assert!(loan.fills_the_memory());
    drop(download);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// A directory that cannot hold the blocks, here a file, costs speed alone: the history goes on in
/// memory, with the same batches.
#[test]
fn breaking_a_directory_that_cannot_be_prepared_does_not_stop_the_history() {
    let chain = test_chain(None);
    let not_a_directory = crate::test_folders::own_folder()
        .join(format!("node-lent-no-directory-{}", std::process::id()));
    std::fs::write(&not_a_directory, b"a file").unwrap();
    let loan = LentBlocks::new();
    loan.note_active_caught_up();
    let lender = TestLender::start(&loan, chain.payloads.clone(), HashMap::new());
    let mut download =
        download_of(&loan, &chain, WHOLE_CHAIN_BATCHES).spilling_in(&not_a_directory);

    let (batches, failure) = drain(&mut download);
    lender.stop();

    assert!(download.ahead_writer.is_none());
    assert_eq!(batches, vec![(1, hashes_between(&chain, 1, BLOCK_COUNT))]);
    assert!(failure.is_none());
    std::fs::remove_file(&not_a_directory).unwrap();
}

/// A block that breaks a contextual rule is refused, as the active download refuses it: the blocks
/// before it first, then the reason; its sender is named to the lender.
#[test]
fn breaking_a_lent_block_against_bip34_is_refused_after_the_blocks_before_it() {
    let bad_height = 4;
    let chain = test_chain(Some(bad_height));
    let loan = LentBlocks::new();
    let lender = TestLender::start(&loan, chain.payloads.clone(), HashMap::new());
    let mut download = download_of(&loan, &chain, WHOLE_CHAIN_BATCHES);

    let (batches, failure) = drain(&mut download);
    lender.stop();

    assert_eq!(
        batches,
        vec![(1, hashes_between(&chain, 1, bad_height - 1))]
    );
    let Some(CheckedDownloadError::Refused(refusal)) = failure else {
        panic!("expected a refusal, got {failure:?}");
    };
    assert!(matches!(
        refusal,
        ReceiptRefusal::RuleBroken { height, .. } if height == bad_height
    ));
    assert_eq!(refusal.reason(), Some("bad-cb-height"));
    let bad_senders = loan.take_bad_senders();
    assert_eq!(bad_senders.len(), 1);
    assert!(matches!(
        &bad_senders[0],
        (sender, DropCause::BlockRuleBroken(named)) if *sender == peer(1) && *named == refusal
    ));
}

/// A copy that is not the block (here, its header and no transaction) changes nothing of what the
/// validation gets.
#[test]
fn neutral_a_bad_copy_is_asked_again_elsewhere_and_the_batches_are_unchanged() {
    let chain = test_chain(None);
    let third_hash = chain.header_chain.hash_at(3).unwrap();
    let header_only = chain.payloads[&third_hash][..80].to_vec();
    let first_copies = HashMap::from([(third_hash, header_only)]);
    let loan = LentBlocks::new();
    let lender = TestLender::start(&loan, chain.payloads.clone(), first_copies);
    let mut download = download_of(&loan, &chain, WHOLE_CHAIN_BATCHES);

    let (batches, failure) = drain(&mut download);
    lender.stop();

    assert_eq!(batches, vec![(1, hashes_between(&chain, 1, BLOCK_COUNT))]);
    assert!(failure.is_none());
    let bad_senders = loan.take_bad_senders();
    assert_eq!(bad_senders.len(), 1);
    assert!(matches!(
        &bad_senders[0],
        (sender, DropCause::Download(DownloadError::UndecodableBlock { height: 3, .. }))
            if *sender == peer(1)
    ));
}

/// The borrower's close, the other side of its wanting: a download whose loan was closed stops at
/// once with the exact error, and nothing is lent any more.
#[test]
fn inverse_a_closed_loan_stops_the_download_with_the_exact_error() {
    let chain = test_chain(None);
    let loan = LentBlocks::new();
    loan.close();
    let mut download = download_of(&loan, &chain, WHOLE_CHAIN_BATCHES);

    let (batches, failure) = drain(&mut download);

    assert_eq!(batches, Vec::new());
    assert!(matches!(
        failure,
        Some(CheckedDownloadError::Download(DownloadError::LoanClosed))
    ));
    let loads = [PeerLoad {
        peer: peer(1),
        active_in_flight: 0,
    }];
    assert_eq!(
        loan.lend_round(&loads, PER_PEER_LIMIT, Instant::now()),
        Vec::new()
    );
}

/// The batches close at the state's checkpoints, as the active download's: the state is written at
/// exactly those heights.
#[test]
fn derived_borrowed_batches_close_at_each_checkpoint() {
    let chain = test_chain(None);
    let loan = LentBlocks::new();
    let lender = TestLender::start(&loan, chain.payloads.clone(), HashMap::new());
    let every_two_blocks = CheckpointHeights::new(std::num::NonZeroUsize::new(2).unwrap(), 0);
    let mut download =
        download_of(&loan, &chain, WHOLE_CHAIN_BATCHES).closing_batches_at(every_two_blocks);

    let (batches, failure) = drain(&mut download);
    lender.stop();

    assert_eq!(
        batches,
        vec![
            (1, hashes_between(&chain, 1, 2)),
            (3, hashes_between(&chain, 3, 4)),
            (5, hashes_between(&chain, 5, 6)),
        ]
    );
    assert!(failure.is_none());
}

/// A node that stops while a block is missing keeps every block delivered: the next download asks
/// for the missing one alone, and hands them all over.
#[test]
fn inverse_the_blocks_delivered_around_a_hole_are_kept_over_a_stop() {
    const MISSING_HEIGHT: u32 = 3;
    let chain = test_chain(None);
    let directory =
        crate::test_folders::own_folder().join(format!("node-lent-stop-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let stop = DownloadStop {
        kept_blocks: Some(KeptBlocks::in_directory(&directory)),
        ..DownloadStop::default()
    };
    let loan = LentBlocks::new();
    let mut download = download_of(&loan, &chain, WHOLE_CHAIN_BATCHES).stopping_as(stop.clone());
    download.name_wanted_blocks().unwrap();
    for block_hash in loan.lend_to(peer(1), PER_PEER_LIMIT, Instant::now()) {
        if chain.header_chain.height_of(&block_hash) != Some(MISSING_HEIGHT) {
            let delivery = loan.deliver(peer(1), chain.payloads[&block_hash].clone());
            assert_eq!(delivery, Delivery::Taken);
        }
    }
    loan.ask_borrower_to_stop();

    let (batches, failure) = drain(&mut download);

    assert!(failure.is_none());
    assert_eq!(batches, Vec::new());
    assert_eq!(stop.stopped_at.last_height(), Some(0));

    let next_loan = LentBlocks::new();
    let next_stop = DownloadStop {
        kept_blocks: stop.kept_blocks,
        ..DownloadStop::default()
    };
    let mut next_download =
        download_of(&next_loan, &chain, WHOLE_CHAIN_BATCHES).stopping_as(next_stop);
    next_download.name_wanted_blocks().unwrap();
    let asked = next_loan.lend_to(peer(2), PER_PEER_LIMIT, Instant::now());
    let missing_hash = chain.header_chain.hash_at(MISSING_HEIGHT).unwrap();
    assert_eq!(asked, vec![missing_hash]);
    let delivery = next_loan.deliver(peer(2), chain.payloads[&missing_hash].clone());
    assert_eq!(delivery, Delivery::Taken);
    let (next_batches, next_failure) = drain(&mut next_download);
    assert!(next_failure.is_none());
    assert_eq!(
        next_batches,
        vec![(1, hashes_between(&chain, 1, BLOCK_COUNT))]
    );
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The blocks that wait on disk are kept over a stop as those in memory, and the next start holds
/// none of them in memory past its budget: it asks for the missing one alone.
#[test]
fn inverse_the_blocks_on_disk_are_kept_over_a_stop_and_wait_on_disk_at_the_next_start() {
    const MISSING_HEIGHT: u32 = 3;
    let chain = test_chain(None);
    let directory = crate::test_folders::own_folder()
        .join(format!("node-lent-spill-stop-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let kept_blocks = Some(KeptBlocks::in_directory(&directory));
    let missing_hash = chain.header_chain.hash_at(MISSING_HEIGHT).unwrap();
    let spill_of_a_run = || {
        BlockSpill::in_directory(&directory)
            .unwrap()
            .with_memory_budget_bytes(0)
    };

    let loan = LentBlocks::new();
    loan.note_active_caught_up();
    let stop = DownloadStop {
        kept_blocks: kept_blocks.clone(),
        ..DownloadStop::default()
    };
    let mut download = download_of(&loan, &chain, WHOLE_CHAIN_BATCHES)
        .spilling_to(spill_of_a_run())
        .stopping_as(stop);
    download.name_wanted_blocks().unwrap();
    for block_hash in loan.lend_to(peer(1), PER_PEER_LIMIT, Instant::now()) {
        if block_hash != missing_hash {
            let delivery = loan.deliver(peer(1), chain.payloads[&block_hash].clone());
            assert_eq!(delivery, Delivery::Taken);
        }
    }
    loan.ask_borrower_to_stop();
    let (batches, failure) = drain(&mut download);
    drop(download);
    assert!(failure.is_none());
    assert_eq!(batches, Vec::new());

    let next_loan = LentBlocks::new();
    let next_stop = DownloadStop {
        kept_blocks,
        ..DownloadStop::default()
    };
    let mut next_download = download_of(&next_loan, &chain, WHOLE_CHAIN_BATCHES)
        .spilling_to(spill_of_a_run())
        .stopping_as(next_stop);
    assert_eq!(next_download.kept_copies.memory_bytes(), 0);
    next_download.name_wanted_blocks().unwrap();
    let asked = next_loan.lend_to(peer(2), PER_PEER_LIMIT, Instant::now());
    assert_eq!(asked, vec![missing_hash]);
    let delivery = next_loan.deliver(peer(2), chain.payloads[&missing_hash].clone());
    assert_eq!(delivery, Delivery::Taken);
    let (next_batches, next_failure) = drain(&mut next_download);
    drop(next_download);

    assert!(next_failure.is_none());
    assert_eq!(
        next_batches,
        vec![(1, hashes_between(&chain, 1, BLOCK_COUNT))]
    );
    std::fs::remove_dir_all(&directory).unwrap();
}
