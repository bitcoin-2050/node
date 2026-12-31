//! The transaction index on a regtest chain stored in a real block store: the index's thread
//! follows the published chain, as the node runs it.

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::{
    Block, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, TransactionEncoding,
    TransactionInput, TransactionOutput, Witness,
};
use serde_json::json;

use super::runs::{PlaceRecord, RunError, run_file_name};
use super::*;
use crate::chain::ChainName;
use crate::chain_work::ChainWork;
use crate::clock::Instant;
use crate::mempool::Mempool;
use crate::mempool::options::MempoolOptions;
use crate::mempool::service::{SharedMempool, mempool_channel};
use crate::rpc::context::RpcContext;
use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
use crate::rpc::table::MethodTable;
use crate::services::chain_view::{ChainPlace, OffChainStatus};
use crate::storage::NodeStorage;
use crate::test_blocks::{genesis_bytes, spend_of_seed};

/// How long a test waits for the index's thread to reach the tip.
const SYNC_DEADLINE: Duration = Duration::from_secs(20);
/// Far more than a command needs to come to the mempool.
const TIME_TO_REACH_THE_MEMPOOL: Duration = Duration::from_millis(300);

fn scratch_directory(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let number = COUNTER.fetch_add(1, Ordering::Relaxed);
    let directory = crate::test_folders::own_folder().join(format!(
        "bitcoin2050-txindex-{name}-{}-{number}",
        std::process::id()
    ));
    drop(std::fs::remove_dir_all(&directory));
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// A coinbase distinct for each height and branch.
fn coinbase_of(height: u32, branch: u8) -> Transaction {
    let mut script_sig = height.to_le_bytes().to_vec();
    script_sig.push(branch);
    Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::ZERO),
                output_index: u32::MAX,
            },
            script_sig,
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(5_000_000_000),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

/// The block at `height` on `previous`, of the branch `branch`, with `spends`.
fn block_on(previous: &Block, height: u32, branch: u8, spends: &[u8]) -> Block {
    let header = BlockHeader {
        version: 4,
        previous_block_hash: previous.header.block_hash(),
        merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([branch; 32])),
        time: 1_700_000_000 + height,
        bits: 0x207f_ffff,
        nonce: height,
    };
    let mut transactions = vec![coinbase_of(height, branch)];
    for seed in spends {
        transactions.push(spend_of_seed(*seed));
    }
    Block {
        header,
        transactions,
    }
}

/// Regtest's genesis block, then a block for each list of spends.
fn chain_of(spends_by_height: &[&[u8]], branch: u8) -> Vec<Block> {
    let mut blocks = vec![Block::decode_exact(&genesis_bytes()).unwrap()];
    for (index, spends) in spends_by_height.iter().enumerate() {
        let height = u32::try_from(index + 1).unwrap();
        let next = block_on(blocks.last().unwrap(), height, branch, spends);
        blocks.push(next);
    }
    blocks
}

/// The blocks stored, the first one at `first_height`; their entries, placed at `place`.
fn store(
    storage: &mut NodeStorage,
    blocks: &[Block],
    first_height: u32,
    place: ChainPlace,
) -> Vec<ChainEntry> {
    let mut entries = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        let height = first_height + u32::try_from(index).unwrap();
        let block_hash = block.header.block_hash();
        storage.add_header(height, block.header);
        let count = u32::try_from(block.transactions.len()).unwrap();
        let bytes = block.encode(TransactionEncoding::WithWitness);
        storage.store_block(&block_hash, &bytes, count).unwrap();
    }
    storage.flush().unwrap();
    for (index, block) in blocks.iter().enumerate() {
        let height = first_height + u32::try_from(index).unwrap();
        let block_hash = block.header.block_hash();
        let stored = storage.index().entry(&block_hash).unwrap();
        entries.push(ChainEntry {
            block_hash,
            header: block.header,
            height,
            chain_work: ChainWork::from_u128(u128::from(height) + 1),
            transaction_count: u32::try_from(block.transactions.len()).unwrap(),
            block_position: stored.block_position,
            undo_position: None,
            place,
        });
    }
    entries
}

/// A node's storage and published chain holding `blocks` as its active chain.
struct TestNode {
    directory: PathBuf,
    storage: NodeStorage,
    published: PublishedChain,
    entries: Vec<ChainEntry>,
}

fn node_with(name: &str, blocks: &[Block]) -> TestNode {
    let directory = scratch_directory(name);
    let mut storage = NodeStorage::open(&directory.join("blocks"), NetworkMagic::REGTEST).unwrap();
    let entries = store(&mut storage, blocks, 0, ChainPlace::Active);
    let published = PublishedChain::new(ChainName::Regtest, Some(storage.block_reader()));
    published.publish_all(&entries, Vec::new());
    TestNode {
        directory,
        storage,
        published,
        entries,
    }
}

impl TestNode {
    fn index_directory(&self) -> PathBuf {
        self.directory.join(INDEX_DIRECTORY)
    }

    fn tip(&self) -> ChainEntry {
        self.published.tip().unwrap()
    }
}

/// Waits until the index's best block is `tip`.
fn wait_for_tip(index: &TransactionIndex, tip: &ChainEntry) {
    let deadline = Instant::now() + SYNC_DEADLINE;
    while index.progress.best().map(|(hash, _)| hash) != Some(tip.block_hash) {
        assert!(Instant::now() < deadline, "the index never reached the tip");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn txid_of_seed(seed: u8) -> Txid {
    spend_of_seed(seed).txid()
}

#[test]
fn passing_a_confirmed_transaction_is_found_in_its_block() {
    let blocks = chain_of(&[&[1, 2], &[3], &[4, 5, 6]], 0);
    let node = node_with("found", &blocks);

    let running =
        RunningTransactionIndex::start(&node.index_directory(), node.published.clone()).unwrap();
    wait_for_tip(&running.index, &node.tip());

    let found = running
        .index
        .find(&txid_of_seed(5), &node.published)
        .unwrap()
        .unwrap();
    assert_eq!(found.transaction, spend_of_seed(5));
    assert_eq!(found.entry.height, 3);
    assert_eq!(found.entry.block_hash, node.entries[3].block_hash);
    assert!(running.index.summary().is_synced);
    running.stop().unwrap();
}

#[test]
fn passing_a_coinbase_above_the_genesis_block_is_indexed() {
    let blocks = chain_of(&[&[1], &[2]], 0);
    let node = node_with("coinbase", &blocks);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();

    for entry in &node.entries {
        let bytes = node.published.read_block(entry).unwrap();
        let records = records_of_block(entry.height, &bytes).unwrap();
        index.append_block(entry, records).unwrap();
    }

    let coinbase_txid = coinbase_of(2, 0).txid();
    let found = index
        .find(&coinbase_txid, &node.published)
        .unwrap()
        .unwrap();
    assert_eq!(found.entry.height, 2);
}

#[test]
fn breaking_a_transaction_never_confirmed_is_not_found() {
    let blocks = chain_of(&[&[1], &[2]], 0);
    let node = node_with("absent", &blocks);
    let running =
        RunningTransactionIndex::start(&node.index_directory(), node.published.clone()).unwrap();
    wait_for_tip(&running.index, &node.tip());

    let found = running
        .index
        .find(&txid_of_seed(99), &node.published)
        .unwrap();

    assert!(found.is_none());
    running.stop().unwrap();
}

#[test]
fn breaking_a_record_sharing_the_prefix_never_answers_for_another_transaction() {
    let blocks = chain_of(&[&[1, 2]], 0);
    let node = node_with("shared-prefix", &blocks);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();
    let wanted = txid_of_seed(7);
    // A record with the key of `wanted` pointing at the spend of seed 1 (height 1, position 1):
    // what two txids sharing their first eight bytes would leave.
    let forged = PlaceRecord {
        key: key_of(&wanted),
        height: 1,
        position: 1,
    };

    index.append_block(&node.entries[1], vec![forged]).unwrap();

    assert!(index.find(&wanted, &node.published).unwrap().is_none());
}

/// The node announces its shutdown well before it stops the index, whose thread ends then instead
/// of looking at the same tip again and again.
#[test]
fn derived_the_index_stops_following_when_the_node_shuts_down() {
    let blocks = chain_of(&[&[1], &[2]], 0);
    let node = node_with("shutdown", &blocks);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();
    let never_stopped = AtomicBool::new(false);
    node.published.announce_shutdown();

    follow::follow_chain(&index, &node.published, &never_stopped).unwrap();

    let best = index.progress.best().map(|(block_hash, _)| block_hash);
    assert_eq!(best, Some(node.tip().block_hash));
}

#[test]
fn neutral_the_genesis_coinbase_is_not_indexed() {
    let genesis = Block::decode_exact(&genesis_bytes()).unwrap();

    let records = records_of_block(0, &genesis_bytes()).unwrap();

    assert_eq!(records, Vec::new());
    let blocks = chain_of(&[&[1]], 0);
    let node = node_with("genesis", &blocks);
    let running =
        RunningTransactionIndex::start(&node.index_directory(), node.published.clone()).unwrap();
    wait_for_tip(&running.index, &node.tip());
    let genesis_coinbase = genesis.transactions[0].txid();
    assert!(
        running
            .index
            .find(&genesis_coinbase, &node.published)
            .unwrap()
            .is_none()
    );
    running.stop().unwrap();
}

#[test]
fn neutral_bytes_that_are_not_a_block_give_no_records() {
    let mut cut = genesis_bytes();
    cut.truncate(cut.len() - 1);

    assert_eq!(records_of_block(1, &cut), None);
    assert_eq!(records_of_block(1, &[0_u8; 10]), None);
}

#[test]
fn inverse_a_stopped_index_reopens_with_its_best_block_and_its_records() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("reopen", &blocks);
    let running =
        RunningTransactionIndex::start(&node.index_directory(), node.published.clone()).unwrap();
    wait_for_tip(&running.index, &node.tip());
    running.stop().unwrap();

    let reopened = TransactionIndex::open(&node.index_directory()).unwrap();

    assert_eq!(
        reopened.progress.best(),
        Some((node.tip().block_hash, node.tip().height))
    );
    let found = reopened.find(&txid_of_seed(2), &node.published).unwrap();
    assert_eq!(found.unwrap().entry.height, 2);
    assert_eq!(reopened.run_count(), 1);
}

#[test]
fn inverse_after_a_reorganisation_only_the_active_branch_answers() {
    let first_branch = chain_of(&[&[1], &[2], &[3]], 0);
    let mut node = node_with("reorg", &first_branch);
    let running =
        RunningTransactionIndex::start(&node.index_directory(), node.published.clone()).unwrap();
    wait_for_tip(&running.index, &node.tip());
    // A branch from height 1: heights 2 to 4, holding seeds 2 (again) and 8, 9.
    let mut second_branch = vec![first_branch[1].clone()];
    for (offset, spends) in [&[2_u8][..], &[8], &[9]].iter().enumerate() {
        let height = u32::try_from(offset + 2).unwrap();
        let next = block_on(second_branch.last().unwrap(), height, 1, spends);
        second_branch.push(next);
    }
    let new_entries = store(
        &mut node.storage,
        &second_branch[1..],
        2,
        ChainPlace::Active,
    );
    let mut active: Vec<ChainEntry> = node.entries[..2].to_vec();
    active.extend(new_entries);
    let mut left: Vec<ChainEntry> = node.entries[2..].to_vec();
    for entry in &mut left {
        entry.place = ChainPlace::OffChain(OffChainStatus::ValidFork);
    }
    node.published.publish_all(&active, left);

    let new_tip = node.tip();
    wait_for_tip(&running.index, &new_tip);

    let index = &running.index;
    assert!(
        index
            .find(&txid_of_seed(3), &node.published)
            .unwrap()
            .is_none()
    );
    let found_again = index
        .find(&txid_of_seed(2), &node.published)
        .unwrap()
        .unwrap();
    assert_eq!(found_again.entry.block_hash, active[2].block_hash);
    let found_new = index
        .find(&txid_of_seed(9), &node.published)
        .unwrap()
        .unwrap();
    assert_eq!(found_new.entry.height, 4);
    running.stop().unwrap();
}

#[test]
fn derived_four_runs_of_one_tier_merge_into_one_that_still_answers() {
    let blocks = chain_of(&[&[1], &[2], &[3], &[4]], 0);
    let node = node_with("merge", &blocks);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();

    for entry in &node.entries {
        let bytes = node.published.read_block(entry).unwrap();
        index
            .append_block(entry, records_of_block(entry.height, &bytes).unwrap())
            .unwrap();
        index.flush().unwrap();
    }

    // The genesis block wrote no run; heights 1 to 4 wrote four, merged into one.
    assert_eq!(index.run_count(), 1);
    for seed in 1..=4 {
        let found = index.find(&txid_of_seed(seed), &node.published).unwrap();
        assert_eq!(found.unwrap().entry.height, u32::from(seed));
    }
    let left_files = std::fs::read_dir(node.index_directory()).unwrap().count();
    assert_eq!(left_files, 1);
}

#[test]
fn derived_the_tiers_grow_by_the_fan_in() {
    let records_per_run = RECORDS_PER_RUN as u64;
    let fan_in = MERGE_FAN_IN as u64;

    assert_eq!(tier_of(1), 0);
    assert_eq!(tier_of(records_per_run), 0);
    assert_eq!(tier_of(records_per_run + 1), 1);
    assert_eq!(tier_of(records_per_run * fan_in), 1);
    assert_eq!(tier_of(records_per_run * fan_in + 1), 2);
}

#[test]
fn derived_the_runs_a_crash_left_are_deleted_at_the_opening() {
    let blocks = chain_of(&[&[1], &[2]], 0);
    let node = node_with("recovery", &blocks);
    let directory = node.index_directory();
    let index = TransactionIndex::open(&directory).unwrap();
    for entry in &node.entries {
        let bytes = node.published.read_block(entry).unwrap();
        index
            .append_block(entry, records_of_block(entry.height, &bytes).unwrap())
            .unwrap();
        index.flush().unwrap();
    }
    drop(index);
    // A half-written run, and a damaged run newer than the good ones.
    std::fs::write(directory.join("run-0000000099.partial"), b"cut").unwrap();
    std::fs::write(directory.join(run_file_name(100)), b"damaged").unwrap();

    let reopened = TransactionIndex::open(&directory).unwrap();

    assert_eq!(reopened.run_count(), 2);
    assert!(!directory.join("run-0000000099.partial").exists());
    assert!(!directory.join(run_file_name(100)).exists());
    assert_eq!(reopened.progress.best().map(|(_, height)| height), Some(2));
    let next = reopened.next_sequence.load(Ordering::Relaxed);
    assert_eq!(next, 3, "right after those that are kept");
}

#[test]
fn derived_a_run_a_merge_replaced_is_deleted_at_the_opening() {
    let blocks = chain_of(&[&[1], &[2], &[3], &[4]], 0);
    let node = node_with("replaced", &blocks);
    let directory = node.index_directory();
    let index = TransactionIndex::open(&directory).unwrap();
    for entry in &node.entries {
        let bytes = node.published.read_block(entry).unwrap();
        index
            .append_block(entry, records_of_block(entry.height, &bytes).unwrap())
            .unwrap();
        index.flush().unwrap();
    }
    drop(index);
    // The run of height 1 put back, as if the crash came before the merge deleted it.
    let first_run = directory.join(run_file_name(1));
    std::fs::write(
        &first_run,
        std::fs::read(directory.join(run_file_name(5))).unwrap(),
    )
    .unwrap();
    assert!(first_run.exists());

    let reopened = TransactionIndex::open(&directory).unwrap();

    assert_eq!(reopened.run_count(), 1);
    assert!(!first_run.exists());
}

/// An index whose records of `blocks` lie in runs of the disk, one for each block above the genesis block, never merged;
/// closed.
fn runs_on_disk(node: &TestNode) {
    let index = TransactionIndex::open(&node.index_directory()).unwrap();
    for entry in &node.entries {
        let bytes = node.published.read_block(entry).unwrap();
        let records = records_of_block(entry.height, &bytes).unwrap();
        index.append_block(entry, records).unwrap();
        index.flush().unwrap();
    }
}

/// Changes one bit of the first record of the run of `sequence`.
fn damage_the_run(node: &TestNode, sequence: u64) {
    let path = node.index_directory().join(run_file_name(sequence));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[runs::HEADER_SIZE_BYTES + 3] ^= 0x10;
    std::fs::write(&path, bytes).unwrap();
}

/// Waits until the index is synced again and finds the transaction of `seed`.
fn wait_until_found(index: &TransactionIndex, node: &TestNode, seed: u8) -> IndexedTransaction {
    let deadline = Instant::now() + SYNC_DEADLINE;
    loop {
        let found = index.find(&txid_of_seed(seed), &node.published);
        if let Ok(Some(found)) = found
            && index.summary().is_synced
        {
            return found;
        }
        assert!(Instant::now() < deadline, "the index never mended itself");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A record changed by the disk is an error that names the run. It is never the answer "no block confirms it".
#[test]
fn breaking_a_record_that_the_disk_changed_is_an_error_and_never_an_absence() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("damaged-absence", &blocks);
    runs_on_disk(&node);
    damage_the_run(&node, 2);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();

    let refused = index.find(&txid_of_seed(2), &node.published);

    match refused {
        Err(TransactionIndexError::Run(RunError::Damaged { path, .. })) => {
            assert_eq!(path, node.index_directory().join(run_file_name(2)));
        }
        other => panic!("expected a damaged run, got {other:?}"),
    }
}

/// From the search that meets the damage on, the index says itself behind: whoever waits for it to be whole again waits
/// for the blocks to be indexed again.
#[test]
fn derived_an_index_that_met_a_damage_says_itself_behind_at_once() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("damaged-behind", &blocks);
    runs_on_disk(&node);
    damage_the_run(&node, 2);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();
    index
        .progress
        .set_best(index.progress.best(), TipReach::Reached);
    assert!(index.summary().is_synced);

    index.find(&txid_of_seed(2), &node.published).unwrap_err();

    assert!(!index.summary().is_synced);
    assert_eq!(index.summary().best_block_height, 3);
}

/// A transaction that no run holds reads every run: with one of them damaged, "it does not exist" would be a guess.
#[test]
fn breaking_an_absent_transaction_is_not_said_absent_over_a_damaged_run() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("damaged-guess", &blocks);
    runs_on_disk(&node);
    damage_the_run(&node, 2);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();

    let refused = index.find(&txid_of_seed(99), &node.published);

    assert!(matches!(
        refused,
        Err(TransactionIndexError::Run(RunError::Damaged { .. }))
    ));
}

/// A run is gone, whichever it is, the first one included: its blocks are indexed again, and every transaction is found.
#[test]
fn breaking_a_run_that_is_gone_is_made_again_whichever_it_is() {
    for gone in 1..=3_u64 {
        let blocks = chain_of(&[&[1], &[2], &[3]], 0);
        let node = node_with("run-gone", &blocks);
        runs_on_disk(&node);
        std::fs::remove_file(node.index_directory().join(run_file_name(gone))).unwrap();

        let running =
            RunningTransactionIndex::start(&node.index_directory(), node.published.clone())
                .unwrap();

        wait_for_tip(&running.index, &node.tip());
        for seed in [1, 2, 3] {
            let found = wait_until_found(&running.index, &node, seed);
            assert_eq!(found.entry.height, u32::from(seed), "run {gone} gone");
        }
        running.stop().unwrap();
    }
}

/// The chain changed branch: the run that has the first block of the new one is gone, and the one before it has the same height, of the branch that lost.
/// No height is missing, and a block is.
#[test]
fn breaking_a_run_that_is_gone_after_a_change_of_branch_is_made_again() {
    let first_branch = chain_of(&[&[1], &[3]], 0);
    let common = &first_branch[1];
    let next = block_on(common, 2, 1, &[2]);
    let last = block_on(&next, 3, 1, &[4]);
    let node = node_with("branch-run-gone", &first_branch);
    let of_the_branch = [first_branch[0].clone(), common.clone(), next, last];
    let after = node_with("branch-run-gone-after", &of_the_branch);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();
    let [first, second] = [&after.entries[2..3], &after.entries[3..]];
    for (chain, blocks_of_a_run) in [
        (&node, &node.entries[..]),
        (&after, first),
        (&after, second),
    ] {
        for entry in blocks_of_a_run {
            let bytes = chain.published.read_block(entry).unwrap();
            let records = records_of_block(entry.height, &bytes).unwrap();
            index.append_block(entry, records).unwrap();
        }
        index.flush().unwrap();
    }
    drop(index);
    std::fs::remove_file(node.index_directory().join(run_file_name(2))).unwrap();

    let running =
        RunningTransactionIndex::start(&node.index_directory(), after.published.clone()).unwrap();

    wait_for_tip(&running.index, &after.tip());
    for (seed, height) in [(1, 1), (2, 2), (4, 3)] {
        let found = wait_until_found(&running.index, &after, seed);
        assert_eq!(found.entry.height, height, "{seed}");
    }
    running.stop().unwrap();
}

/// Killed, the node starts again from its last state, under the last blocks indexed, and does not know them: the runs under it stay, and
/// only the others are made again.
#[test]
fn breaking_an_index_above_the_node_keeps_the_runs_under_it() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("killed", &blocks);
    runs_on_disk(&node);
    let restarted = node_with("killed-restarted", &blocks[..3]);
    let first_run = std::fs::read(node.index_directory().join(run_file_name(1))).unwrap();

    let running =
        RunningTransactionIndex::start(&node.index_directory(), restarted.published.clone())
            .unwrap();
    wait_for_tip(&running.index, &restarted.tip());

    assert_eq!(running.index.run_count(), 2);
    let found = running.index.find(&txid_of_seed(2), &restarted.published);
    assert_eq!(found.unwrap().unwrap().entry.height, 2);
    assert_eq!(
        std::fs::read(node.index_directory().join(run_file_name(1))).unwrap(),
        first_run
    );
    running.stop().unwrap();
}

/// Without the first run, no other one is kept: the index says itself empty, not whole.
#[test]
fn derived_nothing_is_indexed_above_a_first_run_that_is_gone() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("first-run-gone", &blocks);
    runs_on_disk(&node);
    std::fs::remove_file(node.index_directory().join(run_file_name(1))).unwrap();

    let index = TransactionIndex::open(&node.index_directory()).unwrap();

    assert_eq!(index.run_count(), 0);
    assert_eq!(index.progress.best(), None);
}

/// The run found damaged is forgotten with those that follow it, and the index says itself behind: the run before them
/// stays, and its transactions are found as before.
#[test]
fn neutral_the_runs_below_a_damaged_one_are_kept_and_answer_as_before() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("damaged-kept", &blocks);
    runs_on_disk(&node);
    damage_the_run(&node, 2);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();
    index
        .progress
        .set_best(index.progress.best(), TipReach::Reached);
    index.find(&txid_of_seed(3), &node.published).unwrap_err();

    index.forget_damaged_runs();

    assert_eq!(index.run_count(), 1);
    assert_eq!(
        index.summary(),
        IndexSummary {
            is_synced: false,
            best_block_height: 1
        }
    );
    let kept = index.find(&txid_of_seed(1), &node.published).unwrap();
    assert_eq!(kept.unwrap().entry.height, 1);
    let forgotten = index.find(&txid_of_seed(3), &node.published).unwrap();
    assert!(forgotten.is_none());
    let left_files = std::fs::read_dir(node.index_directory()).unwrap().count();
    assert_eq!(left_files, 1);
}

/// What `getrawtransaction` answers of the transaction of `seed`, which no mempool holds.
fn refusal_of_getrawtransaction(context: &RpcContext, seed: u8) -> String {
    let call = RpcCall {
        call_id: None,
        method: "getrawtransaction".to_owned(),
        params: json!([txid_of_seed(seed).as_hash().to_display_hex()]),
        version: JsonRpcVersion::Legacy,
    };
    MethodTable::standard()
        .execute(context, &call)
        .unwrap_err()
        .message
}

/// The index is whole when the command asks how far it is, and forgets the run of the transaction before the command
/// searches it: the answer is that the blocks are being indexed, never that the transaction does not exist. The mempool,
/// which the command looks at in between, is held meanwhile.
#[test]
fn breaking_a_run_forgotten_during_a_search_is_not_an_absence() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("forgotten-meanwhile", &blocks);
    runs_on_disk(&node);
    damage_the_run(&node, 2);
    let index = Arc::new(TransactionIndex::open(&node.index_directory()).unwrap());
    index
        .progress
        .set_best(index.progress.best(), TipReach::Reached);
    let mempool = SharedMempool::new(Mempool::new(MempoolOptions::default()));
    let (client, _requests) = mempool_channel(mempool.clone());
    let mut context = RpcContext::for_tests();
    context.chain = node.published.clone();
    context.transaction_index = Some(Arc::clone(&index));
    context.mempool = Some(client);

    let refusal = std::thread::scope(|scope| {
        let held = mempool.write();
        let command = scope.spawn(|| refusal_of_getrawtransaction(&context, 3));
        // A command later than this finds the index behind from the start, and gives the same answer.
        std::thread::sleep(TIME_TO_REACH_THE_MEMPOOL);
        index.find(&txid_of_seed(2), &node.published).unwrap_err();
        index.forget_damaged_runs();
        drop(held);
        command.join().unwrap()
    });

    assert!(
        refusal.contains("still in the process of being indexed"),
        "{refusal}"
    );
}

/// An index that nothing damaged forgets nothing, however often it is asked.
#[test]
fn neutral_a_whole_index_forgets_no_run() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("whole", &blocks);
    runs_on_disk(&node);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();
    for seed in [1, 2, 3, 99] {
        index.find(&txid_of_seed(seed), &node.published).unwrap();
    }

    index.forget_damaged_runs();

    assert_eq!(index.run_count(), 3);
    assert_eq!(index.progress.best().map(|(_, height)| height), Some(3));
}

/// The running index mends itself: asked for a transaction of a damaged run, it says the damage, then indexes the
/// blocks again and finds every transaction where it was.
#[test]
fn passing_a_running_index_makes_a_damaged_run_again() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("mended", &blocks);
    runs_on_disk(&node);
    damage_the_run(&node, 2);
    let running =
        RunningTransactionIndex::start(&node.index_directory(), node.published.clone()).unwrap();
    wait_for_tip(&running.index, &node.tip());

    let refused = running.index.find(&txid_of_seed(2), &node.published);

    assert!(matches!(
        refused,
        Err(TransactionIndexError::Run(RunError::Damaged { .. }))
    ));
    for seed in 1..=3 {
        let found = wait_until_found(&running.index, &node, seed);
        assert_eq!(found.entry.height, u32::from(seed));
    }
    running.stop().unwrap();
}

/// Damaged then mended, the index answers what it answered before the damage, and so does the one opened after it.
#[test]
fn inverse_a_mended_index_reopens_whole() {
    let blocks = chain_of(&[&[1], &[2], &[3]], 0);
    let node = node_with("mended-reopen", &blocks);
    runs_on_disk(&node);
    damage_the_run(&node, 1);
    let running =
        RunningTransactionIndex::start(&node.index_directory(), node.published.clone()).unwrap();
    wait_for_tip(&running.index, &node.tip());
    running
        .index
        .find(&txid_of_seed(1), &node.published)
        .unwrap_err();
    wait_until_found(&running.index, &node, 1);
    running.stop().unwrap();

    let reopened = TransactionIndex::open(&node.index_directory()).unwrap();

    assert_eq!(reopened.run_count(), 1);
    for seed in 1..=3 {
        let found = reopened.find(&txid_of_seed(seed), &node.published).unwrap();
        assert_eq!(found.unwrap().entry.height, u32::from(seed));
    }
}

/// A merge reads every record of its runs. When one of them is damaged, the index's thread forgets it and goes on: it
/// does not stop following the chain without a word.
#[test]
fn breaking_a_merge_over_a_damaged_run_does_not_stop_the_index() {
    const RECORDS_OF_A_BLOCK: usize = 2;
    let blocks = chain_of(&[&[1], &[2], &[3], &[4], &[5]], 0);
    let node = node_with("damaged-merge", &blocks);
    let directory = node.index_directory();
    let index = TransactionIndex::open_with_runs_of(&directory, RECORDS_OF_A_BLOCK).unwrap();
    for entry in &node.entries[..4] {
        let bytes = node.published.read_block(entry).unwrap();
        let records = records_of_block(entry.height, &bytes).unwrap();
        index.append_block(entry, records).unwrap();
    }
    assert_eq!(index.run_count(), 3);
    drop(index);
    damage_the_run(&node, 2);
    let reopened = TransactionIndex::open_with_runs_of(&directory, RECORDS_OF_A_BLOCK).unwrap();
    let stop_requested = AtomicBool::new(false);

    let followed = std::thread::scope(|scope| {
        let following =
            scope.spawn(|| follow::follow_chain(&reopened, &node.published, &stop_requested));
        // Nobody asks the index anything meanwhile: the merge alone meets the damage.
        let deadline = Instant::now() + SYNC_DEADLINE;
        while directory.join(run_file_name(2)).exists() {
            assert!(
                Instant::now() < deadline,
                "the damaged run was never forgotten"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        for seed in 1..=5 {
            wait_until_found(&reopened, &node, seed);
        }
        stop_requested.store(true, Ordering::Release);
        following.join().unwrap()
    });

    followed.unwrap();
}

/// A node that stops flushes its records, which may merge runs: a damaged one found then is forgotten before the next
/// start, which indexes its blocks again.
#[test]
fn inverse_a_stop_over_a_damaged_run_leaves_an_index_that_the_next_start_mends() {
    let blocks = chain_of(&[&[1], &[2], &[3], &[4]], 0);
    let node = node_with("damaged-stop", &blocks);
    let directory = node.index_directory();
    let index = TransactionIndex::open(&directory).unwrap();
    for entry in &node.entries[..4] {
        let bytes = node.published.read_block(entry).unwrap();
        let records = records_of_block(entry.height, &bytes).unwrap();
        index.append_block(entry, records).unwrap();
        index.flush().unwrap();
    }
    drop(index);
    damage_the_run(&node, 2);
    let running = RunningTransactionIndex::start(&directory, node.published.clone()).unwrap();
    wait_for_tip(&running.index, &node.tip());

    let stopped = running.stop();

    assert!(matches!(
        stopped,
        Err(TransactionIndexError::Run(RunError::Damaged { .. }))
    ));
    let left = TransactionIndex::open(&directory).unwrap();
    assert_eq!(left.progress.best().map(|(_, height)| height), Some(1));
    drop(left);
    let reopened = RunningTransactionIndex::start(&directory, node.published.clone()).unwrap();
    for seed in 1..=4 {
        let found = wait_until_found(&reopened.index, &node, seed);
        assert_eq!(found.entry.height, u32::from(seed));
    }
    reopened.stop().unwrap();
}

/// A block that cannot be read back says nothing of the transaction that the index places in it.
#[test]
fn breaking_a_block_that_cannot_be_read_is_an_error_and_never_an_absence() {
    let blocks = chain_of(&[&[1], &[2]], 0);
    let node = node_with("block-unread", &blocks);
    runs_on_disk(&node);
    let index = TransactionIndex::open(&node.index_directory()).unwrap();
    let mut entries = node.entries.clone();
    entries[2].block_position = None;
    node.published.publish_all(&entries, Vec::new());

    let refused = index.find(&txid_of_seed(2), &node.published);

    assert!(matches!(
        refused,
        Err(TransactionIndexError::Block { height: 2, .. })
    ));
}

/// The interfaces that read the index: `getrawtransaction` without a block, `getindexinfo` and REST
/// `tx`.
mod interfaces {
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::*;
    use crate::rpc::context::RpcContext;
    use crate::rpc::http::{HttpMethod, HttpRequest, HttpStatus, HttpVersion};
    use crate::rpc::json::Json;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall, RpcError, RpcErrorCode};
    use crate::rpc::table::MethodTable;

    fn call(context: &RpcContext, method: &str, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    /// An answer read back as `serde_json`, as a client reads it.
    fn value_of(answer: &Json) -> Value {
        serde_json::from_str(&answer.to_compact_string()).unwrap()
    }

    fn get(target: &str) -> HttpRequest {
        HttpRequest {
            method: HttpMethod::Get,
            target: target.to_owned(),
            version: HttpVersion::ONE_ONE,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// A node holding a chain with spends of seeds 1 to 3, its index synced, and the RPC context
    /// reading it; the running index, kept for its stop.
    fn indexed_node(name: &str) -> (TestNode, RpcContext, RunningTransactionIndex) {
        let blocks = chain_of(&[&[1], &[2, 3]], 0);
        let node = node_with(name, &blocks);
        let running =
            RunningTransactionIndex::start(&node.index_directory(), node.published.clone())
                .unwrap();
        wait_for_tip(&running.index, &node.tip());
        let (events, _receiver) = std::sync::mpsc::channel();
        let mut context = RpcContext::for_tests_on(node.published.clone(), events);
        context.transaction_index = Some(Arc::clone(&running.index));
        (node, context, running)
    }

    fn display_txid(seed: u8) -> String {
        txid_of_seed(seed).as_hash().to_display_hex()
    }

    #[test]
    fn passing_a_confirmed_transaction_is_found_without_its_block() {
        let (node, context, running) = indexed_node("rpc-found");

        let answer = call(&context, "getrawtransaction", json!([display_txid(3), 1])).unwrap();

        let answer = value_of(&answer);
        assert_eq!(answer["txid"], json!(display_txid(3)));
        assert_eq!(
            answer["blockhash"],
            json!(node.entries[2].block_hash.as_hash().to_display_hex())
        );
        assert_eq!(answer["confirmations"], json!(1));
        assert_eq!(answer.get("in_active_chain"), None);
        running.stop().unwrap();
    }

    /// Whoever followed the payment learns where it was, and that nothing confirms it any more.
    #[test]
    fn inverse_a_transaction_whose_block_left_is_told_with_no_confirmation() {
        let (node, context, running) = indexed_node("rpc-left");
        let mut left = node.entries[2];
        left.place = ChainPlace::OffChain(OffChainStatus::ValidFork);
        node.published.publish_all(&node.entries[..2], vec![left]);
        wait_for_tip(&running.index, &node.tip());

        let answer = call(&context, "getrawtransaction", json!([display_txid(3), 1])).unwrap();

        let answer = value_of(&answer);
        let left_hash = left.block_hash.as_hash().to_display_hex();
        assert_eq!(answer["txid"], json!(display_txid(3)));
        assert_eq!(answer["blockhash"], json!(left_hash));
        assert_eq!(answer["confirmations"], json!(0));
        assert_eq!(answer.get("blocktime"), None);
        running.stop().unwrap();
    }

    #[test]
    fn breaking_a_transaction_in_no_block_is_the_refusal_with_the_index() {
        let (_node, context, running) = indexed_node("rpc-absent");

        let refused = call(&context, "getrawtransaction", json!([display_txid(99)])).unwrap_err();

        assert_eq!(
            refused.message,
            "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."
        );
        running.stop().unwrap();
    }

    /// A node whose index has a damaged run, and no thread to mend it: what the interfaces say meanwhile.
    fn node_with_a_damaged_index(name: &str) -> (TestNode, RpcContext) {
        let blocks = chain_of(&[&[1], &[2, 3]], 0);
        let node = node_with(name, &blocks);
        runs_on_disk(&node);
        damage_the_run(&node, 2);
        let index = TransactionIndex::open(&node.index_directory()).unwrap();
        index
            .progress
            .set_best(index.progress.best(), TipReach::Reached);
        let (events, _receiver) = std::sync::mpsc::channel();
        let mut context = RpcContext::for_tests_on(node.published.clone(), events);
        context.transaction_index = Some(Arc::new(index));
        (node, context)
    }

    #[test]
    fn breaking_getrawtransaction_over_a_damaged_run_is_a_database_error() {
        let (node, context) = node_with_a_damaged_index("rpc-damaged");

        let refused = call(&context, "getrawtransaction", json!([display_txid(3)])).unwrap_err();

        assert_eq!(refused.code, RpcErrorCode::DatabaseError);
        let run = node.index_directory().join(run_file_name(2));
        assert!(
            refused.message.starts_with(&format!(
                "transaction index run {}: the disk does not give back what was written at byte 68.",
                run.display()
            )),
            "{}",
            refused.message
        );
    }

    #[test]
    fn breaking_rest_over_a_damaged_run_is_an_error_of_the_server() {
        let (_node, context) = node_with_a_damaged_index("rest-damaged");

        let reply = crate::rest::answer(
            &context,
            &get(&format!("/rest/tx/{}.json", display_txid(3))),
        );

        assert_eq!(reply.status, HttpStatus::InternalServerError);
        let body = String::from_utf8(reply.body).unwrap();
        assert!(body.starts_with("transaction index run "), "{body}");
    }

    /// Once the damaged run is forgotten, its transactions are "still being indexed", as on a node that catches up: they
    /// are not said to exist nowhere.
    #[test]
    fn derived_a_transaction_of_a_forgotten_run_is_still_being_indexed() {
        let (_node, context) = node_with_a_damaged_index("rpc-forgotten");
        call(&context, "getrawtransaction", json!([display_txid(3)])).unwrap_err();
        let index = context.transaction_index.as_deref().unwrap();

        index.forget_damaged_runs();

        let refused = call(&context, "getrawtransaction", json!([display_txid(3)])).unwrap_err();
        assert_eq!(
            refused.message,
            "No such mempool transaction. Blockchain transactions are still in the process of being indexed. Use gettransaction for wallet transactions."
        );
        let info = value_of(&call(&context, "getindexinfo", json!(["txindex"])).unwrap());
        assert_eq!(
            info,
            json!({"txindex": {"synced": false, "best_block_height": 1}})
        );
    }

    #[test]
    fn neutral_without_the_index_the_answer_names_txindex_as_before() {
        let (_node, mut context, running) = indexed_node("rpc-without");
        context.transaction_index = None;

        let refused = call(&context, "getrawtransaction", json!([display_txid(3)])).unwrap_err();

        assert!(
            refused
                .message
                .starts_with("No such mempool transaction. Use -txindex")
        );
        running.stop().unwrap();
    }

    #[test]
    fn inverse_getindexinfo_lists_the_index_first_and_alone_when_named() {
        let (_node, context, running) = indexed_node("rpc-indexinfo");

        let all = value_of(&call(&context, "getindexinfo", json!([])).unwrap());
        let named = value_of(&call(&context, "getindexinfo", json!(["txindex"])).unwrap());
        let other = value_of(
            &call(
                &context,
                "getindexinfo",
                json!(["basic block filter index"]),
            )
            .unwrap(),
        );

        let expected = json!({"txindex": {"synced": true, "best_block_height": 2}});
        assert_eq!(all, expected);
        assert_eq!(named, expected);
        assert_eq!(other, json!({}));
        running.stop().unwrap();
    }

    #[test]
    fn derived_rest_names_the_block_before_the_hex() {
        let (node, context, running) = indexed_node("rest-tx");

        let reply = crate::rest::answer(
            &context,
            &get(&format!("/rest/tx/{}.json", display_txid(1))),
        );

        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        let block_hash = node.entries[1].block_hash.as_hash().to_display_hex();
        assert_eq!(body["blockhash"], json!(block_hash));
        let names: Vec<&String> = body.as_object().unwrap().keys().collect();
        let block_place = names.iter().position(|name| *name == "blockhash").unwrap();
        let hex_place = names.iter().position(|name| *name == "hex").unwrap();
        assert_eq!(hex_place, block_place + 1);
        running.stop().unwrap();
    }
}
