use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bitcoin2050_primitives::{
    Block, BlockHash, Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput,
    TransactionOutput, Txid, Witness,
};
use bitcoin2050_utxo_store::Coin;

use super::block_change::{BlockChange, ChainPosition};
use super::files::{BEST_FILE_NAME, BestBlock, IndexFiles, Kept};
use super::follow::{Follower, sets_after};
use super::*;
use crate::chain::ChainName;
use crate::chain_work::ChainWork;
use crate::index_progress::{TIP_POLL, TipReach};
use crate::rpc::coin_stats::MuHash;
use crate::services::chain_view::{OffChainStatus, PruneLockHolder, PruneMode};
use crate::system_files::write_all_at;
use crate::test_blocks::{chain_without_data, genesis_header};
use crate::test_branches::{Branch, ForkedChain};

const SUBSIDY_SATS: u64 = 5_000_000_000;
const ANYONE_CAN_SPEND: [u8; 1] = [0x51];
const NOBODY_SPENDS: [u8; 2] = [0x6a, 0x00];

fn scratch_directory(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder()
        .join(format!("node-coin-stats-{name}-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&directory));
    directory
}

fn hash_of(byte: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
}

fn transaction(spent: &[OutPoint], outputs: &[(u64, &[u8])]) -> Transaction {
    let mut inputs = Vec::new();
    for previous_output in spent {
        inputs.push(TransactionInput {
            previous_output: *previous_output,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        });
    }
    let mut created = Vec::new();
    for (amount_sats, script) in outputs {
        created.push(TransactionOutput {
            value: SerializedAmount(i64::try_from(*amount_sats).unwrap()),
            script_pubkey: (*script).into(),
        });
    }
    Transaction {
        version: 2,
        inputs,
        outputs: created,
        lock_time: 0,
    }
}

fn outpoint_of(byte: u8) -> OutPoint {
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([byte; 32])),
        output_index: 0,
    }
}

fn coin_of(amount_sats: u64) -> Coin {
    Coin {
        height: 1,
        is_coinbase: false,
        amount_sats,
        script_pubkey: ANYONE_CAN_SPEND.as_slice().into(),
    }
}

fn block_of(transactions: Vec<Transaction>) -> Block {
    Block {
        header: genesis_header(),
        transactions,
    }
}

fn position_at(height: u32, chain: ChainName) -> ChainPosition {
    ChainPosition {
        chain,
        height,
        block_hash: hash_of(u8::try_from(height).unwrap_or(u8::MAX)),
    }
}

/// A block whose coinbase takes `coinbase_sats`, and whose one payment spends a coin of 1,000 satoshis: 600 to
/// anyone, 300 to nobody, 100 of fees.
fn paying_block(coinbase_sats: u64) -> Block {
    block_of(vec![
        transaction(
            &[OutPoint::NULL],
            &[(coinbase_sats, &ANYONE_CAN_SPEND), (0, &NOBODY_SPENDS)],
        ),
        transaction(
            &[outpoint_of(9)],
            &[(600, &ANYONE_CAN_SPEND), (300, &NOBODY_SPENDS)],
        ),
    ])
}

/// The change of a block that creates one coin of `amount_sats`, the subsidy left aside.
fn change_that_creates(height: u32, amount_sats: u64) -> BlockChange {
    let block = block_of(vec![transaction(
        &[OutPoint::NULL],
        &[(amount_sats, &ANYONE_CAN_SPEND)],
    )]);
    BlockChange::of_block(&position_at(height, ChainName::Regtest), &block, &[]).unwrap()
}

/// The records of the blocks from the first one to `last_height`, and the set after each.
fn best_blocks_up_to(last_height: u32) -> Vec<BestBlock> {
    let mut blocks: Vec<BestBlock> = Vec::new();
    for height in 0..=last_height {
        let change = change_that_creates(height, 1_000 + u64::from(height));
        let previous = blocks.last();
        let before = previous.map_or_else(MuHash::new, |best| best.set.clone());
        let set = sets_after(before, std::slice::from_ref(&change))
            .unwrap()
            .remove(0);
        let previous = previous.map(|best| &best.record);
        let record = BlockRecord::after(previous, &change, set.finalize()).unwrap();
        blocks.push(BestBlock { record, set });
    }
    blocks
}

#[test]
fn passing_each_amount_of_a_block_is_counted_once() {
    let position = position_at(5, ChainName::Regtest);
    let block = paying_block(SUBSIDY_SATS + 60);

    let change = BlockChange::of_block(&position, &block, &[coin_of(1_000)]).unwrap();

    let expected = BlockAmounts {
        prevouts_spent: 1_000,
        coinbase: SUBSIDY_SATS + 60,
        new_outputs: 600,
        unspendables: Unspendables {
            genesis_block: 0,
            replaced_coinbase: 0,
            scripts: 300,
            unclaimed_rewards: 40,
        },
    };
    assert_eq!(change.amounts, expected);
    assert_eq!((change.created.count, change.spent.count), (2, 1));
}

/// The first block creates no coin, and the coinbase of block 91,722 of the main chain is replaced later: neither
/// enters the set.
#[test]
fn neutral_a_coinbase_that_nobody_can_spend_does_not_enter_the_set() {
    let replaced_hash = "00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e";
    let block = block_of(vec![transaction(
        &[OutPoint::NULL],
        &[(SUBSIDY_SATS, &ANYONE_CAN_SPEND)],
    )]);
    let first = position_at(0, ChainName::Mainnet);
    let replaced = ChainPosition {
        chain: ChainName::Mainnet,
        height: 91_722,
        block_hash: BlockHash::from_hash(replaced_hash.parse().unwrap()),
    };

    let of_first = BlockChange::of_block(&first, &block, &[]).unwrap();
    let of_replaced = BlockChange::of_block(&replaced, &block, &[]).unwrap();

    assert_eq!(of_first.created.count, 0);
    assert_eq!(of_first.amounts.unspendables.genesis_block, SUBSIDY_SATS);
    assert_eq!(of_replaced.created.count, 0);
    assert_eq!(
        of_replaced.amounts.unspendables.replaced_coinbase,
        SUBSIDY_SATS
    );
    assert_eq!(of_replaced.amounts.unspendables.unclaimed_rewards, 0);
}

#[test]
fn breaking_coins_that_are_not_those_of_the_block_give_no_change() {
    let position = position_at(5, ChainName::Regtest);
    let block = paying_block(SUBSIDY_SATS);
    let (one, too_small) = (coin_of(1_000), coin_of(10));

    assert_eq!(BlockChange::of_block(&position, &block, &[]), None);
    let two_coins = [one.clone(), one];
    assert_eq!(BlockChange::of_block(&position, &block, &two_coins), None);
    // It would pay out more than came in.
    assert_eq!(BlockChange::of_block(&position, &block, &[too_small]), None);
}

/// One division for many blocks gives the sets that one division for each gives.
#[test]
fn derived_the_blocks_of_a_batch_give_the_sets_they_give_one_by_one() {
    let mut changes = Vec::new();
    for height in 1..=9 {
        let block = paying_block(SUBSIDY_SATS + u64::from(height));
        let position = position_at(height, ChainName::Regtest);
        let mut spent = coin_of(1_000);
        spent.height = height;
        changes.push(BlockChange::of_block(&position, &block, &[spent]).unwrap());
    }

    let together = sets_after(MuHash::new(), &changes).unwrap();

    let mut set = MuHash::new();
    for (change, expected) in changes.iter().zip(&together) {
        set = sets_after(set, std::slice::from_ref(change))
            .unwrap()
            .remove(0);
        assert_eq!(&set, expected);
    }
}

/// A set that a coin entered and left has the hash of the set before.
#[test]
fn inverse_a_coin_taken_back_leaves_the_set_as_it_was() {
    let blocks = best_blocks_up_to(3);
    let change = change_that_creates(3, 1_003);

    let mut set = blocks[3].set.clone();
    set.insert_all(&change.created.set.inverse().unwrap());

    assert_eq!(set.finalize(), blocks[2].record.digest);
}

#[test]
fn passing_what_is_written_is_there_at_the_next_opening() {
    let directory = scratch_directory("reopened");
    let blocks = best_blocks_up_to(4);
    let mut files = IndexFiles::open(&directory).unwrap();
    for best in &blocks {
        files.write(&best.record).unwrap();
    }
    files.keep_gone(&blocks[4].record).unwrap();
    files.commit(&blocks[3]).unwrap();
    drop(files);

    let reopened = IndexFiles::open(&directory).unwrap();

    assert_eq!(reopened.best().unwrap(), Some(blocks[3].clone()));
    assert_eq!(reopened.record_at(2).unwrap(), Some(blocks[2].record));
    assert_eq!(reopened.record_at(5).unwrap(), None);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// A file damaged, or a record that is not the one the last commit names: the index starts again.
#[test]
fn breaking_files_that_do_not_agree_are_not_trusted() {
    let directory = scratch_directory("damaged");
    let blocks = best_blocks_up_to(2);
    let files = IndexFiles::open(&directory).unwrap();
    for best in &blocks {
        files.write(&best.record).unwrap();
    }
    files.commit(&blocks[2]).unwrap();
    assert!(files.best().unwrap().is_some());

    let mut other_record = blocks[2].record;
    other_record.output_count += 1;
    files.write(&other_record).unwrap();
    assert_eq!(files.best().unwrap(), None);

    files.write(&blocks[2].record).unwrap();
    let best_path = directory.join("best.dat");
    let mut bytes = std::fs::read(&best_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&best_path, bytes).unwrap();
    assert_eq!(files.best().unwrap(), None);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The entry of the block of `record`, at `place`.
fn entry_of(record: &BlockRecord, place: ChainPlace) -> ChainEntry {
    ChainEntry {
        block_hash: record.block_hash,
        header: genesis_header(),
        height: record.height,
        chain_work: ChainWork::from_u128(u128::from(record.height)),
        transaction_count: 1,
        block_position: None,
        undo_position: None,
        place,
    }
}

/// The index of `directory`, opened as the node holds it once its thread reached block 2.
fn index_at_block_2(directory: &Path, best: &BlockRecord) -> CoinStatsIndex {
    let index = CoinStatsIndex::open(directory).unwrap();
    let best = Some((best.block_hash, best.height));
    index.progress.set_best(best, TipReach::Reached);
    index
}

/// A file of the index whose bits a test changes one at a time, as a disk would.
struct BitsOf {
    file: std::fs::File,
    whole: Vec<u8>,
}

impl BitsOf {
    fn open(path: &Path) -> BitsOf {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        let whole = std::fs::read(path).unwrap();
        BitsOf { file, whole }
    }

    fn count(&self) -> usize {
        self.whole.len() * 8
    }

    fn change(&self, bit: usize) {
        let changed = self.whole[bit / 8] ^ (1 << (bit % 8));
        write_all_at(&self.file, &[changed], (bit / 8) as u64).unwrap();
    }

    fn put_back(&self, bit: usize) {
        write_all_at(&self.file, &[self.whole[bit / 8]], (bit / 8) as u64).unwrap();
    }
}

/// One bit of the records changed, whichever it is: the block it belongs to is said damaged, with what to delete. It
/// is never given other statistics, and never said a block that the index did not see.
#[test]
fn breaking_a_bit_changed_in_a_record_is_said_and_never_answered() {
    let directory = scratch_directory("one-bit");
    let blocks = best_blocks_up_to(3);
    let (on_chain, gone) = (&blocks[..3], &blocks[3]);
    let mut files = IndexFiles::open(&directory).unwrap();
    for best in on_chain {
        files.write(&best.record).unwrap();
    }
    files.keep_gone(&gone.record).unwrap();
    files.commit(&on_chain[2]).unwrap();
    drop(files);
    let gone_entry = entry_of(
        &gone.record,
        ChainPlace::OffChain(OffChainStatus::ValidFork),
    );

    let heights = BitsOf::open(&directory.join("heights.dat"));
    let index = index_at_block_2(&directory, &on_chain[2].record);
    for bit in 0..heights.count() {
        heights.change(bit);
        let mut damaged_heights = Vec::new();
        for best in on_chain {
            match index.lookup(&entry_of(&best.record, ChainPlace::Active)) {
                Ok(Some(record)) => assert_eq!(record, best.record, "bit {bit}"),
                Err(CoinStatsIndexError::RecordDamaged { height }) => damaged_heights.push(height),
                other => panic!("bit {bit}: {other:?}"),
            }
        }
        let damaged_height = u32::try_from(bit / 8 / record::RECORD_BYTES).unwrap();
        assert_eq!(damaged_heights, [damaged_height], "bit {bit}");
        heights.put_back(bit);
    }
    drop(index);

    // The records of the blocks that left the chain are read once, at the opening.
    let gone_bits = BitsOf::open(&directory.join("gone.dat"));
    for bit in 0..gone_bits.count() {
        gone_bits.change(bit);
        let reopened = index_at_block_2(&directory, &on_chain[2].record);
        let refused = reopened.lookup(&gone_entry);
        assert!(
            matches!(
                refused,
                Err(CoinStatsIndexError::RecordDamaged { height: 3 })
            ),
            "bit {bit}: {refused:?}"
        );
        gone_bits.put_back(bit);
    }

    let whole = index_at_block_2(&directory, &on_chain[2].record);
    assert_eq!(whole.lookup(&gone_entry).unwrap(), Some(gone.record));
    std::fs::remove_dir_all(&directory).unwrap();
}

/// One bit of the file that names the last block changed: the index does not trust it, and starts again.
#[test]
fn breaking_a_bit_changed_in_the_last_block_starts_the_index_again() {
    let directory = scratch_directory("one-bit-best");
    let blocks = best_blocks_up_to(1);
    let files = IndexFiles::open(&directory).unwrap();
    for best in &blocks {
        files.write(&best.record).unwrap();
    }
    files.commit(&blocks[1]).unwrap();
    let best_bits = BitsOf::open(&directory.join("best.dat"));

    for bit in 0..best_bits.count() {
        best_bits.change(bit);
        assert_eq!(files.best().unwrap(), None, "bit {bit}");
        best_bits.put_back(bit);
    }

    assert_eq!(files.best().unwrap(), Some(blocks[1].clone()));
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Above the last block that the index wrote for sure, a node killed while it wrote leaves bytes that are no record:
/// that block is not indexed yet, and nothing is damaged.
#[test]
fn neutral_bytes_above_the_best_block_are_a_block_not_indexed_yet() {
    let directory = scratch_directory("above-best");
    let blocks = best_blocks_up_to(3);
    let files = IndexFiles::open(&directory).unwrap();
    for best in &blocks {
        files.write(&best.record).unwrap();
    }
    files.commit(&blocks[2]).unwrap();
    drop(files);
    let heights = BitsOf::open(&directory.join("heights.dat"));
    heights.change(heights.count() - 1);
    let index = index_at_block_2(&directory, &blocks[2].record);

    let above = index.lookup(&entry_of(&blocks[3].record, ChainPlace::Active));
    let at_best = index.lookup(&entry_of(&blocks[2].record, ChainPlace::Active));

    assert_eq!(above.unwrap(), None);
    assert_eq!(at_best.unwrap(), Some(blocks[2].record));
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The chain up to block 2 of a node that shuts down: a thread that follows it passes once.
fn chain_up_to_block_2() -> PublishedChain {
    let chain = chain_without_data(2);
    chain.announce_shutdown();
    chain
}

/// The records of that chain up to `last_height`, above its last block too, and the set after each.
fn best_blocks_of_that_chain(last_height: u32) -> Vec<BestBlock> {
    let longer = chain_without_data(usize::try_from(last_height).unwrap());
    let mut blocks = best_blocks_up_to(last_height);
    for best in &mut blocks {
        best.record.block_hash = longer.active_at(best.record.height).unwrap().block_hash;
    }
    blocks
}

/// The files of `blocks` in `directory`, up to the last of them, the state of the node being written after block 2.
fn files_with_a_state_after_block_2(directory: &Path, blocks: &[BestBlock]) -> IndexFiles {
    let mut files = IndexFiles::open(directory).unwrap();
    for best in blocks {
        files.write(&best.record).unwrap();
    }
    files.keep_for_a_restart(&blocks[2]);
    files.commit(blocks.last().unwrap()).unwrap();
    files
}

/// Killed, the node starts again from its last state, and does not know the blocks that the index had above it: the
/// index goes on from the block of the state, not from the first one.
#[test]
fn breaking_an_index_above_the_node_goes_back_to_the_last_state() {
    let directory = scratch_directory("killed");
    let blocks = best_blocks_of_that_chain(4);
    drop(files_with_a_state_after_block_2(&directory, &blocks));
    let index = CoinStatsIndex::open(&directory).unwrap();
    let chain = chain_up_to_block_2();

    Follower::new(&index, &chain, &AtomicBool::new(false))
        .run()
        .unwrap();

    let summary = index.summary();
    assert_eq!((summary.is_synced, summary.best_block_height), (true, 2));
    let reopened = IndexFiles::open(&directory).unwrap();
    assert_eq!(reopened.best().unwrap(), Some(blocks[2].clone()));
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The block of the state had left the chain before the node was killed, and another took its height in the index: it
/// is found among those that left.
#[test]
fn inverse_the_block_of_the_state_is_found_after_it_left_the_chain() {
    let directory = scratch_directory("killed-branch");
    let blocks = best_blocks_of_that_chain(3);
    let mut files = files_with_a_state_after_block_2(&directory, &blocks);
    files.keep_gone(&blocks[2].record).unwrap();
    let mut other_branch = blocks[2].record;
    other_branch.block_hash = hash_of(0xb2);
    files.write(&other_branch).unwrap();
    files.commit(&blocks[3]).unwrap();
    drop(files);
    let index = CoinStatsIndex::open(&directory).unwrap();
    let chain = chain_up_to_block_2();

    Follower::new(&index, &chain, &AtomicBool::new(false))
        .run()
        .unwrap();

    assert_eq!(index.summary().best_block_height, 2);
    let tip = entry_of(&blocks[2].record, ChainPlace::Active);
    assert_eq!(index.lookup(&tip).unwrap(), Some(blocks[2].record));
    std::fs::remove_dir_all(&directory).unwrap();
}

/// One bit of the file changed, whichever it is: the block it belongs to is left out, and the other one is as it was.
#[test]
fn derived_a_bit_changed_beside_the_last_block_leaves_the_other_one() {
    let directory = scratch_directory("one-bit-restart");
    let blocks = best_blocks_up_to(3);
    drop(files_with_a_state_after_block_2(&directory, &blocks));
    let bits = BitsOf::open(&directory.join("best.dat"));

    for bit in 0..bits.count() {
        bits.change(bit);
        let files = IndexFiles::open(&directory).unwrap();
        let is_in_the_first = bit < bits.count() / 2;
        let best = files.best().unwrap();
        assert_eq!(best.is_none(), is_in_the_first, "bit {bit}");
        assert_eq!(files.restart_blocks().is_empty(), !is_in_the_first);
        bits.put_back(bit);
    }

    std::fs::remove_dir_all(&directory).unwrap();
}

/// The power went while a block that left the chain was written down: the disk has the length of its record and its first bytes, whatever
/// their count, then zeros. Nothing is damaged, and the next record takes its place.
#[test]
fn breaking_a_record_that_a_power_cut_left_unwritten_is_no_damage() {
    let directory = scratch_directory("power-cut");
    let blocks = best_blocks_up_to(2);
    let gone_path = directory.join("gone.dat");
    let mut files = IndexFiles::open(&directory).unwrap();
    files.keep_gone(&blocks[1].record).unwrap();
    drop(files);
    let whole = std::fs::read(&gone_path).unwrap();
    let last = blocks[2].record.to_bytes();
    let gone_entry = |best: &BestBlock| {
        entry_of(
            &best.record,
            ChainPlace::OffChain(OffChainStatus::ValidFork),
        )
    };
    for written_bytes in 0..last.len() - 4 {
        let mut bytes = whole.clone();
        bytes.extend(&last[..written_bytes]);
        bytes.resize(4_096, 0);
        std::fs::write(&gone_path, &bytes).unwrap();

        let mut after_the_cut = IndexFiles::open(&directory).unwrap();

        let cut = after_the_cut.kept_of(&gone_entry(&blocks[2])).unwrap();
        assert_eq!(cut, Kept::Nothing, "{written_bytes} bytes written");
        after_the_cut.keep_gone(&blocks[2].record).unwrap();
        drop(after_the_cut);
        let reopened = IndexFiles::open(&directory).unwrap();
        for best in &blocks[1..] {
            let kept = reopened.kept_of(&gone_entry(best)).unwrap();
            assert_eq!(kept, Kept::Record(best.record));
        }
    }
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Zeros in the place of a record, with another after them, are no power cut.
#[test]
fn neutral_a_record_of_zeros_before_another_is_a_damage() {
    let directory = scratch_directory("zeros-between");
    let blocks = best_blocks_up_to(1);
    let mut files = IndexFiles::open(&directory).unwrap();
    files.keep_gone(&blocks[0].record).unwrap();
    files.keep_gone(&blocks[1].record).unwrap();
    drop(files);
    let gone_path = directory.join("gone.dat");
    let mut bytes = std::fs::read(&gone_path).unwrap();
    bytes[..record::RECORD_BYTES].fill(0);
    std::fs::write(&gone_path, bytes).unwrap();

    let reopened = IndexFiles::open(&directory).unwrap();

    let gone = |best: &BestBlock| {
        let place = ChainPlace::OffChain(OffChainStatus::ValidFork);
        reopened.kept_of(&entry_of(&best.record, place)).unwrap()
    };
    assert_eq!(gone(&blocks[0]), Kept::Unreadable);
    assert_eq!(gone(&blocks[1]), Kept::Record(blocks[1].record));
    std::fs::remove_dir_all(&directory).unwrap();
}

/// An index written before it kept those blocks has its last block alone, and is read as it is.
#[test]
fn neutral_a_file_with_its_last_block_alone_is_read_as_before() {
    let directory = scratch_directory("last-alone");
    let blocks = best_blocks_up_to(3);
    drop(files_with_a_state_after_block_2(&directory, &blocks));
    let best_path = directory.join("best.dat");
    let mut bytes = std::fs::read(&best_path).unwrap();
    bytes.truncate(bytes.len() / 2);
    std::fs::write(&best_path, bytes).unwrap();

    let files = IndexFiles::open(&directory).unwrap();

    assert_eq!(files.best().unwrap(), Some(blocks[3].clone()));
    assert_eq!(files.restart_blocks(), []);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The message of a damaged record names the block and what to delete.
#[test]
fn derived_the_message_of_a_damaged_record_says_what_to_delete() {
    let damaged = CoinStatsIndexError::RecordDamaged { height: 812_004 };

    assert_eq!(
        damaged.to_string(),
        "coinstatsindex: the record of block 812004 is damaged on the disk. Stop the node and delete indexes/coinstats in the data directory: it makes the index again"
    );
}

/// Started from a snapshot, a node that prunes never has the first blocks: the index says so, and the pruning goes
/// on without it.
#[test]
fn breaking_an_index_that_cannot_go_on_does_not_hold_the_pruning() {
    let directory = scratch_directory("cannot-go-on");
    let index = CoinStatsIndex::open(&directory).unwrap();
    let chain = chain_without_data(3);
    chain.publish_prune_mode(Some(PruneMode::Manual));
    chain.publish_prune_lock(PruneLockHolder::CoinStatsIndex, Some(1));

    let ended = Follower::new(&index, &chain, &AtomicBool::new(false)).run();

    assert!(matches!(
        ended,
        Err(CoinStatsIndexError::BlockNotHeld { height: 0 })
    ));
    assert_eq!(chain.prune_lock(), None);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The disk refuses the index, which is whole there and goes on at the next start: the node keeps the blocks that it has still to read, and stops rather than delete them.
#[test]
fn breaking_an_index_refused_by_the_disk_keeps_its_blocks_and_stops_the_node() {
    let forked = ForkedChain::new("counts-refused", 3, 2);
    let chain = forked.published.clone();
    chain.publish_prune_mode(Some(PruneMode::Manual));
    let directory = scratch_directory("refused");
    let index = CoinStatsIndex::open(&directory).unwrap();
    chain.start_to_read_for(PruneLockHolder::CoinStatsIndex);
    // No file takes the place of a folder.
    std::fs::create_dir(directory.join(BEST_FILE_NAME)).unwrap();

    let ended = Follower::new(&index, &chain, &AtomicBool::new(false)).run();

    assert!(matches!(ended, Err(CoinStatsIndexError::Disk(_))));
    assert_eq!(chain.prune_lock(), Some(0));
    let reason = chain.why_the_node_stops().unwrap();
    assert!(reason.contains("leave -coinstatsindex out"), "{reason}");
}

const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// The thread of the index follows `chain` while `meanwhile` runs.
fn follow_while(
    index: &CoinStatsIndex,
    chain: &PublishedChain,
    meanwhile: impl FnOnce(),
) -> Result<(), CoinStatsIndexError> {
    let stop_requested = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let following = scope.spawn(|| Follower::new(index, chain, &stop_requested).run());
        meanwhile();
        stop_requested.store(true, Ordering::Release);
        following.join().unwrap()
    })
}

/// Waits until the index is at `tip`, or for the longest: what it reached is judged after its thread ended.
fn wait_for_the_index_at(index: &CoinStatsIndex, tip: &ChainEntry) {
    let started = Instant::now();
    let place = Some((tip.block_hash, tip.height));
    while index.progress.best() != place && started.elapsed() < LONGEST_WAIT {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// An index that followed the first branch to its end.
fn index_of_the_first_branch(forked: &ForkedChain) -> CoinStatsIndex {
    let index = CoinStatsIndex::open(&forked.directory().join("counts")).unwrap();
    let tip = forked.tip_of(Branch::First);
    follow_while(&index, &forked.published, || {
        wait_for_the_index_at(&index, tip);
    })
    .unwrap();
    assert_eq!(index.progress.best(), Some((tip.block_hash, tip.height)));
    index
}

/// The second branch, for a node that deleted the blocks up to the fork.
fn second_branch_of_a_pruned_node(forked: &ForkedChain) -> Vec<ChainEntry> {
    let mut blocks = forked.blocks_up_to(Branch::Second);
    for block in &mut blocks {
        if block.height <= forked.fork().height {
            block.block_position = None;
            block.undo_position = None;
        }
    }
    blocks
}

/// The chain changed branch while the index was off. It goes back from its last block as soon as the node knows its chain, long before every branch is
/// told: it would hold the pruning meanwhile. The first blocks are gone: it could not start again from them.
#[test]
fn breaking_an_index_whose_last_block_left_meanwhile_goes_back_at_once() {
    let forked = ForkedChain::new("counts-early", 2, 3);
    let chain = &forked.published;
    let index = index_of_the_first_branch(&forked);
    let last = forked.tip_of(Branch::First);
    let second = second_branch_of_a_pruned_node(&forked);
    chain.publish_prune_mode(Some(PruneMode::Manual));
    chain.publish_prune_lock(PruneLockHolder::CoinStatsIndex, None);
    chain.publish_branches_to_come();
    chain.publish_all(&second, Vec::new());

    let mut told_before = None;
    let ended = follow_while(&index, chain, || {
        std::thread::sleep(TIP_POLL + TIP_POLL);
        told_before = index.progress.best();
        let mut left = forked.after_the_fork(Branch::First).to_vec();
        for entry in &mut left {
            entry.place = ChainPlace::OffChain(OffChainStatus::ValidFork);
        }
        chain.branches_left().tell(left);
        wait_for_the_index_at(&index, forked.tip_of(Branch::Second));
    });

    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(told_before, Some((last.block_hash, last.height)));
    let tip = forked.tip_of(Branch::Second);
    assert_eq!(chain.prune_lock(), Some(tip.height));
    assert!(!chain.are_branches_known());
    assert_eq!(index.progress.best(), Some((tip.block_hash, tip.height)));
    assert!(index.summary().is_synced);
}

/// Every branch is told, and none has the last block of the index: nothing is waited for, it starts again from the first block.
#[test]
fn neutral_an_index_whose_last_block_nobody_knows_starts_again() {
    let forked = ForkedChain::new("counts-unknown", 2, 3);
    let chain = &forked.published;
    let index = index_of_the_first_branch(&forked);
    chain.publish_all(&forked.blocks_up_to(Branch::Second), Vec::new());
    let tip = forked.tip_of(Branch::Second);

    follow_while(&index, chain, || wait_for_the_index_at(&index, tip)).unwrap();

    assert_eq!(index.progress.best(), Some((tip.block_hash, tip.height)));
}

/// The node was killed, and starts from its state, under the last block of the index. That one may still come back while the node does not know its branches: it
/// is kept. Once they are known without it, the index goes on from the block of the state.
#[test]
fn inverse_an_index_goes_on_from_the_block_of_a_state_once_the_branches_are_known() {
    let directory = scratch_directory("killed-early");
    let blocks = best_blocks_of_that_chain(4);
    drop(files_with_a_state_after_block_2(&directory, &blocks));
    let index = CoinStatsIndex::open(&directory).unwrap();
    let chain = chain_up_to_block_2();
    let look_once = || {
        let follower = Follower::new(&index, &chain, &AtomicBool::new(false)).run();
        follower.unwrap();
        index.summary().best_block_height
    };

    chain.publish_branches_to_come();
    assert_eq!(look_once(), 4);

    chain.publish_branches_known();
    assert_eq!(look_once(), 2);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The chain took one branch, then the other, before the thread of the index looked again: the statistics of the first one are there too.
#[test]
fn passing_a_branch_that_came_and_went_between_two_passes_is_indexed() {
    let forked = ForkedChain::new("counts-came-and-went", 2, 3);
    let chain = &forked.published;
    let index = CoinStatsIndex::open(&forked.directory().join("counts")).unwrap();
    let fork = forked.fork();
    let up_to_the_fork = &forked.blocks_up_to(Branch::First)[..=fork.height as usize];
    chain.publish_all(up_to_the_fork, Vec::new());

    follow_while(&index, chain, || {
        wait_for_the_index_at(&index, fork);
        // Told together: the thread sees the second branch alone, and the first one as left.
        forked.turn_to(Branch::Second);
        wait_for_the_index_at(&index, forked.tip_of(Branch::Second));
    })
    .unwrap();

    let tip = forked.tip_of(Branch::Second);
    assert_eq!(index.progress.best(), Some((tip.block_hash, tip.height)));
    for block in forked.after_the_fork(Branch::First) {
        let left = ChainEntry {
            place: ChainPlace::OffChain(OffChainStatus::ValidFork),
            ..*block
        };
        let record = index.lookup(&left).unwrap();
        assert_eq!(
            record.map(|record| record.block_hash),
            Some(block.block_hash)
        );
    }
}

/// A block off the chain that never was on it has no undo data: nothing is read for it, and the index goes on.
#[test]
fn neutral_a_block_that_never_was_on_the_chain_is_left_out() {
    let forked = ForkedChain::new("counts-never-on", 2, 2);
    let chain = &forked.published;
    let index = index_of_the_first_branch(&forked);
    let mut never_connected = forked.after_the_fork(Branch::Second).to_vec();
    for block in &mut never_connected {
        block.undo_position = None;
        block.place = ChainPlace::OffChain(OffChainStatus::ValidFork);
    }
    let tip = forked.tip_of(Branch::First);

    follow_while(&index, chain, || {
        wait_for_the_index_at(&index, tip);
        chain.publish_all(&forked.blocks_up_to(Branch::First), never_connected.clone());
        std::thread::sleep(TIP_POLL + TIP_POLL);
    })
    .unwrap();

    assert_eq!(index.progress.best(), Some((tip.block_hash, tip.height)));
    for block in &never_connected {
        assert_eq!(index.lookup(block).unwrap(), None);
    }
}

/// The branches are told, and none has the last block of the index any more: it says at once that it has nothing, not that it is still there.
#[test]
fn derived_an_index_that_starts_again_is_told_at_its_start() {
    let forked = ForkedChain::new("counts-again", 2, 3);
    let chain = &forked.published;
    let index = index_of_the_first_branch(&forked);
    chain.publish_prune_mode(Some(PruneMode::Manual));
    chain.publish_all(&second_branch_of_a_pruned_node(&forked), Vec::new());

    let ended = Follower::new(&index, chain, &AtomicBool::new(false)).run();

    assert!(matches!(
        ended,
        Err(CoinStatsIndexError::BlockNotHeld { height: 0 })
    ));
    assert_eq!(index.progress.best(), None);
}
