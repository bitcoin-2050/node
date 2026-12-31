//! What the wallet's tests share: a wallet in memory, a chain the tests build block by block, and
//! transactions paying the wallet.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionInput, TransactionOutput, Txid, Witness,
};

use super::catch_up::{BlockUnavailable, ChainBlock, WalletChain};
use super::sync::BlockDate;
use super::{CreateOptions, Wallet};
use crate::block_filter::BasicFilter;
use crate::chain::ChainName;
use crate::notify_commands::LINES_RUN_APART;
use crate::wallet::descriptor::OutputType;
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::memory::MemoryStore;
use crate::wallet::storage::{RecordBatch, RecordChange, StoreError, WalletStore};

/// The wallets' creation time in the tests, in seconds since 1970.
pub(crate) const CREATION_TIME_SECONDS: u64 = 1_800_000_000;
/// A small keypool: the tests derive few keys, and quickly.
const TEST_KEYPOOL_SIZE: u32 = 3;
/// How long before the wallets the tests' chain begins, in seconds: within the two hours by which
/// the clocks of two miners may differ, so that every block may pay them.
const CHAIN_BEGINS_BEFORE_SECONDS: u32 = 3_600;
/// The same for a chain that a wallet comes late to.
const DAY_SECONDS: u32 = 86_400;
/// Ten minutes between the tests' blocks, in seconds.
const BLOCK_INTERVAL_SECONDS: u32 = 600;
/// The sequence that signals replaceability (BIP125).
const REPLACEABLE_SEQUENCE: u32 = 0xffff_fffd;

/// A new wallet in memory on regtest, with no last block yet.
pub(crate) fn test_wallet() -> Wallet {
    test_wallet_on(Box::new(MemoryStore::new()))
}

/// The same, whose records go to `store`.
pub(crate) fn test_wallet_on(store: Box<dyn WalletStore>) -> Wallet {
    let options = WalletOptions {
        keypool_size: TEST_KEYPOOL_SIZE,
        ..WalletOptions::default()
    };
    let create = CreateOptions {
        creation_time: CREATION_TIME_SECONDS,
        ..CreateOptions::default()
    };
    Wallet::create("test", ChainName::Regtest, store, options, &create).unwrap()
}

/// `wallet` as a node that starts again reads it from its file.
pub(crate) fn loaded_again(wallet: &Wallet) -> Wallet {
    let mut its_records = RecordBatch::new();
    for (key, value) in wallet.records() {
        its_records.put(key.clone(), value.clone());
    }
    let mut copied = MemoryStore::new();
    copied.apply(&its_records).unwrap();
    let options = wallet.options.clone();
    Wallet::load("copy", wallet.chain, Box::new(copied), options).unwrap()
}

/// What a wallet has asked its store to write, one list of keys for each write: each waits for the disk.
#[derive(Debug, Clone, Default)]
pub(crate) struct CountedWrites {
    keys_of_each: Arc<Mutex<Vec<Vec<Vec<u8>>>>>,
    is_next_refused: Arc<AtomicBool>,
    told_before_the_last: Arc<AtomicUsize>,
}

impl CountedWrites {
    pub(crate) fn count(&self) -> usize {
        self.keys_of_each.lock().unwrap().len()
    }

    /// How many times a record whose key begins with `prefix` was written.
    pub(crate) fn records_written(&self, prefix: &[u8]) -> usize {
        let keys_of_each = self.keys_of_each.lock().unwrap();
        let keys = keys_of_each.iter().flatten();
        keys.filter(|key| key.starts_with(prefix)).count()
    }

    pub(crate) fn forget(&self) {
        self.keys_of_each.lock().unwrap().clear();
    }

    /// The disk is full for the next write, and for that one alone.
    pub(crate) fn refuse_the_next(&self) {
        self.is_next_refused.store(true, Ordering::Relaxed);
    }

    /// How many times the operator had been told of a payment when the last write came.
    pub(crate) fn told_before_the_last(&self) -> usize {
        self.told_before_the_last.load(Ordering::Relaxed)
    }
}

/// A [`MemoryStore`] whose writes are counted.
struct CountingStore {
    held: MemoryStore,
    writes: CountedWrites,
}

impl WalletStore for CountingStore {
    fn records(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        self.held.records()
    }

    fn apply(&mut self, batch: &RecordBatch) -> Result<(), StoreError> {
        if !batch.is_empty() {
            let keys = batch.changes().iter().map(|change| match change {
                RecordChange::Put { key, .. } | RecordChange::Erase { key } => key.clone(),
            });
            self.writes
                .keys_of_each
                .lock()
                .unwrap()
                .push(keys.collect());
            let told_count = LINES_RUN_APART.with_borrow(Vec::len);
            self.writes
                .told_before_the_last
                .store(told_count, Ordering::Relaxed);
        }
        if self.writes.is_next_refused.swap(false, Ordering::Relaxed) {
            let no_room = io::Error::from(io::ErrorKind::StorageFull);
            return Err(StoreError::FileSystem(no_room));
        }
        self.held.apply(batch)
    }

    fn backup(&self, destination: &Path) -> Result<(), StoreError> {
        self.held.backup(destination)
    }

    fn format_name(&self) -> &'static str {
        self.held.format_name()
    }
}

/// A [`test_wallet`], and what it writes from now on.
pub(crate) fn wallet_with_counted_writes() -> (Wallet, CountedWrites) {
    let writes = CountedWrites::default();
    let store = CountingStore {
        held: MemoryStore::new(),
        writes: writes.clone(),
    };
    let wallet = test_wallet_on(Box::new(store));
    writes.forget();
    (wallet, writes)
}

/// A new receiving script of `wallet`, bech32.
pub(crate) fn receiving_script(wallet: &mut Wallet) -> Vec<u8> {
    wallet.new_receiving_script(OutputType::Bech32, "").unwrap()
}

/// A script that belongs to no wallet.
pub(crate) fn foreign_script() -> Vec<u8> {
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(&[0x77; 20]);
    script
}

/// A transaction of `coin_count` coins of `script`, and a megabyte of data: a hundred inputs that each carry it make more than a wallet reads.
pub(crate) fn transaction_of_a_megabyte(script: &[u8], coin_count: usize) -> Transaction {
    const DATA_BYTES: usize = 1_000_000;
    const OP_RETURN: u8 = 0x6a;
    let mut outputs = vec![(script.to_vec(), 1_000); coin_count];
    outputs.push((vec![OP_RETURN; DATA_BYTES], 0));
    payment(&[], &outputs)
}

/// A transaction spending `spent` (or a made-up outpoint) to `outputs`.
pub(crate) fn payment(spent: &[OutPoint], outputs: &[(Vec<u8>, i64)]) -> Transaction {
    let mut inputs: Vec<TransactionInput> = spent
        .iter()
        .map(|outpoint| TransactionInput {
            previous_output: *outpoint,
            script_sig: Vec::new(),
            sequence: REPLACEABLE_SEQUENCE,
            witness: Witness::default(),
        })
        .collect();
    if inputs.is_empty() {
        inputs.push(TransactionInput {
            previous_output: made_up_outpoint(outputs),
            script_sig: Vec::new(),
            sequence: REPLACEABLE_SEQUENCE,
            witness: Witness::default(),
        });
    }
    Transaction {
        version: 2,
        inputs,
        outputs: outputs
            .iter()
            .map(|(script, amount_sats)| TransactionOutput {
                value: SerializedAmount(*amount_sats),
                script_pubkey: script.clone().into(),
            })
            .collect(),
        lock_time: 0,
    }
}

/// An outpoint no chain holds, from the first amount paid: payments of distinct first amounts never
/// conflict.
fn made_up_outpoint(outputs: &[(Vec<u8>, i64)]) -> OutPoint {
    let first_amount_sats = outputs.first().map_or(0, |(_, amount_sats)| *amount_sats);
    let mut txid_bytes = [0xee; 32];
    txid_bytes[..8].copy_from_slice(&first_amount_sats.to_le_bytes());
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(txid_bytes)),
        output_index: 0,
    }
}

/// The date of `block` as it joins the chain.
pub(crate) fn joining(block: &Block) -> BlockDate {
    BlockDate::Joining {
        time_seconds: block.header.time,
    }
}

/// A coinbase at `height` paying `amount_sats` to `script`.
pub(crate) fn coinbase(height: i32, script: &[u8], amount_sats: i64) -> Transaction {
    let mut height_push = vec![0x04];
    height_push.extend_from_slice(&height.to_le_bytes());
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([0; 32])),
                output_index: u32::MAX,
            },
            script_sig: height_push,
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(amount_sats),
            script_pubkey: script.to_vec().into(),
        }],
        lock_time: 0,
    }
}

/// A chain the tests build: its active blocks, blocks off it, and pruned heights.
#[derive(Debug, Clone, Default)]
pub(crate) struct TestChain {
    active: Vec<(ChainBlock, Block)>,
    stale: HashMap<BlockHash, (ChainBlock, Block)>,
    pruned_heights: BTreeSet<i32>,
    /// Each block's nonce, so that two blocks at one height differ.
    blocks_made: u32,
    /// The genesis block's time.
    begins_at: u32,
    has_filters: bool,
    /// The blocks whose filter is not made yet.
    heights_without_filter: BTreeSet<i32>,
    read_heights: Arc<Mutex<Vec<i32>>>,
}

impl TestChain {
    /// A chain of one genesis block with only a foreign coinbase.
    pub(crate) fn new() -> TestChain {
        TestChain::begun_before_the_wallet(CHAIN_BEGINS_BEFORE_SECONDS)
    }

    /// The same, whose first hundred and thirty blocks are too old to pay a wallet of the tests.
    pub(crate) fn begun_a_day_before_the_wallet() -> TestChain {
        TestChain::begun_before_the_wallet(DAY_SECONDS)
    }

    fn begun_before_the_wallet(seconds: u32) -> TestChain {
        let mut chain = TestChain {
            begins_at: u32::try_from(CREATION_TIME_SECONDS).unwrap() - seconds,
            ..TestChain::default()
        };
        let genesis_parent = BlockHash::from_hash(Hash256::from_bytes([0; 32]));
        let genesis = chain.make_block(genesis_parent, 0, vec![coinbase(0, &foreign_script(), 50)]);
        chain.active.push(genesis);
        chain
    }

    /// Appends a block of `transactions` after a foreign coinbase; returns its location.
    pub(crate) fn mine(&mut self, transactions: Vec<Transaction>) -> ChainBlock {
        let tip = self.tip().unwrap();
        let height = tip.height + 1;
        let mut block_transactions = vec![coinbase(height, &foreign_script(), 50)];
        block_transactions.extend(transactions);
        self.append(tip.block_hash, height, block_transactions)
    }

    /// Appends a block whose coinbase pays `script`.
    pub(crate) fn mine_coinbase_to(&mut self, script: &[u8], amount_sats: i64) -> ChainBlock {
        self.mine_reward_with(script, amount_sats, Vec::new())
    }

    /// Appends a block whose coinbase pays `script`, with `transactions` after it.
    pub(crate) fn mine_reward_with(
        &mut self,
        script: &[u8],
        amount_sats: i64,
        transactions: Vec<Transaction>,
    ) -> ChainBlock {
        let tip = self.tip().unwrap();
        let height = tip.height + 1;
        let mut block_transactions = vec![coinbase(height, script, amount_sats)];
        block_transactions.extend(transactions);
        self.append(tip.block_hash, height, block_transactions)
    }

    fn append(
        &mut self,
        previous_hash: BlockHash,
        height: i32,
        transactions: Vec<Transaction>,
    ) -> ChainBlock {
        let mined = self.make_block(previous_hash, height, transactions);
        let location = mined.0;
        self.active.push(mined);
        location
    }

    /// Takes the tip off the active chain (a reorganization's first step); it stays known as a
    /// stale block.
    pub(crate) fn disconnect_tip(&mut self) -> (ChainBlock, Block) {
        let tip = self.active.pop().unwrap();
        self.stale.insert(tip.0.block_hash, tip.clone());
        tip
    }

    /// The block after the tip, taken off before, is given again.
    pub(crate) fn connect_again(&mut self, block: (ChainBlock, Block)) {
        assert_eq!(block.0.previous_hash, self.tip().unwrap().block_hash);
        self.stale.remove(&block.0.block_hash);
        self.active.push(block);
    }

    /// The node keeps the filter of each block from now on, or no filter.
    pub(crate) const fn keep_filters(&mut self, has_filters: bool) {
        self.has_filters = has_filters;
    }

    /// The filter of the block at `height` is not made yet.
    pub(crate) fn leave_without_filter(&mut self, height: i32) {
        self.heights_without_filter.insert(height);
    }

    /// The heights of the blocks read since the last call.
    pub(crate) fn take_read_heights(&self) -> Vec<i32> {
        std::mem::take(&mut self.read_heights.lock().unwrap())
    }

    /// The scripts that the active block at `height` pays and spends.
    fn scripts_of(&self, height: i32) -> BTreeSet<Vec<u8>> {
        let (_, block) = &self.active[usize::try_from(height).unwrap()];
        let paid = block.transactions.iter().flat_map(|paying| &paying.outputs);
        let spent = block
            .transactions
            .iter()
            .flat_map(|spending| &spending.inputs);
        let spent_outputs = spent.filter_map(|input| self.output_at(&input.previous_output));
        let scripts = paid
            .chain(spent_outputs)
            .map(|output| output.script_pubkey.to_vec());
        scripts.collect()
    }

    fn output_at(&self, outpoint: &OutPoint) -> Option<&TransactionOutput> {
        let mut transactions = self
            .active
            .iter()
            .flat_map(|(_, block)| &block.transactions);
        let parent = transactions.find(|parent| parent.txid() == outpoint.txid)?;
        parent
            .outputs
            .get(usize::try_from(outpoint.output_index).unwrap())
    }

    /// The node starts again: it knows no block off its active chain any more.
    pub(crate) fn forget_stale_blocks(&mut self) {
        self.stale.clear();
    }

    /// The block at `height` is another than the one pruned there: it is held.
    pub(crate) fn hold(&mut self, height: i32) {
        self.pruned_heights.remove(&height);
    }

    /// Marks the block at `height` as pruned.
    pub(crate) fn prune(&mut self, height: i32) {
        self.pruned_heights.insert(height);
    }

    /// A block after `previous_hash` at `height`, its time ten minutes per height after the
    /// genesis block's, its nonce the count of blocks made.
    fn make_block(
        &mut self,
        previous_hash: BlockHash,
        height: i32,
        transactions: Vec<Transaction>,
    ) -> (ChainBlock, Block) {
        let header = BlockHeader {
            version: 4,
            previous_block_hash: previous_hash,
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([0x11; 32])),
            time: self.begins_at + u32::try_from(height).unwrap() * BLOCK_INTERVAL_SECONDS,
            bits: 0x207f_ffff,
            nonce: self.blocks_made,
        };
        self.blocks_made += 1;
        let location = ChainBlock {
            block_hash: header.block_hash(),
            height,
            previous_hash,
        };
        (
            location,
            Block {
                header,
                transactions,
            },
        )
    }
}

impl WalletChain for TestChain {
    fn has_block_filters(&self) -> bool {
        self.has_filters
    }

    fn has_filter_of(&self, block: &ChainBlock) -> bool {
        self.has_filters && !self.heights_without_filter.contains(&block.height)
    }

    fn may_have_one_of(&self, block: &ChainBlock, scripts: &[Vec<u8>]) -> Option<bool> {
        if !self.has_filter_of(block) {
            return None;
        }
        let filter = BasicFilter::from_elements(&block.block_hash, &self.scripts_of(block.height));
        let scripts: Vec<&[u8]> = scripts.iter().map(Vec::as_slice).collect();
        Some(filter.matches_any(&scripts))
    }

    fn tip(&self) -> Option<ChainBlock> {
        self.active.last().map(|(location, _)| *location)
    }

    fn active_at(&self, height: i32) -> Option<ChainBlock> {
        let index = usize::try_from(height).ok()?;
        self.active.get(index).map(|(location, _)| *location)
    }

    fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
        self.active
            .iter()
            .find(|(location, _)| location.block_hash == *block_hash)
            .map(|(location, _)| location.height)
    }

    fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
        if let Some(height) = self.active_height_of(block_hash) {
            return self.active_at(height);
        }
        self.stale.get(block_hash).map(|(location, _)| *location)
    }

    fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
        self.active
            .iter()
            .find(|(_, block)| i64::from(block.header.time) >= time_seconds)
            .map(|(location, _)| *location)
    }

    fn holds(&self, block: &ChainBlock) -> bool {
        !self.pruned_heights.contains(&block.height)
    }

    fn latest_time_up_to(&self, height: i32) -> Option<u32> {
        let block_count = usize::try_from(height).ok()?.saturating_add(1);
        let up_to = self.active.get(..block_count)?;
        up_to.iter().map(|(_, block)| block.header.time).max()
    }

    fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
        self.read_heights.lock().unwrap().push(block.height);
        if self.pruned_heights.contains(&block.height) {
            return Err(BlockUnavailable::Pruned);
        }
        let index = usize::try_from(block.height).map_err(|_| BlockUnavailable::Pruned)?;
        match self.active.get(index) {
            Some((location, found)) if location.block_hash == block.block_hash => Ok(found.clone()),
            Some(_) | None => Err(BlockUnavailable::Unreadable("unknown block".to_owned())),
        }
    }
}
