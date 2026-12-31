//! The state on disk against a plain map, over random histories.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{SyncSender, sync_channel};

use bitcoin2050::coins_cache::CacheAfterWrite;
use bitcoin2050::paged_state::{PagedStateError, PagedUtxoState, node_engine_options};
use bitcoin2050::storage_sink::SinkError;
use bitcoin2050::storage_thread::BlocksDurable;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::test_support::{FaultPlan, WriteStep};
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, PageStore,
    PageStoreOptions, SpentCoins, TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::chain::ChainTip;

const STEPS_PER_HISTORY: u32 = 160;
const DEFAULT_SEED_COUNT: u64 = 8;
/// Segments and spans far smaller than the node's, so that a short history merges its runs and
/// compacts its segments many times.
const SMALL_SEGMENT_BYTES: u64 = 2_048;
const SMALL_SPAN_BYTES: u64 = 512;
const SMALL_PAGE_BYTES: usize = 256;

/// The steps a write of the state goes through, where a crash is injected.
const CUT_STEPS: [WriteStep; 7] = [
    WriteStep::SegmentWrite,
    WriteStep::DeletionListWrite,
    WriteStep::RunChunkWrite,
    WriteStep::CheckpointJournalWrite,
    WriteStep::ManifestWrite,
    WriteStep::ManifestRename,
    WriteStep::ObsoleteFileDeletion,
];

/// Refused for the store that was cut before `step`, and for nothing in the block.
fn assert_says_the_store_stopped(refusal: &ApplyError, step: WriteStep) {
    let ApplyError::Storage { description } = refusal else {
        panic!("a block refused for a store that stopped: {refusal:?}");
    };
    assert!(description.contains(&format!("{step:?}")), "{description}");
}

/// A small deterministic generator.
struct Dice {
    state: u64,
}

impl Dice {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap();
        usize::try_from(self.next() % bound).unwrap()
    }

    fn one_in(&mut self, count: usize) -> bool {
        self.below(count) == 0
    }
}

/// A block of the history, with what its connection spent.
#[derive(Clone)]
struct ConnectedBlock {
    changes: BlockChanges,
    spent: SpentCoins,
}

/// What the state must say: the coins, and the blocks under them.
#[derive(Clone, Default)]
struct Model {
    coins: BTreeMap<OutPoint, Coin>,
    blocks: Vec<ConnectedBlock>,
}

/// A write that goes on beside the blocks, and waits for a word.
struct StartedWrite {
    /// The model at its start: what a reopening finds once it is done.
    model: Model,
    tip: ChainTip,
    word: SyncSender<Result<(), SinkError>>,
}

struct History {
    dice: Dice,
    directory: PathBuf,
    /// Before the state, so that a test that fails lets the write go, and ends.
    started: Option<StartedWrite>,
    state: Option<PagedUtxoState>,
    model: Model,
    /// The model at the last write that succeeded: what a reopening finds.
    written: Model,
    /// The transactions undone, to confirm again at another height.
    undone: Vec<TransactionChanges>,
    base_height: u32,
    branch: u64,
    next_txid: u64,
    reconfirms_undone: bool,
}

fn small_options(faults: FaultPlan) -> PageStoreOptions {
    PageStoreOptions {
        page_target_bytes: SMALL_PAGE_BYTES,
        segment_target_bytes: SMALL_SEGMENT_BYTES,
        merge_span_bytes: SMALL_SPAN_BYTES,
        run_chunk_bytes: SMALL_SPAN_BYTES,
        faults,
        ..node_engine_options()
    }
}

fn tip_at(height: u32, branch: u64) -> ChainTip {
    let mut hash_bytes = [0_u8; 32];
    hash_bytes[..4].copy_from_slice(&height.to_le_bytes());
    hash_bytes[4..12].copy_from_slice(&branch.to_le_bytes());
    ChainTip {
        height,
        block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
    }
}

impl History {
    fn start(name: &str, seed: u64, reconfirms_undone: bool) -> History {
        let directory = test_folders::own_folder()
            .join(format!("state-model-{}-{name}-{seed}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        drop(PagedUtxoState::create_empty(&directory, tip_at(0, 0)).unwrap());
        let mut history = History {
            dice: Dice { state: seed },
            directory,
            state: None,
            model: Model::default(),
            written: Model::default(),
            started: None,
            undone: Vec::new(),
            base_height: 500_000,
            branch: 0,
            next_txid: 0,
            reconfirms_undone,
        };
        history.open(FaultPlan::none());
        history
    }

    fn open(&mut self, faults: FaultPlan) {
        self.state = None;
        let (engine, _) = PageStore::open(&self.directory, small_options(faults)).unwrap();
        self.state = Some(PagedUtxoState::over(engine));
    }

    fn state(&mut self) -> &mut PagedUtxoState {
        self.state.as_mut().unwrap()
    }

    fn next_height(&self) -> u32 {
        self.base_height + u32::try_from(self.model.blocks.len()).unwrap()
    }

    fn fresh_transaction(
        &mut self,
        coins: &mut BTreeMap<OutPoint, Coin>,
        height: u32,
    ) -> TransactionChanges {
        let mut spent = Vec::new();
        for _ in 0..self.dice.below(4) {
            let candidates: Vec<OutPoint> = coins.keys().copied().collect();
            if candidates.is_empty() {
                break;
            }
            let chosen = candidates[self.dice.below(candidates.len())];
            coins.remove(&chosen);
            spent.push(chosen);
        }
        self.next_txid += 1;
        let mut txid = [0_u8; 32];
        for chunk in txid.chunks_mut(8) {
            chunk.copy_from_slice(&self.dice.next().to_le_bytes());
        }
        txid[24..].copy_from_slice(&self.next_txid.to_le_bytes());
        let mut created = Vec::new();
        for output_index in 0..u32::try_from(self.dice.below(6)).unwrap() {
            let script_bytes = self.dice.below(60);
            let coin = Coin {
                height,
                is_coinbase: false,
                amount_sats: self.dice.next() % 2_100_000_000_000_000,
                script_pubkey: vec![0x51; script_bytes].into(),
            };
            created.push(CoinCreation {
                outpoint: OutPoint { txid, output_index },
                coin,
                rule: CreationRule::MustBeNew,
            });
        }
        TransactionChanges { spent, created }
    }

    /// An undone transaction whose coins are all there, confirmed again at `height`.
    fn undone_transaction(
        &mut self,
        coins: &mut BTreeMap<OutPoint, Coin>,
        height: u32,
    ) -> Option<TransactionChanges> {
        if !self.reconfirms_undone || self.undone.is_empty() {
            return None;
        }
        let chosen = self.dice.below(self.undone.len());
        let mut transaction = self.undone.swap_remove(chosen);
        let is_spendable = transaction
            .spent
            .iter()
            .all(|spent| coins.contains_key(spent));
        let is_new = transaction
            .created
            .iter()
            .all(|creation| !coins.contains_key(&creation.outpoint));
        if !is_spendable || !is_new {
            return None;
        }
        for spent in &transaction.spent {
            coins.remove(spent);
        }
        for creation in &mut transaction.created {
            creation.coin.height = height;
        }
        Some(transaction)
    }

    fn connect(&mut self) {
        self.try_to_connect().unwrap();
    }

    /// Connects a block; what the state refuses leaves the model as it was.
    fn try_to_connect(&mut self) -> Result<(), ApplyError> {
        let height = self.next_height();
        let mut coins = self.model.coins.clone();
        let mut transactions = Vec::new();
        for _ in 0..=self.dice.below(6) {
            let transaction = match self.undone_transaction(&mut coins, height) {
                Some(transaction) => transaction,
                None => self.fresh_transaction(&mut coins, height),
            };
            for creation in &transaction.created {
                coins.insert(creation.outpoint, creation.coin.clone());
            }
            transactions.push(transaction);
        }
        let changes = BlockChanges { transactions };
        if self.dice.one_in(3) {
            self.hand_known_coins(&changes);
        }
        let spent = self.state().apply_block(&changes)?;
        for (outpoint, coin) in &spent.spent {
            let expected = self
                .model
                .coins
                .get(outpoint)
                .cloned()
                .or_else(|| created_in(&changes, outpoint));
            assert_eq!(Some(coin), expected.as_ref(), "coin spent at {height}");
        }
        self.model.coins = coins;
        self.model.blocks.push(ConnectedBlock { changes, spent });
        Ok(())
    }

    /// Some of the coins the block spends, as the mempool hands them.
    fn hand_known_coins(&mut self, changes: &BlockChanges) {
        let mut known = Vec::new();
        for transaction in &changes.transactions {
            for outpoint in &transaction.spent {
                if let Some(coin) = self.model.coins.get(outpoint) {
                    known.push((*outpoint, coin.clone()));
                }
            }
        }
        known.retain(|_| self.dice.one_in(2));
        self.state().take_known_coins(known);
    }

    fn undo(&mut self) {
        let Some(undone) = self.model.blocks.pop() else {
            return;
        };
        self.state()
            .undo_block(&undone.changes, &undone.spent)
            .unwrap();
        self.branch += 1;
        for transaction in undone.changes.transactions.iter().rev() {
            for creation in &transaction.created {
                self.model.coins.remove(&creation.outpoint);
            }
        }
        for (outpoint, coin) in &undone.spent.spent {
            if created_in(&undone.changes, outpoint).is_none() {
                self.model.coins.insert(*outpoint, coin.clone());
            }
        }
        self.undone.extend(undone.changes.transactions);
    }

    /// A block spending a coin that is not there, after a good transaction: refused, the state
    /// unchanged.
    fn refuse(&mut self) {
        let height = self.next_height();
        let mut coins = self.model.coins.clone();
        let good = self.fresh_transaction(&mut coins, height);
        let mut bad = self.fresh_transaction(&mut coins, height);
        let absent = match good.spent.first() {
            Some(spent_twice) => *spent_twice,
            None => OutPoint {
                txid: [9; 32],
                output_index: 0,
            },
        };
        bad.spent.push(absent);
        let refused = self.state().apply_block(&BlockChanges {
            transactions: vec![good, bad],
        });
        assert!(
            matches!(refused, Err(ApplyError::MissingCoin { .. })),
            "{refused:?}"
        );
    }

    fn cache_after_a_write(&mut self) -> CacheAfterWrite {
        [
            CacheAfterWrite::Kept,
            CacheAfterWrite::KeptYoungest,
            CacheAfterWrite::Emptied,
        ][self.dice.below(3)]
    }

    /// Starts a write that waits for a word, the one before it finished: the blocks that follow are
    /// connected, undone or refused while it goes on.
    fn start_write(&mut self) {
        self.finish_write();
        let cache = self.cache_after_a_write();
        let tip = tip_at(self.next_height(), self.branch);
        let (word, answered) = sync_channel(1);
        let blocks = BlocksDurable::told_by(answered);
        let _named = self.state().start_write(tip, cache, Some(blocks)).unwrap();
        self.started = Some(StartedWrite {
            model: self.model.clone(),
            tip,
            word,
        });
    }

    /// The blocks of the write started are durable: it goes on to its end.
    fn finish_write(&mut self) {
        let Some(started) = self.started.take() else {
            return;
        };
        started.word.send(Ok(())).unwrap();
        self.state().finish_write().unwrap();
        assert_eq!(self.state().written_tip(), started.tip);
        self.written = started.model;
    }

    fn write(&mut self) {
        self.finish_write();
        let cache = self.cache_after_a_write();
        let tip = tip_at(self.next_height(), self.branch);
        self.state().write_with(tip, cache).unwrap();
        self.written = self.model.clone();
    }

    /// A crash: a write cut before one of its steps, then a reopening, which finds the last state
    /// named, the one before this write or the one it wrote. The step may be one of a merge that goes on
    /// beside the blocks: the block that follows is then told of it, before any write.
    fn cut_a_write(&mut self) {
        self.write();
        let step = CUT_STEPS[self.dice.below(CUT_STEPS.len())];
        let occurrence = u32::try_from(1 + self.dice.below(3)).unwrap();
        self.open(FaultPlan::stop_before(step, occurrence));
        let mut attempted = self.model.clone();
        for _ in 0..4 {
            if let Err(refusal) = self.try_to_connect() {
                assert_says_the_store_stopped(&refusal, step);
                break;
            }
            attempted = self.model.clone();
            let tip = tip_at(self.next_height(), self.branch);
            if self.state().write_with(tip, CacheAfterWrite::Kept).is_err() {
                break;
            }
            self.written = self.model.clone();
        }
        self.open(FaultPlan::none());
        let found_tip = self.state().written_tip();
        let attempted_height = self.base_height + u32::try_from(attempted.blocks.len()).unwrap();
        if found_tip.height == attempted_height {
            self.written = attempted;
        }
        self.model = self.written.clone();
        let expected_height = self.next_height();
        assert_eq!(
            found_tip.height, expected_height,
            "cut before {step:?} {occurrence}"
        );
    }

    /// A state dropped and opened again. Of a write started, it finds the end or nothing; nothing
    /// when its blocks were never stored.
    fn reopen(&mut self) {
        let Some(started) = self.started.take() else {
            self.open(FaultPlan::none());
            self.model = self.written.clone();
            return;
        };
        let are_blocks_stored = self.dice.one_in(2);
        if are_blocks_stored {
            started.word.send(Ok(())).unwrap();
        }
        drop(started.word);
        self.open(FaultPlan::none());
        if self.state().written_tip() == started.tip {
            // Without its blocks, only a write that changed nothing since the one before is found.
            assert!(are_blocks_stored || started.model.coins == self.written.coins);
            self.written = started.model;
        }
        self.model = self.written.clone();
    }

    /// The state says what the map says: each coin, one by one and in the walk, the count, and
    /// nothing of the coins undone or spent.
    fn check(&mut self, step: u32) {
        let mut walked = Vec::new();
        let state = self.state.as_ref().unwrap();
        let walk = state
            .for_each_current_coin(&mut |outpoint, coin| walked.push((*outpoint, coin.clone())));
        let expected: Vec<(OutPoint, Coin)> = self
            .model
            .coins
            .iter()
            .map(|(outpoint, coin)| (*outpoint, coin.clone()))
            .collect();
        if self.started.is_some() {
            assert_eq!(walk, Err(PagedStateError::WriteUnderWay));
        } else {
            walk.unwrap();
            assert_eq!(walked, expected, "walk at step {step}");
        }
        assert_eq!(state.coin_count(), expected.len(), "count at step {step}");
        for (outpoint, coin) in &expected {
            assert_eq!(
                state.coin(outpoint).unwrap().as_ref(),
                Some(coin),
                "step {step}"
            );
        }
        for transaction in &self.undone {
            for creation in &transaction.created {
                let in_the_model = self.model.coins.get(&creation.outpoint);
                assert_eq!(
                    state.coin(&creation.outpoint).unwrap().as_ref(),
                    in_the_model,
                    "step {step}"
                );
            }
        }
    }

    fn play(mut self, is_cut: bool) {
        for step in 0..STEPS_PER_HISTORY {
            match self.dice.below(20) {
                0..=9 => self.connect(),
                10..=12 => self.undo(),
                13 => self.refuse(),
                14 => self.write(),
                15 => self.start_write(),
                16 => self.finish_write(),
                17 => self.reopen(),
                _ if is_cut => self.cut_a_write(),
                _ => {
                    self.write();
                    self.reopen();
                }
            }
            self.check(step);
        }
        self.finish_write();
        self.state = None;
        std::fs::remove_dir_all(&self.directory).unwrap();
    }
}

fn created_in(changes: &BlockChanges, outpoint: &OutPoint) -> Option<Coin> {
    for transaction in &changes.transactions {
        for creation in &transaction.created {
            if creation.outpoint == *outpoint {
                return Some(creation.coin.clone());
            }
        }
    }
    None
}

fn seed_count() -> u64 {
    std::env::var("MODEL_SEEDS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(DEFAULT_SEED_COUNT)
}

/// No undone transaction is confirmed again.
#[test]
fn derived_the_state_on_disk_follows_a_plain_map_over_random_histories() {
    for seed in 0..seed_count() {
        History::start("plain", seed, false).play(false);
    }
}

/// The same with each write step cut in turn by a fault, then a reopening.
#[test]
fn inverse_the_state_reopened_after_a_cut_write_is_a_state_that_was_written() {
    for seed in 0..seed_count() {
        History::start("cut", 1_000 + seed, false).play(true);
    }
}

/// The undone transactions are confirmed again at other heights.
#[test]
fn derived_the_state_follows_the_map_when_undone_transactions_are_confirmed_again() {
    for seed in 0..seed_count() {
        History::start("again", 2_000 + seed, true).play(true);
    }
}
