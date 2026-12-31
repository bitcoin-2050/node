//! The indexes of the transactions: where each one of the active chain was confirmed, looked for by its identifier (`-txindex`) or by an output that it
//! spends (`-txospenderindex`). Each is built by its own thread from the stored blocks behind the active chain, and refused with pruning.

pub mod runs;

use std::cmp::Reverse;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread::JoinHandle;

use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{
    BlockHash, BlockView, ByteReader, OutPoint, Transaction, TransactionView, Txid,
};
use bitcoin2050_utxo_store::held_files;

use crate::clock::Instant;
use crate::index_progress::{IndexProgress, IndexSummary, TipReach};
use crate::index_walk::{known_block, last_shared_block};
use crate::logging::LogCategory;
use crate::memory_owners::{MemoryOwner, record_usize};
use crate::services::chain_view::{ChainEntry, PublishedChain, ReadFailure};
use crate::siphash::{SipHashKey, siphash_2_4};
use crate::system_files::may_be_there;
use crate::transaction_in_block::{CoinsTaken, find_transaction_in_block};
use runs::{PlaceRecord, Run, RunCoverage, RunError, RunHeader, RunPlan, merge_runs, write_run};

/// The index's name, as `getindexinfo` lists it.
pub const TRANSACTION_INDEX_NAME: &str = "txindex";
/// That of the index of who spends each output.
pub const SPENDER_INDEX_NAME: &str = "txospenderindex";

/// The index's directory beside the node's state, `indexes/txindex`.
pub const INDEX_DIRECTORY: &str = "indexes/txindex";
/// That of the index of who spends each output.
const SPENDER_INDEX_DIRECTORY: &str = "indexes/txospenderindex";

/// What an index finds a transaction by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookedForBy {
    /// Its identifier.
    Identifier,
    /// An output that it spends.
    SpentOutput,
}

impl LookedForBy {
    /// The index's name, which is that of its option too.
    #[must_use]
    pub const fn index_name(self) -> &'static str {
        match self {
            LookedForBy::Identifier => TRANSACTION_INDEX_NAME,
            LookedForBy::SpentOutput => SPENDER_INDEX_NAME,
        }
    }

    /// What the log calls the index.
    const fn title(self) -> &'static str {
        match self {
            LookedForBy::Identifier => "transaction index",
            LookedForBy::SpentOutput => "spender index",
        }
    }

    const fn memory_owner(self) -> MemoryOwner {
        match self {
            LookedForBy::Identifier => MemoryOwner::TransactionIndex,
            LookedForBy::SpentOutput => MemoryOwner::SpenderIndex,
        }
    }

    /// The index's directory beside the node's state file.
    #[must_use]
    pub fn directory_beside(self, state_file: &Path) -> PathBuf {
        let state_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
        state_directory.join(match self {
            LookedForBy::Identifier => INDEX_DIRECTORY,
            LookedForBy::SpentOutput => SPENDER_INDEX_DIRECTORY,
        })
    }

    /// The records of a stored block at `height`: none for the genesis block, whose payment is no coin. `None` when the bytes do not read as a block.
    fn records_of_block(self, height: u32, block_bytes: &[u8]) -> Option<Vec<PlaceRecord>> {
        match self {
            LookedForBy::Identifier => records_of_block(height, block_bytes),
            LookedForBy::SpentOutput => spenders_of_block(height, block_bytes),
        }
    }
}

/// The records gathered in memory before they are written as a run: 4 MiB.
pub const RECORDS_PER_RUN: usize = 1 << 18;

/// How many runs of one tier merge into one of the next tier.
pub const MERGE_FAN_IN: usize = 4;

/// A transaction found by the index, with its block on the active chain.
#[derive(Debug, Clone)]
pub struct IndexedTransaction {
    pub transaction: Transaction,
    /// Its block's entry on the active chain.
    pub entry: ChainEntry,
    /// The coins it took among those of its block, for `getrawtransaction`'s verbosity 2.
    pub coins_taken: CoinsTaken,
}

/// Why the index cannot open, write or read.
#[derive(Debug)]
pub enum TransactionIndexError {
    /// A run cannot be written or read.
    Run(RunError),
    /// The index's directory cannot be read or written.
    Directory {
        /// The directory.
        path: PathBuf,
        /// The refusal.
        source: std::io::Error,
    },
    /// The index's thread cannot start.
    Thread(std::io::Error),
    /// The block where the index places a transaction cannot be read: nothing says whether it holds it.
    Block {
        /// The height of the block on the active chain.
        height: u32,
        /// Why it cannot be read.
        failure: ReadFailure,
    },
}

impl std::fmt::Display for TransactionIndexError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransactionIndexError::Run(error) => write!(formatter, "{error}"),
            TransactionIndexError::Directory { path, source } => write!(
                formatter,
                "transaction index directory {}: {source}",
                path.display()
            ),
            TransactionIndexError::Thread(error) => {
                write!(formatter, "transaction index thread: {error}")
            }
            TransactionIndexError::Block { height, failure } => write!(
                formatter,
                "transaction index: the block {height}, where it places the transaction, cannot be read: {failure}"
            ),
        }
    }
}

impl std::error::Error for TransactionIndexError {}

impl From<RunError> for TransactionIndexError {
    fn from(error: RunError) -> Self {
        TransactionIndexError::Run(error)
    }
}

/// The records indexed since the last run was written, and the first height they cover.
#[derive(Debug, Default)]
struct PendingRecords {
    records: Vec<PlaceRecord>,
    first_height: Option<u32>,
}

/// The transaction index, shared by its thread and the interfaces.
#[derive(Debug)]
pub struct TransactionIndex {
    looked_for_by: LookedForBy,
    directory: PathBuf,
    runs: RwLock<Vec<Arc<Run>>>,
    pending: Mutex<PendingRecords>,
    progress: IndexProgress,
    next_sequence: AtomicU64,
    /// The records that make a run: [`RECORDS_PER_RUN`], fewer in the tests.
    records_per_run: usize,
    /// The runs that a reading found changed by the disk, until the index's thread forgets them.
    damaged_runs: Mutex<Vec<PathBuf>>,
}

/// The key of a txid: its first eight bytes in the internal order, read big-endian.
#[must_use]
pub fn key_of(txid: &Txid) -> u64 {
    let mut key_bytes = [0_u8; 8];
    key_bytes.copy_from_slice(&txid.as_hash().as_bytes()[..8]);
    u64::from_be_bytes(key_bytes)
}

/// The key of an output: a hash of the whole of it, as the outputs of one transaction are many.
fn key_of_output(output: &OutPoint) -> u64 {
    /// The key hides nothing: whoever makes two outputs with one hash has one more transaction read.
    const NO_SECRET: SipHashKey = SipHashKey {
        first_half: 0,
        second_half: 0,
    };
    let mut message = [0_u8; 36];
    let (txid_bytes, index_bytes) = message.split_at_mut(32);
    txid_bytes.copy_from_slice(output.txid.as_hash().as_bytes());
    index_bytes.copy_from_slice(&output.output_index.to_le_bytes());
    siphash_2_4(NO_SECRET, &message)
}

impl TransactionIndex {
    /// Opens the index in `directory`: its runs read back, those a crash left behind deleted (the
    /// module `recovery`).
    ///
    /// # Errors
    ///
    /// [`TransactionIndexError`].
    pub fn open(directory: &Path) -> Result<TransactionIndex, TransactionIndexError> {
        TransactionIndex::open_with_runs_of(directory, RECORDS_PER_RUN)
    }

    /// The same index, empty or made so before, whose transactions are looked for by `looked_for_by`.
    #[must_use]
    pub fn finding_by(self, looked_for_by: LookedForBy) -> TransactionIndex {
        TransactionIndex {
            looked_for_by,
            ..self
        }
    }

    /// [`TransactionIndex::open`], a run being written once `records_per_run` records gathered.
    fn open_with_runs_of(
        directory: &Path,
        records_per_run: usize,
    ) -> Result<TransactionIndex, TransactionIndexError> {
        std::fs::create_dir_all(directory).map_err(|source| TransactionIndexError::Directory {
            path: directory.to_path_buf(),
            source,
        })?;
        let recovered = recovery::recover_runs(directory)?;
        let progress = IndexProgress::default();
        let best = recovered.runs.last().map(|run| {
            let coverage = run.header().coverage;
            (coverage.last_block, coverage.last_height)
        });
        progress.set_best(best, TipReach::Behind);
        Ok(TransactionIndex {
            looked_for_by: LookedForBy::Identifier,
            directory: directory.to_path_buf(),
            runs: RwLock::new(recovered.runs),
            pending: Mutex::new(PendingRecords::default()),
            progress,
            next_sequence: AtomicU64::new(recovered.next_sequence),
            records_per_run,
            damaged_runs: Mutex::new(Vec::new()),
        })
    }

    /// The transaction `txid` names, in its block on the active chain, when indexed.
    ///
    /// `None` says that no block the index holds confirms it: whoever answers "it does not exist" looks first whether the index
    /// is synced ([`TransactionIndex::summary`]), after this search and not before, as a run forgotten meanwhile hides its
    /// transactions.
    ///
    /// # Errors
    ///
    /// [`TransactionIndexError::Run`] when a run cannot be read, or is not what was written: the index's thread then forgets
    /// it and indexes its blocks again. [`TransactionIndexError::Block`] when the block of the transaction cannot be read.
    pub fn find(
        &self,
        txid: &Txid,
        chain: &PublishedChain,
    ) -> Result<Option<IndexedTransaction>, TransactionIndexError> {
        for candidate in self.candidates_or_note_damage(key_of(txid))? {
            let Some(entry) = chain.active_at(candidate.height) else {
                continue;
            };
            let is_wanted = |transaction: &Transaction| transaction.txid() == *txid;
            if let Some(found) = confirmed_at(chain, entry, candidate, is_wanted)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// The transaction `txid` names, in a block that left the active chain, when no block of the chain holds it: of several, the one of most work. Its records
    /// stay in the index, and whoever followed it learns where it was.
    ///
    /// # Errors
    ///
    /// Those of [`TransactionIndex::find`].
    pub fn find_off_the_chain(
        &self,
        txid: &Txid,
        chain: &PublishedChain,
    ) -> Result<Option<IndexedTransaction>, TransactionIndexError> {
        let candidates = self.candidates_or_note_damage(key_of(txid))?;
        if candidates.is_empty() {
            return Ok(None);
        }
        let mut left_blocks = chain.off_chain_entries();
        left_blocks.retain(|block| block.block_position.is_some());
        left_blocks.sort_unstable_by_key(|block| Reverse(block.chain_work));
        for block in left_blocks {
            let at_its_height = candidates
                .iter()
                .filter(|candidate| candidate.height == block.height);
            for candidate in at_its_height {
                let is_wanted = |transaction: &Transaction| transaction.txid() == *txid;
                if let Some(found) = confirmed_at(chain, block, *candidate, is_wanted)? {
                    return Ok(Some(found));
                }
            }
        }
        Ok(None)
    }

    /// The transaction that spends `output`, in its block on the chain that the index has: a block taken back stays there until another takes its
    /// place.
    ///
    /// # Errors
    ///
    /// Those of [`TransactionIndex::find`].
    pub fn find_spender(
        &self,
        output: &OutPoint,
        chain: &PublishedChain,
    ) -> Result<Option<IndexedTransaction>, TransactionIndexError> {
        let best = self.progress.best();
        let Some(best) = best.and_then(|(block_hash, _)| chain.entry_of(&block_hash)) else {
            return Ok(None);
        };
        for candidate in self.candidates_or_note_damage(key_of_output(output))? {
            let Some(entry) = chain.ancestor_at(&best, candidate.height) else {
                continue;
            };
            let is_wanted = |transaction: &Transaction| {
                let mut inputs = transaction.inputs.iter();
                inputs.any(|input| input.previous_output == *output)
            };
            if let Some(found) = confirmed_at(chain, entry, candidate, is_wanted)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn candidates_or_note_damage(
        &self,
        key: u64,
    ) -> Result<Vec<PlaceRecord>, TransactionIndexError> {
        self.candidates(key).inspect_err(|error| {
            self.note_damage(error);
        })
    }

    /// Keeps the run that `error` says damaged, for the index's thread to forget it, and says the index behind from now
    /// on; whether the error says a damage.
    fn note_damage(&self, error: &TransactionIndexError) -> DamageNote {
        let TransactionIndexError::Run(RunError::Damaged { path, .. }) = error else {
            return DamageNote::NotADamage;
        };
        let mut damaged_runs = self.lock_damaged_runs();
        if !damaged_runs.contains(path) {
            crate::log_warning!("{error}");
            damaged_runs.push(path.clone());
        }
        drop(damaged_runs);
        self.progress.say_behind();
        DamageNote::Noted
    }

    fn has_noted_damage(&self) -> bool {
        !self.lock_damaged_runs().is_empty()
    }

    /// Forgets the runs noted as damaged, every newer run and the records in memory, whose heights would follow a gap; the
    /// index falls back to the end of the runs kept, and its thread indexes the blocks above again.
    fn forget_damaged_runs(&self) {
        let damaged_runs = std::mem::take(&mut *self.lock_damaged_runs());
        if damaged_runs.is_empty() {
            return;
        }
        let forgotten =
            self.forget_runs_from(|run| damaged_runs.iter().any(|path| path == run.path()));
        if let Some(first) = forgotten.first() {
            crate::log_warning!(
                "{}: {} runs forgotten, from {}; their blocks are indexed again",
                self.looked_for_by.title(),
                forgotten.len(),
                first.path().display()
            );
        }
    }

    /// Forgets the runs that end with a block unknown to `chain`: a node that was killed starts again under the blocks it had connected
    /// last, and the index goes on from the last run under them, not from the first block.
    fn forget_runs_above_the_node(&self, chain: &PublishedChain) {
        let is_unknown = |block_hash: &BlockHash| known_block(chain, block_hash).is_none();
        let Some((best_hash, best_height)) = self.progress.best() else {
            return;
        };
        if !is_unknown(&best_hash) {
            return;
        }
        let forgotten = self.forget_runs_from(|run| is_unknown(&run.header().coverage.last_block));
        crate::log_info!(
            "{}: the node starts again under block {best_height}, the last one indexed: {} runs are forgotten, and the index goes on from block {}",
            self.looked_for_by.title(),
            forgotten.len(),
            self.progress.best().map_or(0, |(_hash, height)| height)
        );
    }

    /// Forgets the first run that `is_lost`, every newer one and the records in memory; the index falls back to the end of the runs kept.
    fn forget_runs_from(&self, is_lost: impl Fn(&Run) -> bool) -> Vec<Arc<Run>> {
        let forgotten = {
            let mut runs = self.write_runs();
            let Some(first_lost) = runs.iter().position(|run| is_lost(run)) else {
                return Vec::new();
            };
            let forgotten = runs.split_off(first_lost);
            let best = runs.last().map(|run| {
                let coverage = run.header().coverage;
                (coverage.last_block, coverage.last_height)
            });
            // Before the runs are let go: a search that misses a forgotten run finds the index behind.
            self.progress.fall_back_to(best);
            forgotten
        };
        *self.lock_pending() = PendingRecords::default();
        for run in &forgotten {
            remove_forgotten_run(run.path());
        }
        let are_all_gone = !forgotten.iter().any(|run| may_be_there(run.path()));
        if let Some(first) = forgotten.first().filter(|_| are_all_gone) {
            // The runs made again leave no hole after those kept: it would tell of a file that is gone.
            let sequence = first.header().first_sequence;
            self.next_sequence.store(sequence, Ordering::Relaxed);
        }
        forgotten
    }

    /// The index's progress, for `getindexinfo`.
    #[must_use]
    pub fn summary(&self) -> IndexSummary {
        self.progress.summary()
    }

    /// Why the index does not go on ([`IndexProgress::why_it_stays`]).
    #[must_use]
    pub fn why_it_stays(&self) -> Option<String> {
        self.progress.why_it_stays()
    }

    /// Whether the index has the chain of `tip` and blocks above it, that the operator took back: the spenders of their outputs are told of until other
    /// blocks take their place.
    fn stays_above(&self, tip: &ChainEntry, chain: &PublishedChain) -> bool {
        if self.looked_for_by != LookedForBy::SpentOutput {
            return false;
        }
        let Some((best_hash, best_height)) = self.progress.best() else {
            return false;
        };
        let shared = last_shared_block(chain, &best_hash);
        best_height > tip.height && shared.is_some_and(|shared| shared.block_hash == tip.block_hash)
    }

    /// Whether [`Self::find_spender`] knows every block up to the tip of `chain`, once the index is given the time to reach it.
    #[must_use]
    pub fn has_the_whole_of(&self, chain: &PublishedChain) -> bool {
        let Some(tip) = chain.tip() else {
            return false;
        };
        (self.summary().is_synced && self.stays_above(&tip, chain))
            || self.wait_until_synced_to(&tip)
    }

    /// Waits for the index to reach the tip ([`IndexProgress::wait_until_synced_to`]).
    #[must_use]
    pub fn wait_until_synced_to(&self, tip: &ChainEntry) -> bool {
        self.progress.wait_until_synced_to(tip)
    }

    /// The runs on disk, oldest first.
    #[must_use]
    pub fn run_count(&self) -> usize {
        self.read_runs().len()
    }

    /// Every record of `key`, the highest block first: those in memory, then each run's, the newest
    /// first.
    fn candidates(&self, key: u64) -> Result<Vec<PlaceRecord>, TransactionIndexError> {
        let mut found: Vec<PlaceRecord> = Vec::new();
        for record in &self.lock_pending().records {
            if record.key == key {
                found.push(*record);
            }
        }
        let runs = self.read_runs().clone();
        for run in runs.iter().rev() {
            found.extend(run.records_with_key(key)?);
        }
        found.sort_unstable_by(|left, right| {
            right
                .height
                .cmp(&left.height)
                .then(left.position.cmp(&right.position))
        });
        found.dedup();
        Ok(found)
    }

    /// Adds the records of the block of `entry`, which becomes the best block; writes a run when
    /// enough records gathered.
    fn append_block(
        &self,
        entry: &ChainEntry,
        records: Vec<PlaceRecord>,
    ) -> Result<(), TransactionIndexError> {
        let gathered = {
            let mut pending = self.lock_pending();
            pending.first_height.get_or_insert(entry.height);
            pending.records.extend(records);
            pending.records.len()
        };
        self.progress.advance_to((entry.block_hash, entry.height));
        if gathered >= self.records_per_run {
            self.flush()?;
        }
        self.probe_memory();
        Ok(())
    }

    /// Writes the records in memory as a run, then merges the tiers that fill up.
    fn flush(&self) -> Result<(), TransactionIndexError> {
        let (mut records, first_height) = {
            let pending = self.lock_pending();
            (pending.records.clone(), pending.first_height)
        };
        let Some((last_block, last_height)) = self.progress.best() else {
            return Ok(());
        };
        if records.is_empty() {
            return Ok(());
        }
        let writing_start = Instant::now();
        records.sort_unstable();
        let sequence = self.next_sequence.load(Ordering::Relaxed);
        let header = RunHeader {
            first_sequence: sequence,
            record_count: records.len() as u64,
            coverage: RunCoverage {
                first_height: first_height.unwrap_or(last_height),
                last_height,
                last_block,
            },
        };
        let plan = RunPlan {
            directory: &self.directory,
            sequence,
            header,
        };
        let record_count = records.len();
        let run = write_run(&plan, records.into_iter().map(Ok))?;
        // Once the file is there: a hole in the sequences tells of one that is gone.
        self.next_sequence.store(sequence + 1, Ordering::Relaxed);
        self.write_runs().push(Arc::new(run));
        *self.lock_pending() = PendingRecords::default();
        crate::log_debug!(
            LogCategory::Bench,
            "{}: run {sequence} of {record_count} records to height {last_height} written in {:.3} s",
            self.looked_for_by.index_name(),
            writing_start.elapsed().as_secs_f64()
        );
        self.merge_full_tiers()
    }

    /// Merges the newest [`MERGE_FAN_IN`] runs while they share a tier.
    fn merge_full_tiers(&self) -> Result<(), TransactionIndexError> {
        loop {
            let runs = self.read_runs().clone();
            let Some(inputs) = mergeable_tail(&runs) else {
                return Ok(());
            };
            self.merge_newest(&inputs)?;
        }
    }

    /// Puts every run in one, however few there are (`-forcecompactdb`), and waits for it: before the index follows the chain.
    ///
    /// # Errors
    ///
    /// [`TransactionIndexError`].
    pub fn put_files_together(&self) -> Result<(), TransactionIndexError> {
        let runs = self.read_runs().clone();
        if runs.len() > 1 {
            self.merge_newest(&runs)?;
        }
        Ok(())
    }

    /// Puts `inputs`, the newest runs, in one that takes their place.
    fn merge_newest(&self, inputs: &[Arc<Run>]) -> Result<(), TransactionIndexError> {
        let sequence = self.next_sequence.load(Ordering::Relaxed);
        let merging_start = Instant::now();
        let input_runs: Vec<&Run> = inputs.iter().map(AsRef::as_ref).collect();
        let merged = merge_runs(&self.directory, sequence, &input_runs)?;
        self.next_sequence.store(sequence + 1, Ordering::Relaxed);
        crate::log_debug!(
            LogCategory::Bench,
            "{}: {} runs merged into run {sequence} of {} records in {:.3} s",
            self.looked_for_by.index_name(),
            inputs.len(),
            merged.header().record_count,
            merging_start.elapsed().as_secs_f64()
        );
        {
            let mut current = self.write_runs();
            let kept = current.len().saturating_sub(inputs.len());
            current.truncate(kept);
            current.push(Arc::new(merged));
        }
        for input in inputs {
            remove_replaced_run(input.path());
        }
        Ok(())
    }

    /// The bytes it holds: the records in memory at their capacity, and the sparse keys of every
    /// run.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        let pending_bytes = self
            .lock_pending()
            .records
            .capacity()
            .saturating_mul(size_of::<PlaceRecord>());
        let mut sparse_bytes: usize = 0;
        for run in self.read_runs().iter() {
            sparse_bytes = sparse_bytes.saturating_add(run.sparse_key_bytes());
        }
        pending_bytes.saturating_add(sparse_bytes)
    }

    fn probe_memory(&self) {
        record_usize(self.looked_for_by.memory_owner(), self.heap_bytes());
    }

    fn lock_pending(&self) -> MutexGuard<'_, PendingRecords> {
        // The records are replaced whole, so a thread that panicked leaves usable ones.
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_damaged_runs(&self) -> MutexGuard<'_, Vec<PathBuf>> {
        // A path is pushed whole, so a thread that panicked leaves a usable list.
        self.damaged_runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn read_runs(&self) -> std::sync::RwLockReadGuard<'_, Vec<Arc<Run>>> {
        self.runs.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_runs(&self) -> std::sync::RwLockWriteGuard<'_, Vec<Arc<Run>>> {
        self.runs.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Deletes a run a merge replaced. One that stays is deleted at the next opening, as the merged run
/// names the runs it replaces.
fn remove_replaced_run(path: &Path) {
    if let Err(error) = held_files::remove_file(path) {
        crate::log_warning!(
            "transaction index: the merged run {} stays until the next start ({error})",
            path.display()
        );
    }
}

/// Whether an error told of a run that the disk changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DamageNote {
    /// It did: the run is kept to be forgotten.
    Noted,
    /// It told of something else.
    NotADamage,
}

/// Deletes a run forgotten for its damage, or for following one. One that stays is read again at the next opening: its
/// damage, found again, forgets it again.
fn remove_forgotten_run(path: &Path) {
    if let Err(error) = held_files::remove_file(path) {
        crate::log_warning!(
            "transaction index: the forgotten run {} is not deleted ({error})",
            path.display()
        );
    }
}

/// The tier of a run: 0 up to [`RECORDS_PER_RUN`] records, one more for each [`MERGE_FAN_IN`] times
/// as many.
#[must_use]
pub fn tier_of(record_count: u64) -> u32 {
    let mut tier = 0;
    let mut ceiling = RECORDS_PER_RUN as u64;
    while record_count > ceiling {
        ceiling = ceiling.saturating_mul(MERGE_FAN_IN as u64);
        tier += 1;
    }
    tier
}

/// The newest [`MERGE_FAN_IN`] runs, when they share a tier.
fn mergeable_tail(runs: &[Arc<Run>]) -> Option<Vec<Arc<Run>>> {
    let tail_start = runs.len().checked_sub(MERGE_FAN_IN)?;
    let tail = runs.get(tail_start..)?;
    let first_tier = tier_of(tail.first()?.header().record_count);
    let is_one_tier = tail
        .iter()
        .all(|run| tier_of(run.header().record_count) == first_tier);
    if !is_one_tier {
        return None;
    }
    Some(tail.to_vec())
}

/// The transaction at the place `candidate` names in the block of `entry`, when it `is_wanted`: another branch may have been indexed at this height, and
/// two transactions may share a key.
///
/// # Errors
///
/// [`TransactionIndexError::Block`]: a block that cannot be read back says nothing of what it holds.
fn confirmed_at(
    chain: &PublishedChain,
    entry: ChainEntry,
    candidate: PlaceRecord,
    is_wanted: impl Fn(&Transaction) -> bool,
) -> Result<Option<IndexedTransaction>, TransactionIndexError> {
    let bytes = chain
        .read_block(&entry)
        .map_err(|failure| TransactionIndexError::Block {
            height: candidate.height,
            failure,
        })?;
    let Ok(wanted_position) = usize::try_from(candidate.position) else {
        return Ok(None);
    };
    let found = find_transaction_in_block(&bytes, |position, _| position == wanted_position);
    let Some(found) = found else {
        return Ok(None);
    };
    if !is_wanted(&found.transaction) {
        return Ok(None);
    }
    Ok(Some(IndexedTransaction {
        transaction: found.transaction,
        entry,
        coins_taken: found.coins_taken,
    }))
}

/// The records of a stored block at `height`: none for the genesis block. `None` when the bytes do
/// not read as a block.
#[must_use]
pub fn records_of_block(height: u32, block_bytes: &[u8]) -> Option<Vec<PlaceRecord>> {
    if height == 0 {
        return Some(Vec::new());
    }
    let mut reader = ByteReader::new(block_bytes);
    reader.read_bytes(BLOCK_HEADER_SIZE_BYTES).ok()?;
    let transaction_count = reader.read_compact_size().ok()?;
    let mut records = Vec::new();
    for position in 0..transaction_count {
        let transaction = TransactionView::decode(&mut reader).ok()?;
        let txid = transaction.identifiers().txid;
        records.push(PlaceRecord {
            key: key_of(&txid),
            height,
            position: u32::try_from(position).ok()?,
        });
    }
    reader.expect_end().ok()?;
    Some(records)
}

/// The records of the outputs spent in a stored block at `height`, each with the place of its spender.
fn spenders_of_block(height: u32, block_bytes: &[u8]) -> Option<Vec<PlaceRecord>> {
    if height == 0 {
        return Some(Vec::new());
    }
    let block = BlockView::decode_exact(block_bytes).ok()?;
    let mut records = Vec::new();
    // The first transaction of a block spends nothing.
    for (position, transaction) in (0_u32..).zip(&block.transactions).skip(1) {
        for input in transaction.inputs() {
            records.push(PlaceRecord {
                key: key_of_output(&input.previous_output()),
                height,
                position,
            });
        }
    }
    Some(records)
}

/// The index with its thread, which follows the active chain.
#[derive(Debug)]
pub struct RunningTransactionIndex {
    /// The index, for the interfaces.
    pub index: Arc<TransactionIndex>,
    stop_requested: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), TransactionIndexError>>>,
}

impl RunningTransactionIndex {
    /// Opens the index in `directory` and starts its thread on `chain`.
    ///
    /// # Errors
    ///
    /// [`TransactionIndexError`].
    pub fn start(
        directory: &Path,
        chain: PublishedChain,
    ) -> Result<RunningTransactionIndex, TransactionIndexError> {
        RunningTransactionIndex::following(TransactionIndex::open(directory)?, chain)
    }

    /// Starts the thread of `index` on `chain`.
    ///
    /// # Errors
    ///
    /// [`TransactionIndexError::Thread`].
    pub fn following(
        index: TransactionIndex,
        chain: PublishedChain,
    ) -> Result<RunningTransactionIndex, TransactionIndexError> {
        let looked_for_by = index.looked_for_by;
        let index = Arc::new(index);
        if let Some((last_block, _)) = index.progress.best() {
            chain.branches_left().ask_for(last_block);
        }
        let stop_requested = Arc::new(AtomicBool::new(false));
        let thread_index = Arc::clone(&index);
        let thread_stop = Arc::clone(&stop_requested);
        let thread = std::thread::Builder::new()
            .name(looked_for_by.index_name().to_owned())
            .spawn(move || follow::follow_chain(&thread_index, &chain, &thread_stop))
            .map_err(TransactionIndexError::Thread)?;
        Ok(RunningTransactionIndex {
            index,
            stop_requested,
            thread: Some(thread),
        })
    }

    /// Stops the thread, then writes the records in memory as a run. A run found damaged is forgotten with those that
    /// follow it: the next start indexes their blocks again.
    ///
    /// # Errors
    ///
    /// The thread's error, or the last run's.
    pub fn stop(mut self) -> Result<(), TransactionIndexError> {
        self.stop_requested.store(true, Ordering::Release);
        let outcome = match self.thread.take() {
            // A thread that panicked wrote nothing it could not write again.
            Some(thread) => thread.join().unwrap_or(Ok(())),
            None => Ok(()),
        };
        let flushed = self.index.flush();
        if let Err(error) = &flushed {
            self.index.note_damage(error);
        }
        self.index.forget_damaged_runs();
        flushed?;
        outcome
    }
}

mod follow;
mod missed_blocks;
mod recovery;

#[cfg(test)]
mod tests;
