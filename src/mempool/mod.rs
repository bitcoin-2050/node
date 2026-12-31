//! The mempool: the unconfirmed transactions the node accepts, keeps in step with the chain, and
//! relays.

pub mod accept;
pub mod after_block;
pub mod arguments;
#[cfg(test)]
mod best_waiting_tests;
pub mod by_script;
pub mod chain_update;
pub mod chain_view;
pub mod confirmed_coins;
pub mod disconnected;
pub mod entry;
pub mod events;
pub mod fee_rate;
mod graph_changes;
#[cfg(test)]
mod known_dust_tests;
#[cfg(test)]
mod known_policy_tests;
pub mod limits;
#[cfg(test)]
pub(crate) mod looks;
mod mining_chunks;
pub mod options;
pub mod package;
pub mod parent_fees;
mod payment_scripts;
pub mod persistence;
pub mod picture;
pub mod policy;
#[cfg(test)]
mod policy_refusals_tests;
pub mod pre_checks;
pub mod priorities;
mod randomized;
pub mod reject;
pub mod replacement;
pub mod restoring;
pub mod room;
pub mod script_cache;
pub mod script_messages;
pub mod self_check;
pub mod service;
mod spenders;
#[cfg(test)]
mod tests;
mod trim;
pub mod truc;
pub mod usage;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::sync::{Arc, RwLockReadGuard};

use bitcoin2050_block_template::graph::{ChunkKey, TransactionGraph, TransactionGraphError};
use bitcoin2050_block_template::identifier_tables::{IdentifierMap, IdentifierSet};
use bitcoin2050_block_template::script_checks::ScriptExecutionCache;
use bitcoin2050_mempool_cluster::{FeeAndWeight, FeeRateError};
use bitcoin2050_primitives::{OutPoint, Transaction, Txid, Wtxid};
use bitcoin2050_script::SignatureVerifier;

use crate::clock::Instant;
use crate::logging::LogCategory;
use entry::MempoolEntry;
use events::{MempoolEvent, RemovalReason};
use fee_rate::FeeRate;
use limits::RollingMinimumFee;
use options::MempoolOptions;
use script_cache::SharedScriptCache;
use spenders::Spenders;

/// Up to so many transactions that wait, all are sorted, which takes less than a millisecond; more, and the best of them are looked
/// for in the mining order first.
const MOST_SORTED_AT_ONCE: usize = 1_000;

/// A chunk of the mining order: transactions mined together, in their cluster's order.
#[derive(Debug, Clone)]
pub struct MiningChunk {
    /// The transactions, parents before children.
    pub entries: Vec<Arc<MempoolEntry>>,
    /// Their total fee.
    pub fee_sats: i64,
    /// Their total weight, signature operations counted.
    pub adjusted_weight_units: i64,
}

/// What `getmempoolinfo` reports of the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolSummary {
    /// Transactions held (`size`).
    pub transaction_count: usize,
    /// Their virtual sizes summed (`bytes`).
    pub total_vsize_vbytes: u64,
    /// The memory the node would count (`usage`).
    pub usage_bytes: u64,
    /// Their fees summed (`total_fee`).
    pub total_fee_sats: i64,
    /// The size limit (`maxmempool`).
    pub max_size_bytes: u64,
    /// The rate to enter now (`mempoolminfee`): the rolling minimum, at least the minimum relay
    /// rate.
    pub minimum_fee_rate: FeeRate,
    /// The minimum relay rate (`minrelaytxfee`).
    pub min_relay_fee_rate: FeeRate,
    /// The increment of replacements (`incrementalrelayfee`).
    pub incremental_relay_fee_rate: FeeRate,
    /// Transactions submitted here and not yet asked for by a peer (`unbroadcastcount`).
    pub unbroadcast_count: usize,
}

/// The mempool.
#[derive(Debug)]
pub struct Mempool {
    options: MempoolOptions,
    entries: IdentifierMap<Txid, HeldEntry>,
    /// Every entry with its wtxid, side by side in one vector, in no particular order: what compact
    /// block reconstruction walks (`mempool/randomized.rs`).
    randomized_entries: randomized::RandomizedEntries,
    txid_by_wtxid: IdentifierMap<Wtxid, Txid>,
    /// Which mempool transaction spends each outpoint.
    spenders: Spenders,
    graph: TransactionGraph,
    /// The entries by entry time, for expiry.
    entries_by_time: BTreeMap<EntryPlaceInTime, Txid>,
    /// The number of the next arrival, which tells apart the entries of one second.
    next_arrival: u64,
    /// The number of the next event, which starts at 1.
    next_sequence: u64,
    total_vsize_vbytes: u64,
    total_fee_sats: i64,
    /// The memory the node counts for the entries and their transactions, beside the graph.
    usage_bytes: u64,
    randomized: usage::RandomizedCapacity,
    /// The memory the node counts for its transaction graph, kept by [`graph_changes`].
    graph_usage_bytes: u64,
    rolling_minimum: RollingMinimumFee,
    unbroadcast: BTreeSet<Txid>,
    /// What the operator added to the fees of some transactions, held or not ([`priorities`]).
    fee_deltas: BTreeMap<Txid, i64>,
    transactions_updated: u64,
    events: Vec<MempoolEvent>,
    /// What the fee estimator hears, in order, until the runtime takes it.
    estimation_notes: Vec<events::EstimationNote>,
    /// The signature verifier of the policy script checks.
    signature_verifier: SignatureVerifier,
    /// The transactions whose consensus scripts passed on admission, with the block flags they
    /// passed under.
    script_cache: SharedScriptCache,
    /// The confirmed coins the held transactions spend: a template reads them from memory
    /// ([`confirmed_coins`]).
    confirmed_coins: confirmed_coins::ConfirmedCoins,
    /// How many times the policy scripts ran, for the test that a package runs them once per
    /// transaction.
    #[cfg(test)]
    policy_script_runs: std::sync::atomic::AtomicU64,
}

/// An entry and its place among [`Mempool::randomized_entries`].
#[derive(Debug)]
struct HeldEntry {
    entry: Arc<MempoolEntry>,
    randomized_position: usize,
    place_in_time: EntryPlaceInTime,
    /// When it came, by the clock that measures delays: finer than its second of entry.
    arrived_at: Instant,
}

/// Where an entry stands among the others by time: two small numbers, quick to compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct EntryPlaceInTime {
    entry_time_seconds: i64,
    arrival: u64,
}

/// How a transaction was admitted, for the fee estimator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Admission {
    limits: crate::fee_estimation::MempoolLimits,
    submission: crate::fee_estimation::SubmissionKind,
}

impl Admission {
    /// The admission `arguments` describe.
    pub(crate) fn from_arguments(arguments: &accept::AcceptArguments) -> Admission {
        let limits = if arguments.bypasses_limits() {
            crate::fee_estimation::MempoolLimits::Bypassed
        } else {
            crate::fee_estimation::MempoolLimits::Applied
        };
        let submission = if arguments.is_package_submission() {
            crate::fee_estimation::SubmissionKind::Package
        } else {
            crate::fee_estimation::SubmissionKind::Single
        };
        Admission { limits, submission }
    }
}

/// Why the mempool's bookkeeping refused a change: a fault of the caller or of the graph, never a
/// verdict on a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolFault {
    /// The transaction graph refused.
    Graph(TransactionGraphError),
    /// A fee or weight outside what the graph represents.
    FeeRate(FeeRateError),
    /// The script checker was asked something wrong (flags it cannot combine, spent outputs that do
    /// not match the inputs, an input out of range).
    ScriptCheck(bitcoin2050_validation::verify::InputRejection),
    /// A package with no transaction
    EmptyPackage,
}

impl fmt::Display for MempoolFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MempoolFault::Graph(error) => {
                write!(formatter, "the graph of transactions: {error}")
            }
            MempoolFault::FeeRate(error) => {
                write!(formatter, "the fee rate: {error}")
            }
            MempoolFault::ScriptCheck(rejection) => {
                write!(formatter, "the check of the scripts: {rejection}")
            }
            MempoolFault::EmptyPackage => formatter.write_str("a package without any transaction"),
        }
    }
}

impl std::error::Error for MempoolFault {}

impl Mempool {
    /// An empty mempool with `options`.
    #[must_use]
    pub fn new(options: MempoolOptions) -> Mempool {
        let cluster_limits = options.cluster_limits();
        Mempool {
            options,
            entries: IdentifierMap::default(),
            randomized_entries: randomized::RandomizedEntries::default(),
            txid_by_wtxid: IdentifierMap::default(),
            spenders: Spenders::default(),
            graph: TransactionGraph::with_limits(cluster_limits),
            entries_by_time: BTreeMap::new(),
            next_arrival: 0,
            next_sequence: 1,
            total_vsize_vbytes: 0,
            total_fee_sats: 0,
            usage_bytes: 0,
            randomized: usage::RandomizedCapacity::default(),
            graph_usage_bytes: 0,
            rolling_minimum: RollingMinimumFee::default(),
            unbroadcast: BTreeSet::new(),
            fee_deltas: BTreeMap::new(),
            transactions_updated: 0,
            events: Vec::new(),
            estimation_notes: Vec::new(),
            signature_verifier: SignatureVerifier::new(),
            script_cache: SharedScriptCache::new(ScriptExecutionCache::with_budget(
                options.script_cache_bytes,
            )),
            confirmed_coins: confirmed_coins::ConfirmedCoins::default(),
            #[cfg(test)]
            policy_script_runs: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The transactions whose consensus scripts passed on admission, for the template's validity
    /// check: read while the mempool is.
    pub fn script_cache(&self) -> RwLockReadGuard<'_, ScriptExecutionCache> {
        self.script_cache.read()
    }

    /// The same cache, shared with the validation of blocks
    /// ([`script_cache::CachedScriptVerifier`]).
    #[must_use]
    pub fn shared_script_cache(&self) -> SharedScriptCache {
        self.script_cache.clone()
    }

    /// The settings.
    #[must_use]
    pub fn options(&self) -> &MempoolOptions {
        &self.options
    }

    /// How many transactions it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry of `txid`.
    #[must_use]
    pub fn entry(&self, txid: &Txid) -> Option<&Arc<MempoolEntry>> {
        #[cfg(test)]
        looks::note();
        Some(&self.entries.get(txid)?.entry)
    }

    /// The entry of `wtxid`.
    #[must_use]
    pub fn entry_by_wtxid(&self, wtxid: &Wtxid) -> Option<&Arc<MempoolEntry>> {
        let txid = self.txid_by_wtxid.get(wtxid)?;
        self.entry(txid)
    }

    /// Whether `txid` is held.
    #[must_use]
    pub fn contains_txid(&self, txid: &Txid) -> bool {
        self.entries.contains_key(txid)
    }

    /// Whether `wtxid` is held.
    #[must_use]
    pub fn contains_wtxid(&self, wtxid: &Wtxid) -> bool {
        self.txid_by_wtxid.contains_key(wtxid)
    }

    /// The mempool transaction spending `outpoint`.
    #[must_use]
    pub fn spender_of(&self, outpoint: &OutPoint) -> Option<Txid> {
        self.spenders.spender_of(outpoint)
    }

    /// Every entry, in no particular order.
    pub fn entries(&self) -> impl Iterator<Item = &Arc<MempoolEntry>> {
        self.entries.values().map(|held| &held.entry)
    }

    /// Every entry with its wtxid, side by side in one vector, in no particular order: what compact
    /// block reconstruction walks (`mempool/randomized.rs`).
    #[must_use]
    pub fn randomized_entries(&self) -> &[(Wtxid, Arc<MempoolEntry>)] {
        self.randomized_entries.as_slice()
    }

    /// Every txid, sorted.
    #[must_use]
    pub fn txids(&self) -> Vec<Txid> {
        let mut txids: Vec<Txid> = self.entries.keys().copied().collect();
        txids.sort_unstable();
        txids
    }

    /// The current mempool sequence number: `getrawmempool`'s `mempool_sequence`.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.next_sequence
    }

    /// How many changes the mempool went through, which `getblocktemplate`'s long poll watches.
    #[must_use]
    pub fn transactions_updated(&self) -> u64 {
        self.transactions_updated
    }

    /// Counts a new tip, as `UpdateTip` does.
    pub fn count_new_tip(&mut self) {
        self.transactions_updated = self.transactions_updated.saturating_add(1);
    }

    /// The changes since the last call, in order.
    pub fn take_events(&mut self) -> Vec<MempoolEvent> {
        std::mem::take(&mut self.events)
    }

    /// What the fee estimator hears since the last call, in order.
    pub fn take_estimation_notes(&mut self) -> Vec<events::EstimationNote> {
        std::mem::take(&mut self.estimation_notes)
    }

    /// The confirmed coin at `outpoint`, if a held transaction spends it: read from memory.
    #[must_use]
    pub fn confirmed_coin(&self, outpoint: &OutPoint) -> Option<&chain_view::ChainCoin> {
        self.confirmed_coins.coin(outpoint)
    }

    /// The memory the confirmed coins of the held transactions take.
    #[must_use]
    pub fn confirmed_coins_usage_bytes(&self) -> u64 {
        self.confirmed_coins.usage_bytes()
    }

    /// Lets go of every confirmed coin held: a block left the active chain, and the coins its
    /// transactions created with it.
    pub fn release_confirmed_coins(&mut self) {
        self.confirmed_coins.release_all();
    }

    /// Keeps the confirmed coins `spent` that the newly held transaction `transaction` spends,
    /// input by input.
    pub(crate) fn hold_confirmed_coins(
        &mut self,
        transaction: &Transaction,
        spent: &[pre_checks::SpentInput],
    ) {
        for (input, spent_input) in transaction.inputs.iter().zip(spent) {
            if spent_input.origin != pre_checks::CoinOrigin::Chain {
                continue;
            }
            let coin = chain_view::ChainCoin {
                amount_sats: spent_input.amount_sats,
                script_pubkey: spent_input.script_pubkey.clone(),
                height: spent_input.height,
                is_coinbase: spent_input.is_coinbase,
            };
            self.confirmed_coins.hold(input.previous_output, coin);
        }
    }

    /// The memory the node would count for the mempool.
    #[must_use]
    pub fn usage_bytes(&self) -> u64 {
        self.usage_bytes
            .saturating_add(self.randomized.usage_bytes())
            .saturating_add(self.graph_usage_bytes)
    }

    /// What `getmempoolinfo` reports, at the clock's `now_seconds`.
    #[must_use]
    pub fn summary(&self, now_seconds: i64) -> MempoolSummary {
        let rolling = self.minimum_fee_rate_at(now_seconds);
        MempoolSummary {
            transaction_count: self.entries.len(),
            total_vsize_vbytes: self.total_vsize_vbytes,
            usage_bytes: self.usage_bytes(),
            total_fee_sats: self.total_fee_sats,
            max_size_bytes: self.options.max_size_bytes,
            minimum_fee_rate: rolling.max(self.options.min_relay_fee_rate),
            min_relay_fee_rate: self.options.min_relay_fee_rate,
            incremental_relay_fee_rate: self.options.incremental_relay_fee_rate,
            unbroadcast_count: self.unbroadcast.len(),
        }
    }

    /// The transactions that came at `oldest_second` or later, the last to come first, and when each came.
    pub(crate) fn came_since(&self, oldest_second: i64) -> impl Iterator<Item = (Txid, i64)> {
        let oldest_place = EntryPlaceInTime {
            entry_time_seconds: oldest_second,
            arrival: 0,
        };
        let last_first = self.entries_by_time.range(oldest_place..).rev();
        last_first.map(|(place, txid)| (*txid, place.entry_time_seconds))
    }

    /// When the held transaction `txid` came, by the clock that measures delays.
    #[must_use]
    pub(crate) fn arrived_at(&self, txid: &Txid) -> Option<Instant> {
        Some(self.entries.get(txid)?.arrived_at)
    }

    /// Has the held transaction `txid` come at `arrived_at`.
    #[cfg(test)]
    pub(crate) fn set_arrival_for_tests(&mut self, txid: &Txid, arrived_at: Instant) {
        self.entries.get_mut(txid).unwrap().arrived_at = arrived_at;
    }

    /// The chunks in the mining order, best first: what a block template takes.
    #[must_use]
    pub fn chunks_in_mining_order(&self) -> Vec<MiningChunk> {
        let mut chunks = Vec::new();
        for key in self.graph.chunks_in_mining_order() {
            if let Some(chunk) = self.mining_chunk(key) {
                chunks.push(chunk);
            }
        }
        chunks
    }

    /// The chunks of `txid`'s cluster, in the order a miner takes them.
    #[must_use]
    pub fn cluster_chunks(&self, txid: &Txid) -> Vec<MiningChunk> {
        let cluster_id = self.graph.cluster_of(txid);
        let Some(cluster) = cluster_id.and_then(|cluster_id| self.graph.cluster(cluster_id)) else {
            return Vec::new();
        };
        let mut chunks = Vec::with_capacity(cluster.chunks().len());
        for chunk in cluster.chunks() {
            if let Some(chunk) = self.mining_chunk(&chunk.key) {
                chunks.push(chunk);
            }
        }
        chunks
    }

    /// The entries of the chunk `key`.
    fn mining_chunk(&self, key: &ChunkKey) -> Option<MiningChunk> {
        let cluster = self.graph.cluster(key.cluster())?;
        let chunk = cluster.chunks().get(key.chunk_index())?;
        let mut entries = Vec::with_capacity(chunk.transactions.len());
        for txid in &chunk.transactions {
            entries.push(Arc::clone(self.entry(txid)?));
        }
        let fee_and_weight = key.fee_and_weight();
        Some(MiningChunk {
            entries,
            fee_sats: fee_and_weight.fee_sats(),
            adjusted_weight_units: fee_and_weight.weight_units(),
        })
    }

    /// The held transactions of `wtxids`, best first by mining score, a parent before its children.
    #[must_use]
    pub fn best_by_mining_score(&self, wtxids: &[Wtxid]) -> Vec<Arc<MempoolEntry>> {
        let mut unique: Vec<Wtxid> = wtxids.to_vec();
        unique.sort_unstable();
        unique.dedup();
        let mut positioned = Vec::with_capacity(unique.len());
        for wtxid in unique {
            let Some(entry) = self.entry_by_wtxid(&wtxid) else {
                continue;
            };
            let Some(position) = self.mining_position(&entry.txid) else {
                continue;
            };
            positioned.push((position, Arc::clone(entry)));
        }
        positioned.sort_by_key(|(position, _entry)| *position);
        positioned
            .into_iter()
            .map(|(_position, entry)| entry)
            .collect()
    }

    /// Takes out of `waiting` the `count` best of its transactions by mining score, a parent before its children: those that
    /// [`Mempool::best_by_mining_score`] puts first. The ones not held any more leave it too, at the latest once they are as many
    /// as those held.
    ///
    /// The mempool has all its transactions in that order already. When many wait, the best of them are near its start, and are
    /// found there without a look at the others: to sort them all again, each time for a few, took longer than a block takes.
    pub fn take_best(
        &self,
        waiting: &mut IdentifierSet<Wtxid>,
        count: usize,
    ) -> Vec<Arc<MempoolEntry>> {
        if waiting.len() > self.entries.len() {
            waiting.retain(|wtxid| self.entry_by_wtxid(wtxid).is_some());
        }
        if waiting.len() > MOST_SORTED_AT_ONCE
            && let Some(best) = self.first_in_mining_order(waiting, count)
        {
            for entry in &best {
                waiting.remove(&entry.wtxid);
            }
            return best;
        }
        let wtxids: Vec<Wtxid> = waiting.drain().collect();
        let mut best = self.best_by_mining_score(&wtxids);
        let left = best.split_off(count.min(best.len()));
        waiting.extend(left.iter().map(|entry| entry.wtxid));
        best
    }

    /// The first `count` transactions in the mining order that are among `waiting`; `None` when as many others were seen as there
    /// are that wait: it is then no longer to sort these.
    fn first_in_mining_order(
        &self,
        waiting: &IdentifierSet<Wtxid>,
        count: usize,
    ) -> Option<Vec<Arc<MempoolEntry>>> {
        let mut first = Vec::with_capacity(count.min(waiting.len()));
        let mut passed_count = 0;
        for key in self.graph.chunks_in_mining_order() {
            let cluster = self.graph.cluster(key.cluster())?;
            for txid in &cluster.chunks().get(key.chunk_index())?.transactions {
                if first.len() == count {
                    return Some(first);
                }
                let entry = self.entry(txid)?;
                if waiting.contains(&entry.wtxid) {
                    first.push(Arc::clone(entry));
                } else {
                    passed_count += 1;
                }
            }
            if passed_count > waiting.len() {
                return None;
            }
        }
        Some(first)
    }

    /// Where `txid` stands in the mining order: its chunk's place, then its place in the chunk.
    fn mining_position(&self, txid: &Txid) -> Option<(ChunkKey, usize)> {
        let cluster = self.graph.cluster(self.graph.cluster_of(txid)?)?;
        for chunk in cluster.chunks() {
            if let Some(index) = chunk.transactions.iter().position(|member| member == txid) {
                return Some((chunk.key, index));
            }
        }
        None
    }

    /// The mempool parents of `txid`: the held transactions it spends.
    #[must_use]
    pub fn parents_of(&self, txid: &Txid) -> Vec<Txid> {
        let Some(entry) = self.entry(txid) else {
            return Vec::new();
        };
        let mut parents = Vec::new();
        for input in &entry.transaction.inputs {
            let parent = input.previous_output.txid;
            if self.entries.contains_key(&parent) && !parents.contains(&parent) {
                parents.push(parent);
            }
        }
        parents
    }

    /// The mempool children of `txid`: the held transactions spending it.
    #[must_use]
    pub fn children_of(&self, txid: &Txid) -> Vec<Txid> {
        self.graph.children_of(txid).to_vec()
    }

    /// Every mempool ancestor of `txid`, itself excluded.
    #[must_use]
    pub fn ancestors_of(&self, txid: &Txid) -> HashSet<Txid> {
        self.ancestors_of_parents(&self.parents_of(txid))
    }

    /// Every mempool ancestor of a transaction whose mempool parents are `parents`, the parents
    /// included.
    #[must_use]
    pub fn ancestors_of_parents(&self, parents: &[Txid]) -> HashSet<Txid> {
        let mut ancestors = HashSet::new();
        let mut pending: Vec<Txid> = parents.to_vec();
        while let Some(ancestor) = pending.pop() {
            if !ancestors.insert(ancestor) {
                continue;
            }
            pending.extend(self.parents_of(&ancestor));
        }
        ancestors
    }

    /// Every mempool descendant of `txid`, itself included.
    #[must_use]
    pub fn descendants_of(&self, txid: &Txid) -> HashSet<Txid> {
        let mut descendants = HashSet::new();
        if !self.entries.contains_key(txid) {
            return descendants;
        }
        let mut pending = vec![*txid];
        while let Some(descendant) = pending.pop() {
            if !descendants.insert(descendant) {
                continue;
            }
            pending.extend_from_slice(self.graph.children_of(&descendant));
        }
        descendants
    }

    /// The transactions of `txid`'s cluster, in its linearization.
    #[must_use]
    pub fn cluster_members(&self, txid: &Txid) -> Vec<Txid> {
        let Some(cluster_id) = self.graph.cluster_of(txid) else {
            return Vec::new();
        };
        let Some(cluster) = self.graph.cluster(cluster_id) else {
            return Vec::new();
        };
        cluster.linearization().collect()
    }

    /// Marks `txid` as submitted here and not yet asked for.
    pub fn add_unbroadcast(&mut self, txid: Txid) {
        if self.entries.contains_key(&txid) {
            self.unbroadcast.insert(txid);
        }
    }

    /// Whether `txid` was submitted here and no peer has asked for it yet.
    #[must_use]
    pub fn is_unbroadcast(&self, txid: &Txid) -> bool {
        self.unbroadcast.contains(txid)
    }

    /// Forgets `txid` as unbroadcast, once a peer asked for it.
    pub fn remove_unbroadcast(&mut self, txid: &Txid) {
        if self.unbroadcast.remove(txid) {
            crate::log_debug!(
                LogCategory::Mempool,
                "Removed {txid} from set of unbroadcast txns"
            );
        }
    }

    /// The transactions submitted here and not yet asked for.
    #[must_use]
    pub fn unbroadcast_txids(&self) -> Vec<Txid> {
        self.unbroadcast.iter().copied().collect()
    }

    fn take_sequence(&mut self) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        sequence
    }

    /// Adds `entry`, which spends the held `parents`, to the graph and the indexes.
    fn insert_entry(
        &mut self,
        mut entry: MempoolEntry,
        parents: &[Txid],
    ) -> Result<(), MempoolFault> {
        entry.for_templates = mining_chunks::template_entry_of(&entry).map(Arc::new);
        let graph_weight = self.graph_fee_and_weight(&entry)?;
        self.add_to_graph(entry.txid, graph_weight, parents)
            .map_err(MempoolFault::Graph)?;
        self.index_entry(entry);
        Ok(())
    }

    /// A held transaction for the tests of what reads the mempool, which its policy would refuse
    /// for want of the coins it spends.
    #[cfg(test)]
    pub(crate) fn hold_for_tests(&mut self, transaction: &Transaction) {
        self.hold_since_for_tests(transaction, 0);
    }

    /// The other way round.
    #[cfg(test)]
    pub(crate) fn let_go_for_tests(&mut self, txid: &Txid) {
        self.remove_entries(&[*txid], RemovalReason::Expiry)
            .unwrap();
    }

    /// [`Mempool::hold_for_tests`], of a transaction that came at `entry_time_seconds`.
    #[cfg(test)]
    pub(crate) fn hold_since_for_tests(
        &mut self,
        transaction: &Transaction,
        entry_time_seconds: i64,
    ) {
        let raw_bytes =
            transaction.encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
        let size_vbytes = u64::try_from(raw_bytes.len()).unwrap();
        let entry = MempoolEntry {
            transaction: Arc::new(transaction.clone()),
            raw_bytes: Arc::new(raw_bytes),
            txid: transaction.txid(),
            wtxid: transaction.wtxid(),
            fee_sats: 1_000,
            weight_units: 4 * size_vbytes,
            vsize_vbytes: size_vbytes,
            sigop_cost: 0,
            entry_time_seconds,
            entry_height: 0,
            entry_sequence: self.take_sequence(),
            spends_coinbase: false,
            lock_points: entry::LockPoints {
                last_locked_height: -1,
                last_locked_time: -1,
                max_input_block: None,
            },
            inner_usage_bytes: 0,
            for_templates: None,
        };
        self.insert_entry(entry, &[]).unwrap();
    }

    /// The indexes and totals of an entry already in the graph.
    fn index_entry(&mut self, entry: MempoolEntry) {
        let txid = entry.txid;
        for input in &entry.transaction.inputs {
            self.spenders.insert(input.previous_output, txid);
        }
        self.txid_by_wtxid.insert(entry.wtxid, txid);
        let place_in_time = EntryPlaceInTime {
            entry_time_seconds: entry.entry_time_seconds,
            arrival: self.next_arrival,
        };
        self.next_arrival = self.next_arrival.saturating_add(1);
        self.entries_by_time.insert(place_in_time, txid);
        self.total_vsize_vbytes = self.total_vsize_vbytes.saturating_add(entry.vsize_vbytes);
        self.total_fee_sats = self.total_fee_sats.saturating_add(entry.fee_sats);
        self.usage_bytes = self.usage_bytes.saturating_add(entry_usage(&entry));
        self.randomized.push();
        self.transactions_updated = self.transactions_updated.saturating_add(1);
        let entry = Arc::new(entry);
        let randomized_position = self.randomized_entries.push(&entry);
        let held = HeldEntry {
            entry,
            randomized_position,
            place_in_time,
            arrived_at: Instant::now(),
        };
        self.entries.insert(txid, held);
    }

    /// Takes `txid`'s entry out of the map and of the randomized list, the entry moved into its
    /// place told its new place.
    fn take_held_entry(&mut self, txid: &Txid) -> Option<Arc<MempoolEntry>> {
        let held = self.entries.remove(txid)?;
        let moved_txid = self.randomized_entries.remove(held.randomized_position);
        if let Some(moved) = moved_txid.and_then(|moved| self.entries.get_mut(&moved)) {
            moved.randomized_position = held.randomized_position;
        }
        self.entries_by_time.remove(&held.place_in_time);
        Some(held.entry)
    }

    /// Puts `updated` in place of the entry of the same transaction, in the map and in the
    /// randomized list.
    fn replace_entry(&mut self, updated: MempoolEntry) {
        let Some(held) = self.entries.get_mut(&updated.txid) else {
            return;
        };
        held.entry = Arc::new(updated);
        self.randomized_entries
            .replace(held.randomized_position, &held.entry);
    }

    /// Reports `txid` as added, with the next sequence number, if it is still held.
    fn record_added(&mut self, txid: &Txid) {
        let Some(wtxid) = self.entry(txid).map(|entry| entry.wtxid) else {
            return;
        };
        let sequence = self.take_sequence();
        self.events.push(MempoolEvent::Added {
            txid: *txid,
            wtxid,
            sequence,
        });
    }

    /// Tells the fee estimator that `txid`, just added under `admission`, entered, if it is still
    /// held; whether it has mempool parents is read now.
    fn note_added_for_estimation(&mut self, txid: &Txid, admission: Admission) {
        let Some(entry) = self.entry(txid) else {
            return;
        };
        let has_parents = entry
            .transaction
            .inputs
            .iter()
            .any(|input| self.entries.contains_key(&input.previous_output.txid));
        let parents = if has_parents {
            crate::fee_estimation::MempoolParents::Some
        } else {
            crate::fee_estimation::MempoolParents::None
        };
        let note = events::AddedForEstimation {
            txid: *txid,
            fee_sats: entry.fee_sats,
            vsize_vbytes: entry.vsize_vbytes,
            entry_height: entry.entry_height,
            limits: admission.limits,
            submission: admission.submission,
            parents,
        };
        self.estimation_notes
            .push(events::EstimationNote::Added(note));
    }

    /// The fee and signature-operation-adjusted weight the graph orders an entry by.
    fn graph_fee_and_weight(&self, entry: &MempoolEntry) -> Result<FeeAndWeight, MempoolFault> {
        let fee_sats = self.counted_fee_of(entry);
        self.fee_and_adjusted_weight(fee_sats, entry.weight_units, entry.sigop_cost)
            .map_err(MempoolFault::FeeRate)
    }

    /// A transaction's fee and sigop-adjusted weight as the graph counts them: the one place where
    /// the weight becomes a [`FeeAndWeight`].
    pub(crate) fn fee_and_adjusted_weight(
        &self,
        fee_sats: i64,
        weight_units: u64,
        sigop_cost: u64,
    ) -> Result<FeeAndWeight, FeeRateError> {
        let adjusted_weight_units = self.adjusted_weight_units(weight_units, sigop_cost);
        let adjusted_weight_units = i64::try_from(adjusted_weight_units).unwrap_or(i64::MAX);
        FeeAndWeight::transaction(fee_sats, adjusted_weight_units)
    }

    /// The weight, or the signature operations at `bytes_per_sigop` each, whichever is larger.
    #[must_use]
    pub fn adjusted_weight_units(&self, weight_units: u64, sigop_cost: u64) -> u64 {
        let sigop_weight_units = sigop_cost.saturating_mul(self.options.bytes_per_sigop);
        weight_units.max(sigop_weight_units)
    }

    /// Removes `txids` (each held) for `reason` (then the graph's update for all of them at once).
    /// Returns the entries removed.
    fn remove_entries(
        &mut self,
        txids: &[Txid],
        reason: RemovalReason,
    ) -> Result<Vec<Arc<MempoolEntry>>, MempoolFault> {
        let mut removed = Vec::with_capacity(txids.len());
        for txid in txids {
            if let Some(entry) = self.unindex_entry(txid, reason) {
                removed.push(entry);
            }
        }
        let removed_txids: Vec<Txid> = removed.iter().map(|entry| entry.txid).collect();
        self.remove_from_graph(&removed_txids)
            .map_err(MempoolFault::Graph)?;
        Ok(removed)
    }

    /// Takes one entry out of the indexes and totals, and reports it.
    fn unindex_entry(&mut self, txid: &Txid, reason: RemovalReason) -> Option<Arc<MempoolEntry>> {
        let entry = self.take_held_entry(txid)?;
        if reason != RemovalReason::Block {
            self.estimation_notes
                .push(events::EstimationNote::Removed { txid: entry.txid });
        }
        let sequence = self.take_sequence();
        self.events.push(MempoolEvent::Removed {
            txid: entry.txid,
            wtxid: entry.wtxid,
            reason,
            sequence,
        });
        for input in &entry.transaction.inputs {
            self.spenders.remove(&input.previous_output);
            self.confirmed_coins.release(&input.previous_output);
        }
        self.txid_by_wtxid.remove(&entry.wtxid);
        if self.unbroadcast.remove(&entry.txid) {
            crate::log_debug!(
                LogCategory::Mempool,
                "Removed {} from set of unbroadcast txns before confirmation that txn was sent out",
                entry.txid
            );
        }
        self.total_vsize_vbytes = self.total_vsize_vbytes.saturating_sub(entry.vsize_vbytes);
        self.total_fee_sats = self.total_fee_sats.saturating_sub(entry.fee_sats);
        self.usage_bytes = self.usage_bytes.saturating_sub(entry_usage(&entry));
        self.randomized.remove();
        self.transactions_updated = self.transactions_updated.saturating_add(1);
        Some(entry)
    }

    /// `txids` and all their descendants, each once, in txid order: the order their removals are
    /// told in no longer follows a hash set drawn anew at each run.
    fn with_descendants(&self, txids: &[Txid]) -> Vec<Txid> {
        let mut in_txid_order = BTreeSet::new();
        for txid in txids {
            in_txid_order.extend(self.descendants_of(txid));
        }
        in_txid_order.into_iter().collect()
    }
}

/// The memory the node counts for one entry: its transaction, and the entry's overhead.
fn entry_usage(entry: &MempoolEntry) -> u64 {
    let overhead = usage::entry_overhead_usage(entry.transaction.inputs.len());
    entry.inner_usage_bytes.saturating_add(overhead)
}
