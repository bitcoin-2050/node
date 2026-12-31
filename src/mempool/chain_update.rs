//! The mempool kept in step with the chain: a block takes its transactions out, a reorganisation
//! gives back those of the blocks it undoes.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds};
use bitcoin2050_primitives::{BlockHash, OutPoint, Transaction, Txid};
use bitcoin2050_validation::verify::{COINBASE_MATURITY_BLOCKS, SequenceLocks, SpentCoin};

use super::accept::{AcceptArguments, AcceptContext, AcceptFailure};
use super::chain_view::{ChainCoin, ChainTip, ChainView};
use super::disconnected::{DisconnectedTransaction, DisconnectedTransactions};
use super::entry::{LockPoints, MempoolEntry};
use super::events::RemovalReason;
use super::trim::{TrimCandidate, transactions_beyond};
use super::{Mempool, MempoolFault};
use crate::logging::LogCategory;

/// What a connected block took out of the mempool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockRemoval {
    /// The block's transactions the mempool held.
    pub confirmed: Vec<Txid>,
    /// Their entries, as they left (for the fee estimator).
    pub confirmed_entries: Vec<Arc<MempoolEntry>>,
    /// The mempool transactions in conflict with the block, and their descendants.
    pub conflicted: Vec<Txid>,
}

/// Whether a reorganisation puts the disconnected transactions back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resurrection {
    /// They are tried again.
    AddBack,
    /// They are dropped, with their mempool descendants.
    Drop,
}

impl Mempool {
    /// The block's transactions, given with their txids in block order, leave, then their conflicts
    /// with descendants.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn remove_for_block<'block>(
        &mut self,
        block_transactions: impl IntoIterator<Item = (&'block Transaction, Txid)>,
        height: u32,
        now_seconds: i64,
    ) -> Result<BlockRemoval, MempoolFault> {
        let mut removal = BlockRemoval::default();
        let mut removed_entries = Vec::new();
        let mut created = Vec::new();
        for (transaction, txid) in block_transactions {
            self.forget_priority(&txid);
            created.push((transaction, txid));
            if let Some(entry) = self.unindex_entry(&txid, RemovalReason::Block) {
                // The cache entry of each of the block's transactions goes: never needed again.
                self.script_cache.write().forget(&entry.wtxid);
                removal.confirmed.push(txid);
                removal.confirmed_entries.push(Arc::clone(&entry));
                removed_entries.push(entry);
            }
            for input in &transaction.inputs {
                let Some(conflict) = self.spender_of(&input.previous_output) else {
                    continue;
                };
                if conflict == txid {
                    continue;
                }
                // It will never be in a block: what the operator added to it is worth nothing any more.
                self.forget_priority(&conflict);
                for descendant in self.with_descendants(&[conflict]) {
                    if let Some(entry) = self.unindex_entry(&descendant, RemovalReason::Conflict) {
                        removal.conflicted.push(descendant);
                        removed_entries.push(entry);
                    }
                }
            }
        }
        // Once every spender of the block has left: what is still spent is so by those that stay.
        for (transaction, txid) in created {
            self.hold_coins_created_by(transaction, txid, height);
        }
        let removed: Vec<Txid> = removed_entries.iter().map(|entry| entry.txid).collect();
        self.remove_from_graph(&removed)
            .map_err(MempoolFault::Graph)?;
        self.note_block_for_rolling_minimum(now_seconds);
        Ok(removal)
    }

    /// Keeps the coins that `transaction`, confirmed at `height` as `txid`, created and that held
    /// transactions spend: confirmed now, they are read from memory as the others are.
    fn hold_coins_created_by(&mut self, transaction: &Transaction, txid: Txid, height: u32) {
        for output_index in self.spenders.spent_outputs_of(&txid) {
            let position = usize::try_from(output_index).unwrap_or(usize::MAX);
            let Some(output) = transaction.outputs.get(position) else {
                continue;
            };
            // A block that was validated pays no negative amount.
            let Ok(amount_sats) = u64::try_from(output.value.0) else {
                continue;
            };
            let coin = ChainCoin {
                amount_sats,
                script_pubkey: output.script_pubkey.as_slice().to_vec(),
                height,
                is_coinbase: transaction.is_coinbase(),
            };
            self.confirmed_coins
                .hold(OutPoint { txid, output_index }, coin);
        }
    }

    /// Puts the mempool in step with the new branch once it is connected.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn update_for_reorganisation(
        &mut self,
        disconnected: &mut DisconnectedTransactions,
        resurrection: Resurrection,
        context: AcceptContext<'_>,
    ) -> Result<(), MempoolFault> {
        let mut back = Vec::new();
        for candidate in disconnected.take() {
            let txid = candidate.txid;
            let is_back = self.try_putting_back(candidate, resurrection, context)?;
            if is_back {
                back.push(txid);
            } else {
                self.remove_spenders_recursively(&txid)?;
            }
        }
        self.restore_dependencies(&back)?;
        self.remove_no_longer_valid(context.chain)?;
        self.limit_size(context.now_seconds)?;
        Ok(())
    }

    /// One transaction of a disconnected block through the acceptance, limits bypassed.
    fn try_putting_back(
        &mut self,
        candidate: DisconnectedTransaction,
        resurrection: Resurrection,
        context: AcceptContext<'_>,
    ) -> Result<bool, MempoolFault> {
        if resurrection == Resurrection::Drop || candidate.transaction.is_coinbase() {
            return Ok(false);
        }
        let arguments = AcceptArguments {
            entry_height: candidate.entry_height,
            ..AcceptArguments::from_disconnected_block(context.now_seconds)
        };
        let txid = candidate.txid;
        let outcome = self.accept_transaction(
            candidate.transaction,
            candidate.raw_bytes,
            context,
            &arguments,
        );
        match outcome {
            Ok(_accepted) => Ok(true),
            Err(AcceptFailure::Rejected(rejection)) => {
                crate::log_debug!(
                    LogCategory::Mempool,
                    "{txid} of a disconnected block does not come back: {}",
                    rejection.reason.reason()
                );
                Ok(false)
            }
            Err(AcceptFailure::Fault(fault)) => Err(fault),
        }
    }

    /// The waiting transactions the pool's memory bound evicted will not come back.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn remove_spenders_of_evicted(&mut self, evicted: &[Txid]) -> Result<(), MempoolFault> {
        for txid in evicted {
            self.remove_spenders_recursively(txid)?;
        }
        Ok(())
    }

    /// Every mempool transaction spending an output of a transaction not held leaves, with its
    /// descendants.
    fn remove_spenders_recursively(&mut self, txid: &Txid) -> Result<(), MempoolFault> {
        let spenders = self.spenders.of_outputs_of(txid);
        let removed = self.with_descendants(&spenders);
        self.remove_entries(&removed, RemovalReason::Reorg)?;
        Ok(())
    }

    /// The transactions put back become parents of the held transactions spending them.
    fn restore_dependencies(&mut self, back: &[Txid]) -> Result<(), MempoolFault> {
        let links = self.links_to_restore(back);
        if links.is_empty() {
            return Ok(());
        }
        let beyond = transactions_beyond(self.graph.limits(), &self.trim_candidates(&links));
        self.remove_entries(&beyond, RemovalReason::SizeLimit)?;
        let mut children: Vec<Txid> = links.into_iter().map(|(_, child)| child).collect();
        children.retain(|child| self.contains_txid(child));
        let mut pending = self.with_descendants(&children);
        self.remove_from_graph(&pending)
            .map_err(MempoolFault::Graph)?;
        while !pending.is_empty() {
            let mut ready = self.take_ready(&mut pending);
            if ready.is_empty() {
                // No order puts a parent first: linking one names the fault.
                ready.append(&mut pending);
            }
            for txid in ready {
                self.relink(txid)?;
            }
        }
        Ok(())
    }

    /// Each held transaction that spends one of `back`, with the one it spends, but those linked as
    /// they were put back.
    fn links_to_restore(&self, back: &[Txid]) -> Vec<(Txid, Txid)> {
        let mut links = Vec::new();
        for parent in back {
            let linked = self.graph.children_of(parent);
            for child in self.spenders.of_outputs_of(parent) {
                if !linked.contains(&child) {
                    links.push((*parent, child));
                }
            }
        }
        links
    }

    /// The transactions of every cluster that `links`, from parent to child, join: each after the
    /// one mined before it in its cluster, and after its new parents.
    fn trim_candidates(&self, links: &[(Txid, Txid)]) -> Vec<TrimCandidate> {
        let mut linked = Vec::with_capacity(links.len().saturating_mul(2));
        for (parent, child) in links {
            linked.extend([*parent, *child]);
        }
        let mut candidates = Vec::new();
        let mut positions = HashMap::new();
        for cluster_id in self.clusters_holding(&linked) {
            let Some(cluster) = self.graph.cluster(cluster_id) else {
                continue;
            };
            let mut previous = None;
            for chunk in cluster.chunks() {
                for txid in &chunk.transactions {
                    let position = candidates.len();
                    positions.insert(*txid, position);
                    candidates.push(TrimCandidate {
                        txid: *txid,
                        chunk: chunk.key.fee_and_weight(),
                        weight_units: self.graph.weight_units_of(txid),
                        comes_after: previous.into_iter().collect(),
                    });
                    previous = Some(position);
                }
            }
        }
        for (parent, child) in links {
            let (Some(parent), Some(child)) = (positions.get(parent), positions.get(child)) else {
                continue;
            };
            if let Some(candidate) = candidates.get_mut(*child) {
                candidate.comes_after.push(*parent);
            }
        }
        candidates
    }

    /// The pending transactions whose held parents are all in the graph.
    fn take_ready(&self, pending: &mut Vec<Txid>) -> Vec<Txid> {
        let waiting: HashSet<Txid> = pending.iter().copied().collect();
        let (ready, still_pending): (Vec<Txid>, Vec<Txid>) = pending.iter().partition(|txid| {
            let parents = self.parents_of(txid);
            parents.iter().all(|parent| !waiting.contains(parent))
        });
        *pending = still_pending;
        ready
    }

    /// Puts one held transaction back in the graph with all its parents.
    fn relink(&mut self, txid: Txid) -> Result<(), MempoolFault> {
        let Some(entry) = self.entry(&txid).cloned() else {
            return Ok(());
        };
        let parents = self.parents_of(&txid);
        let fee_and_weight = self.graph_fee_and_weight(&entry)?;
        self.add_to_graph(txid, fee_and_weight, &parents)
            .map_err(MempoolFault::Graph)
    }

    fn remove_no_longer_valid(&mut self, chain: &dyn ChainView) -> Result<(), MempoolFault> {
        let mut invalid = Vec::new();
        let mut refreshed: HashMap<Txid, LockPoints> = HashMap::new();
        let mut branch = BranchReached::read_from(chain);
        for entry in self.entries() {
            match self.reorg_verdict(entry, &mut branch) {
                ReorgVerdict::Keep => {}
                ReorgVerdict::KeepWithLockPoints(lock_points) => {
                    refreshed.insert(entry.txid, lock_points);
                }
                ReorgVerdict::Remove => invalid.push(entry.txid),
            }
        }
        for (txid, lock_points) in refreshed {
            let Some(entry) = self.entry(&txid) else {
                continue;
            };
            let mut updated = MempoolEntry::clone(entry);
            updated.lock_points = lock_points;
            self.replace_entry(updated);
        }
        invalid.sort_unstable();
        let removed = self.with_descendants(&invalid);
        self.remove_entries(&removed, RemovalReason::Reorg)?;
        Ok(())
    }

    /// Whether an entry stays after a reorganisation: final, past its relative locks, spending only
    /// mature coinbases.
    fn reorg_verdict(&self, entry: &MempoolEntry, branch: &mut BranchReached<'_>) -> ReorgVerdict {
        let (chain, tip) = (branch.chain, branch.tip);
        let next_height = tip.height.saturating_add(1);
        if !is_final_at_tip(
            &entry.transaction,
            next_height,
            tip.median_time_past_seconds,
        ) {
            return ReorgVerdict::Remove;
        }
        let lock_points_hold = branch.holds_the_lock_point(&entry.lock_points);
        let mut verdict = ReorgVerdict::Keep;
        if lock_points_hold {
            if !are_locks_met(
                &entry.lock_points,
                next_height,
                tip.median_time_past_seconds,
            ) {
                return ReorgVerdict::Remove;
            }
        } else {
            let Some(lock_points) = self.recalculate_lock_points(entry, chain, next_height) else {
                return ReorgVerdict::Remove;
            };
            if !are_locks_met(&lock_points, next_height, tip.median_time_past_seconds) {
                return ReorgVerdict::Remove;
            }
            verdict = ReorgVerdict::KeepWithLockPoints(lock_points);
        }
        if entry.spends_coinbase && self.spends_immature_coinbase(entry, chain, next_height) {
            return ReorgVerdict::Remove;
        }
        verdict
    }

    /// The heights and times a transaction waits for, over the chain and the mempool.
    fn recalculate_lock_points(
        &self,
        entry: &MempoolEntry,
        chain: &dyn ChainView,
        next_height: u32,
    ) -> Option<LockPoints> {
        let mut spent_coins = Vec::with_capacity(entry.transaction.inputs.len());
        let mut max_input_height: u32 = 0;
        for input in &entry.transaction.inputs {
            let outpoint = input.previous_output;
            let (height, is_coinbase) = if self.contains_txid(&outpoint.txid) {
                (next_height, false)
            } else {
                let coin = chain.coin(&outpoint)?;
                max_input_height = max_input_height.max(coin.height);
                (coin.height, coin.is_coinbase)
            };
            spent_coins.push(SpentCoin {
                height,
                is_coinbase,
                // The locks do not read it.
                amount_sats: 0,
            });
        }
        let locks = SequenceLocks::for_transaction(&entry.transaction, spent_coins, |height| {
            chain.median_time_past_at(height).ok_or(())
        })
        .ok()?;
        let max_input_block = chain
            .block_hash_at(max_input_height)
            .map(|block_hash| (max_input_height, block_hash));
        Some(LockPoints {
            last_locked_height: locks.last_locked_height,
            last_locked_time: locks.last_locked_time,
            max_input_block,
        })
    }

    /// Whether a confirmed coinbase output it spends is younger than 100 blocks at the next height.
    fn spends_immature_coinbase(
        &self,
        entry: &MempoolEntry,
        chain: &dyn ChainView,
        next_height: u32,
    ) -> bool {
        for input in &entry.transaction.inputs {
            let outpoint = input.previous_output;
            if self.contains_txid(&outpoint.txid) {
                continue;
            }
            let Some(coin) = chain.coin(&outpoint) else {
                continue;
            };
            let depth = next_height.saturating_sub(coin.height);
            if coin.is_coinbase && depth < COINBASE_MATURITY_BLOCKS {
                return true;
            }
        }
        false
    }
}

/// What a reorganisation does to one entry.
enum ReorgVerdict {
    Keep,
    KeepWithLockPoints(LockPoints),
    Remove,
}

/// The branch that a reorganisation leads to, as each waiting transaction is judged against it: its tip read once, and
/// the hash of each of its blocks once too. A header is hashed for each, and tens of thousands may wait.
struct BranchReached<'chain> {
    chain: &'chain dyn ChainView,
    tip: ChainTip,
    hashes_by_height: HashMap<u32, Option<BlockHash>>,
}

impl<'chain> BranchReached<'chain> {
    fn read_from(chain: &'chain dyn ChainView) -> BranchReached<'chain> {
        BranchReached {
            chain,
            tip: chain.tip(),
            hashes_by_height: HashMap::new(),
        }
    }

    /// The block of the highest confirmed input is still on the active chain.
    fn holds_the_lock_point(&mut self, lock_points: &LockPoints) -> bool {
        let Some((height, block_hash)) = lock_points.max_input_block else {
            return true;
        };
        let chain = self.chain;
        let hash_there = self.hashes_by_height.entry(height);
        *hash_there.or_insert_with(|| chain.block_hash_at(height)) == Some(block_hash)
    }
}

fn are_locks_met(
    lock_points: &LockPoints,
    next_height: u32,
    tip_median_time_past_seconds: i64,
) -> bool {
    let locks = SequenceLocks {
        last_locked_height: lock_points.last_locked_height,
        last_locked_time: lock_points.last_locked_time,
    };
    locks
        .check(next_height, tip_median_time_past_seconds)
        .is_ok()
}

fn is_final_at_tip(
    transaction: &Transaction,
    next_height: u32,
    tip_median_time_past_seconds: i64,
) -> bool {
    bitcoin2050_consensus::is_final_lock_time(
        transaction.lock_time,
        transaction.inputs.iter().map(|input| input.sequence),
        BlockHeight::new(next_height),
        UnixTimeSeconds::new(tip_median_time_past_seconds),
    )
}
