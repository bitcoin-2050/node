//! The fees that the operator adds or takes away by hand (`prioritisetransaction`), so that a payment
//! is mined before or after what it pays: nobody pays them, and only the order and the admission count
//! them.

use bitcoin2050_mempool_cluster::MAX_TRANSACTION_FEE_SATS;
use bitcoin2050_primitives::Txid;

use super::entry::MempoolEntry;
use super::{Mempool, MempoolFault};

/// A fee changed by hand, as `getprioritisedtransactions` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Priority {
    pub txid: Txid,
    /// What was added, negative when it was taken away.
    pub fee_delta_sats: i64,
    /// What the transaction counts for, when the mempool holds it.
    pub counted_fee_sats: Option<i64>,
}

/// `fee_sats` and `delta_sats` together, within what the order of the mempool can hold.
pub(crate) fn counted_fee(fee_sats: i64, delta_sats: i64) -> i64 {
    fee_sats
        .saturating_add(delta_sats)
        .clamp(-MAX_TRANSACTION_FEE_SATS, MAX_TRANSACTION_FEE_SATS)
}

impl Mempool {
    /// What the operator added to the fee of `txid`, 0 for nearly all.
    #[must_use]
    pub fn fee_delta_of(&self, txid: &Txid) -> i64 {
        self.fee_deltas.get(txid).copied().unwrap_or(0)
    }

    /// The fee that `entry` counts for in the mempool: its own, and what the operator added.
    #[must_use]
    pub fn counted_fee_of(&self, entry: &MempoolEntry) -> i64 {
        counted_fee(entry.fee_sats, self.fee_delta_of(&entry.txid))
    }

    /// Adds `delta_sats` to what `txid` counts for, on top of what was added before. The transaction
    /// may come later: it finds its delta then.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn prioritise(&mut self, txid: Txid, delta_sats: i64) -> Result<(), MempoolFault> {
        let total_sats = self.fee_delta_of(&txid).saturating_add(delta_sats);
        if total_sats == 0 {
            self.fee_deltas.remove(&txid);
        } else {
            self.fee_deltas.insert(txid, total_sats);
        }
        let place = if self.contains_txid(&txid) {
            ""
        } else {
            "not "
        };
        crate::log_info!(
            "PrioritiseTransaction: {} ({place}in mempool) fee += {delta_sats}, new delta={total_sats}",
            txid.as_hash().to_display_hex()
        );
        if self.contains_txid(&txid) {
            self.weigh_cluster_again(&txid)?;
            self.transactions_updated = self.transactions_updated.saturating_add(1);
        }
        Ok(())
    }

    /// Forgets what was added to `txid`: a block has it.
    pub(super) fn forget_priority(&mut self, txid: &Txid) {
        self.fee_deltas.remove(txid);
    }

    /// Every fee changed by hand, by transaction.
    #[must_use]
    pub fn priorities(&self) -> Vec<Priority> {
        let mut priorities = Vec::with_capacity(self.fee_deltas.len());
        for (txid, fee_delta_sats) in &self.fee_deltas {
            priorities.push(Priority {
                txid: *txid,
                fee_delta_sats: *fee_delta_sats,
                counted_fee_sats: self.entry(txid).map(|entry| self.counted_fee_of(entry)),
            });
        }
        priorities
    }

    /// Puts the cluster of `txid` in the graph again, each of its transactions weighed anew: the graph
    /// takes the fee of a transaction only as it enters. A cluster holds a few dozen of them at most.
    fn weigh_cluster_again(&mut self, txid: &Txid) -> Result<(), MempoolFault> {
        let cluster_id = self.graph.cluster_of(txid);
        let cluster = cluster_id.and_then(|cluster_id| self.graph.cluster(cluster_id));
        let Some(cluster) = cluster else {
            return Ok(());
        };
        // Its order puts every parent before its children.
        let members: Vec<Txid> = cluster.linearization().collect();
        let mut weighed = Vec::with_capacity(members.len());
        for member in &members {
            let Some(entry) = self.entry(member) else {
                continue;
            };
            let fee_and_weight = self.graph_fee_and_weight(entry)?;
            let parents = self.mempool_parents_of(&entry.transaction);
            weighed.push((*member, fee_and_weight, parents));
        }
        self.remove_from_graph(&members)
            .map_err(MempoolFault::Graph)?;
        for (member, fee_and_weight, parents) in weighed {
            self.add_to_graph(member, fee_and_weight, &parents)
                .map_err(MempoolFault::Graph)?;
        }
        Ok(())
    }
}
