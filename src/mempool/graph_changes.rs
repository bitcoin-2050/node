//! Every change to the mempool's transaction graph goes through here, so that the memory counted
//! for it follows each change.

use std::collections::BTreeSet;

use bitcoin2050_block_template::graph::{ClusterId, ClusterShape, TransactionGraphError};
use bitcoin2050_mempool_cluster::FeeAndWeight;
use bitcoin2050_primitives::Txid;

use super::Mempool;
use super::usage::cluster_usage;

impl Mempool {
    /// Adds `txid`, which spends the held `parents`, to the graph, merging the clusters it joins.
    ///
    /// # Errors
    ///
    /// The graph's refusal; nothing changes then.
    pub(crate) fn add_to_graph(
        &mut self,
        txid: Txid,
        fee_and_weight: FeeAndWeight,
        parents: &[Txid],
    ) -> Result<(), TransactionGraphError> {
        let joined_clusters = self.clusters_holding(parents);
        let usage_before = self.clusters_usage(&joined_clusters);
        self.graph.add_transaction(txid, fee_and_weight, parents)?;
        let merged_cluster = self.clusters_holding(&[txid]);
        let usage_after = self.clusters_usage(&merged_cluster);
        self.recount_graph_usage(usage_before, usage_after);
        Ok(())
    }

    /// Removes `removed` from the graph (those it does not hold are ignored), splitting the
    /// clusters they leave.
    ///
    /// # Errors
    ///
    /// The graph's refusal.
    pub(crate) fn remove_from_graph(
        &mut self,
        removed: &[Txid],
    ) -> Result<(), TransactionGraphError> {
        let changes = self.graph.remove_transactions(removed)?;
        self.recount_graph_usage(usage_of(&changes.gone), usage_of(&changes.made));
        Ok(())
    }

    /// The clusters holding any of `txids`, each once.
    pub(super) fn clusters_holding(&self, txids: &[Txid]) -> BTreeSet<ClusterId> {
        let mut clusters = BTreeSet::new();
        for txid in txids {
            if let Some(cluster) = self.graph.cluster_of(txid) {
                clusters.insert(cluster);
            }
        }
        clusters
    }

    /// The memory the node counts for `clusters`, from their sizes and chunks.
    fn clusters_usage(&self, clusters: &BTreeSet<ClusterId>) -> u64 {
        let mut usage_bytes: u64 = 0;
        for cluster_id in clusters {
            let Some(cluster) = self.graph.cluster(*cluster_id) else {
                continue;
            };
            let transaction_count = cluster.linearization().count();
            let chunk_count = cluster.chunks().len();
            usage_bytes = usage_bytes.saturating_add(cluster_usage(transaction_count, chunk_count));
        }
        usage_bytes
    }

    /// The graph's memory counted afresh from every cluster: the count the changes keep must stay
    /// equal to it.
    pub(crate) fn graph_usage_recounted(&self) -> u64 {
        let all_clusters: BTreeSet<ClusterId> = self
            .graph
            .chunks_in_mining_order()
            .map(bitcoin2050_block_template::graph::ChunkKey::cluster)
            .collect();
        self.clusters_usage(&all_clusters)
    }

    /// The graph's memory as the changes kept it.
    #[cfg(test)]
    pub(crate) fn graph_usage_kept(&self) -> u64 {
        self.graph_usage_bytes
    }

    /// Replaces the count of the clusters a change touched by the count of those it left.
    fn recount_graph_usage(&mut self, usage_before: u64, usage_after: u64) {
        self.graph_usage_bytes = self
            .graph_usage_bytes
            .saturating_sub(usage_before)
            .saturating_add(usage_after);
    }
}

/// The memory the node counts for clusters of these shapes.
fn usage_of(shapes: &[ClusterShape]) -> u64 {
    let mut usage_bytes: u64 = 0;
    for shape in shapes {
        let of_one = cluster_usage(shape.transaction_count, shape.chunk_count);
        usage_bytes = usage_bytes.saturating_add(of_one);
    }
    usage_bytes
}
