//! Replacement by fee. Every transaction may be replaced, whatever it signals, by
//! one that pays more, for itself and for its relay, and makes the mempool better for miners.

use std::collections::{BTreeSet, HashSet};

use bitcoin2050_block_template::graph::{
    ChunkKey, ClusterId, GraphTransaction, TransactionGraph, TransactionGraphError,
};
use bitcoin2050_mempool_cluster::{
    DiagramComparison, FeeAndWeight, FeeRateDiagram, compare_fee_rates,
};
use bitcoin2050_primitives::{Transaction, Txid};

use super::fee_rate::FeeRate;
use super::{Mempool, MempoolFault};

/// The highest sequence by which an input says that its transaction may be replaced (`MAX_BIP125_RBF_SEQUENCE`).
const HIGHEST_SIGNALLING_SEQUENCE: u32 = 0xffff_fffd;

/// Whether `transaction` says that it may be replaced (BIP125): it may in any case, and some still ask.
#[must_use]
pub fn signals_replacement(transaction: &Transaction) -> bool {
    transaction
        .inputs
        .iter()
        .any(|input| input.sequence <= HIGHEST_SIGNALLING_SEQUENCE)
}

impl Mempool {
    /// Whether `transaction` or one that it spends here says that it may be replaced; `None` for one that says nothing itself
    /// and is not here: what it spends is not known.
    #[must_use]
    pub fn replaceability_of(&self, transaction: &Transaction, txid: &Txid) -> Option<bool> {
        if signals_replacement(transaction) {
            return Some(true);
        }
        self.entry(txid)?;
        let signals = |ancestor: &Txid| {
            self.entry(ancestor)
                .is_some_and(|entry| signals_replacement(&entry.transaction))
        };
        Some(self.ancestors_of(txid).iter().any(signals))
    }
}

/// The clusters a single replacement may touch.
pub const MAX_REPLACEMENT_CANDIDATES: usize = 100;

/// A transaction about to enter, as the diagram check stages it.
#[derive(Debug, Clone)]
pub struct StagedAddition {
    pub txid: Txid,
    /// Its fee and signature-operation-adjusted weight.
    pub fee_and_weight: FeeAndWeight,
    /// Its parents among the held transactions and the other staged additions.
    pub parents: Vec<Txid>,
}

/// Why the staged change could not be judged by its diagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagingError {
    /// A cluster would break the limits (`too-large-cluster`).
    ClusterTooLarge,
    /// The bookkeeping failed.
    Fault(MempoolFault),
}

impl Mempool {
    /// Every transaction a replacement of `direct_conflicts` evicts, the conflicts and their
    /// descendants.
    ///
    /// # Errors
    ///
    /// The debug message when the conflicts span more than 100 clusters.
    pub fn entries_for_conflicts(
        &self,
        replacement: Txid,
        direct_conflicts: &BTreeSet<Txid>,
    ) -> Result<Vec<Txid>, String> {
        let mut clusters: HashSet<ClusterId> = HashSet::new();
        for conflict in direct_conflicts {
            if let Some(cluster) = self.graph.cluster_of(conflict) {
                clusters.insert(cluster);
            }
        }
        if clusters.len() > MAX_REPLACEMENT_CANDIDATES {
            return Err(format!(
                "rejecting replacement {replacement}; too many conflicting clusters ({} > {MAX_REPLACEMENT_CANDIDATES})",
                clusters.len()
            ));
        }
        let conflicts: Vec<Txid> = direct_conflicts.iter().copied().collect();
        Ok(self.with_descendants(&conflicts))
    }

    /// The total fee and virtual size of `txids`.
    #[must_use]
    pub fn fee_and_size_of(&self, txids: &[Txid]) -> (i64, u64) {
        let mut fee_sats: i64 = 0;
        let mut vsize_vbytes: u64 = 0;
        for txid in txids {
            if let Some(entry) = self.entry(txid) {
                fee_sats = fee_sats.saturating_add(self.counted_fee_of(entry));
                vsize_vbytes = vsize_vbytes.saturating_add(entry.vsize_vbytes);
            }
        }
        (fee_sats, vsize_vbytes)
    }

    /// Whether removing `removed` and adding `additions` strictly improves the fee-rate diagram of
    /// the clusters touched, after the cluster limits.
    ///
    /// # Errors
    ///
    /// [`StagingError::ClusterTooLarge`] when a cluster would break the limits.
    pub fn improves_fee_rate_diagram(
        &self,
        removed: &HashSet<Txid>,
        additions: &[StagedAddition],
    ) -> Result<bool, StagingError> {
        let joins_too_many = |addition| self.joins_too_many_clusters(removed, addition);
        if additions.iter().any(joins_too_many) {
            return Err(StagingError::ClusterTooLarge);
        }
        let touched = self.touched_clusters(removed, additions);
        let before = self.diagram_of_clusters(&touched)?;
        let staged = self.staged_graph(&touched, removed, additions)?;
        let after = diagram_of_graph(&staged)?;
        Ok(after.compare(&before) == DiagramComparison::Better)
    }

    /// Whether `addition` joins more clusters than one may hold transactions, one of each being its
    /// parent: refused before any is looked into, as it may name thousands.
    pub(super) fn joins_too_many_clusters(
        &self,
        removed: &HashSet<Txid>,
        addition: &StagedAddition,
    ) -> bool {
        let mut joined = HashSet::new();
        for parent in &addition.parents {
            if !removed.contains(parent) {
                joined.extend(self.graph.cluster_of(parent));
            }
        }
        let transaction_count = joined.len().saturating_add(1);
        self.graph.limits().are_exceeded_by(transaction_count, 0)
    }

    /// The clusters a change touches: those of the transactions removed, and those the additions
    /// join through their held parents.
    fn touched_clusters(
        &self,
        removed: &HashSet<Txid>,
        additions: &[StagedAddition],
    ) -> Vec<ClusterId> {
        let mut touched = Vec::new();
        let parents = additions
            .iter()
            .flat_map(|addition| addition.parents.iter());
        for txid in removed.iter().chain(parents) {
            let Some(cluster) = self.graph.cluster_of(txid) else {
                continue;
            };
            if !touched.contains(&cluster) {
                touched.push(cluster);
            }
        }
        touched
    }

    /// The diagram of the chunks of `clusters`, as they stand.
    fn diagram_of_clusters(&self, clusters: &[ClusterId]) -> Result<FeeRateDiagram, StagingError> {
        let mut chunk_rates = Vec::new();
        for cluster_id in clusters {
            let Some(cluster) = self.graph.cluster(*cluster_id) else {
                continue;
            };
            for chunk in cluster.chunks() {
                chunk_rates.push(chunk.key.fee_and_weight());
            }
        }
        diagram_of_rates(chunk_rates)
    }

    /// The touched clusters after the change, in a graph of their own made at once: their members
    /// but the removed ones, in their linearization order, then the additions.
    fn staged_graph(
        &self,
        clusters: &[ClusterId],
        removed: &HashSet<Txid>,
        additions: &[StagedAddition],
    ) -> Result<TransactionGraph, StagingError> {
        let mut staged = Vec::new();
        for cluster_id in clusters {
            let Some(cluster) = self.graph.cluster(*cluster_id) else {
                continue;
            };
            for txid in cluster.linearization() {
                if removed.contains(&txid) {
                    continue;
                }
                staged.push(self.staged_held_transaction(txid, removed)?);
            }
        }
        for addition in additions {
            let parents: Vec<Txid> = addition
                .parents
                .iter()
                .filter(|parent| !removed.contains(*parent))
                .copied()
                .collect();
            staged.push(GraphTransaction {
                txid: addition.txid,
                fee_and_weight: addition.fee_and_weight,
                parents,
            });
        }
        // The staged clusters keep within the configured limits.
        TransactionGraph::of_transactions(self.graph.limits(), staged).map_err(
            |error| match error {
                TransactionGraphError::ClusterTooLarge { .. } => StagingError::ClusterTooLarge,
                other => StagingError::Fault(MempoolFault::Graph(other)),
            },
        )
    }

    /// A held transaction for the staged graph, with its parents that stay.
    fn staged_held_transaction(
        &self,
        txid: Txid,
        removed: &HashSet<Txid>,
    ) -> Result<GraphTransaction, StagingError> {
        let entry = self
            .entry(&txid)
            .ok_or(StagingError::Fault(MempoolFault::Graph(
                TransactionGraphError::UnknownParent { txid },
            )))?;
        let fee_and_weight = self
            .graph_fee_and_weight(entry)
            .map_err(StagingError::Fault)?;
        let parents: Vec<Txid> = self
            .parents_of(&txid)
            .into_iter()
            .filter(|parent| !removed.contains(parent))
            .collect();
        Ok(GraphTransaction {
            txid,
            fee_and_weight,
            parents,
        })
    }
}

/// The diagram of every chunk of `graph`.
fn diagram_of_graph(graph: &TransactionGraph) -> Result<FeeRateDiagram, StagingError> {
    let chunk_rates: Vec<FeeAndWeight> = graph
        .chunks_in_mining_order()
        .map(ChunkKey::fee_and_weight)
        .collect();
    diagram_of_rates(chunk_rates)
}

/// The diagram of chunks sorted by decreasing fee rate.
fn diagram_of_rates(mut chunk_rates: Vec<FeeAndWeight>) -> Result<FeeRateDiagram, StagingError> {
    chunk_rates.sort_by(|left, right| compare_fee_rates(*right, *left));
    FeeRateDiagram::from_chunk_fee_rates(&chunk_rates)
        .map_err(|error| StagingError::Fault(MempoolFault::FeeRate(error)))
}

/// Rules 3 and 4.
///
/// # Errors
///
/// The debug message.
pub fn check_pays_for_replacement(
    original_fees_sats: i64,
    replacement_fees_sats: i64,
    replacement_vsize_vbytes: u64,
    incremental_relay_fee_rate: FeeRate,
    replacement: Txid,
) -> Result<(), String> {
    if replacement_fees_sats < original_fees_sats {
        return Err(format!(
            "rejecting replacement {replacement}, less fees than conflicting txs; {} < {}",
            format_money(replacement_fees_sats),
            format_money(original_fees_sats)
        ));
    }
    let additional_fees_sats = replacement_fees_sats.saturating_sub(original_fees_sats);
    let vsize = i64::try_from(replacement_vsize_vbytes).unwrap_or(i64::MAX);
    let relay_fee_sats = incremental_relay_fee_rate.fee_for(vsize);
    if additional_fees_sats < relay_fee_sats {
        return Err(format!(
            "rejecting replacement {replacement}, not enough additional fees to relay; {} < {}",
            format_money(additional_fees_sats),
            format_money(relay_fee_sats)
        ));
    }
    Ok(())
}

/// Bitcoins with eight decimals, trailing zeros trimmed down to two.
#[must_use]
pub fn format_money(amount_sats: i64) -> String {
    let magnitude = amount_sats.unsigned_abs();
    let coin = bitcoin2050_primitives::constants::COIN_SATS.unsigned_abs();
    let mut text = format!("{}.{:08}", magnitude / coin, magnitude % coin);
    let minimum_length = text.len().saturating_sub(6);
    while text.len() > minimum_length && text.ends_with('0') {
        text.pop();
    }
    if amount_sats < 0 {
        text.insert(0, '-');
    }
    text
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Txid;

    use super::{check_pays_for_replacement, format_money};
    use crate::mempool::fee_rate::FeeRate;

    #[test]
    fn passing_a_replacement_paying_its_relay_on_top_is_allowed() {
        let rate = FeeRate::per_kilo_vbyte(100);

        assert_eq!(
            check_pays_for_replacement(1_000, 1_011, 110, rate, Txid::default()),
            Ok(())
        );
    }

    #[test]
    fn breaking_fewer_fees_than_the_conflicts_breaks_rule_three() {
        let rate = FeeRate::per_kilo_vbyte(100);
        let refused = check_pays_for_replacement(1_000, 999, 110, rate, Txid::default());

        assert!(
            refused
                .unwrap_err()
                .contains("less fees than conflicting txs; 0.00000999 < 0.00001")
        );
    }

    #[test]
    fn breaking_an_increment_below_the_relay_fee_breaks_rule_four() {
        let rate = FeeRate::per_kilo_vbyte(100);
        let refused = check_pays_for_replacement(1_000, 1_010, 110, rate, Txid::default());

        assert!(
            refused
                .unwrap_err()
                .contains("not enough additional fees to relay")
        );
    }

    /// What nodes check their own rules with: the fees replaced, those of the replacement, its size and the rate of relay.
    #[test]
    fn derived_every_known_replacement_pays_enough_or_does_not() {
        const LOW_FEE_SATS: i64 = 10_000;
        const HIGH_FEE_SATS: i64 = 1_000_000;
        let known = [
            (HIGH_FEE_SATS, HIGH_FEE_SATS, 1, 0, true),
            (HIGH_FEE_SATS, HIGH_FEE_SATS - 1, 1, 0, false),
            (HIGH_FEE_SATS + 1, HIGH_FEE_SATS, 1, 0, false),
            (HIGH_FEE_SATS, HIGH_FEE_SATS + 1, 11, 100, false),
            (HIGH_FEE_SATS, HIGH_FEE_SATS + 1, 10, 100, true),
            (HIGH_FEE_SATS, HIGH_FEE_SATS + 2, 11, 200, false),
            (HIGH_FEE_SATS, HIGH_FEE_SATS + 4, 20, 200, true),
            (LOW_FEE_SATS, HIGH_FEE_SATS, 99_999_999, 100, false),
            (
                LOW_FEE_SATS,
                HIGH_FEE_SATS + 99_999_999,
                99_999_999,
                100,
                true,
            ),
        ];
        for (original_sats, replacement_sats, vsize_vbytes, relay_rate, is_enough) in known {
            let rate = FeeRate::per_kilo_vbyte(relay_rate);
            let checked = check_pays_for_replacement(
                original_sats,
                replacement_sats,
                vsize_vbytes,
                rate,
                Txid::default(),
            );
            let context = format!("{replacement_sats} for {original_sats}, {vsize_vbytes}");
            assert_eq!(checked.is_ok(), is_enough, "{context}");
        }
    }

    /// Rule 3's message, whole.
    #[test]
    fn breaking_rule_three_gives_its_exact_text() {
        let rate = FeeRate::per_kilo_vbyte(100);
        let replacement = Txid::default();
        let refused = check_pays_for_replacement(1_000, 999, 110, rate, replacement);

        let expected = format!(
            "rejecting replacement {replacement}, less fees than conflicting txs; 0.00000999 < 0.00001"
        );
        assert_eq!(refused, Err(expected));
    }

    /// Rule 4's message, whole: 10 sats more against 11 sats of relay at 100 sat/kvB for 110
    /// vbytes.
    #[test]
    fn breaking_rule_four_gives_its_exact_text() {
        let rate = FeeRate::per_kilo_vbyte(100);
        let replacement = Txid::default();
        let refused = check_pays_for_replacement(1_000, 1_010, 110, rate, replacement);

        let expected = format!(
            "rejecting replacement {replacement}, not enough additional fees to relay; 0.0000001 < 0.00000011"
        );
        assert_eq!(refused, Err(expected));
    }

    #[test]
    fn neutral_money_keeps_two_decimals_at_least() {
        assert_eq!(format_money(0), "0.00");
        assert_eq!(format_money(100_000_000), "1.00");
        assert_eq!(format_money(150_000_000), "1.50");
    }

    #[test]
    fn inverse_negative_money_carries_its_sign() {
        assert_eq!(format_money(-1_000), "-0.00001");
    }

    #[test]
    fn derived_money_keeps_eight_decimals_at_most() {
        assert_eq!(format_money(1), "0.00000001");
        assert_eq!(format_money(123_456_789), "1.23456789");
    }
}
