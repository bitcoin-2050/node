//! What a mempool keeps when clusters about to be joined would pass their limits: after a
//! reorganisation, the transactions given back become parents of the ones held.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use bitcoin2050_block_template::graph::ClusterLimits;
use bitcoin2050_mempool_cluster::{FeeAndWeight, compare_fee_rate_then_smaller_weight};
use bitcoin2050_primitives::Txid;

/// One transaction of the clusters about to be joined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TrimCandidate {
    pub(super) txid: Txid,
    /// The fee and weight of its chunk, in the cluster it is in now.
    pub(super) chunk: FeeAndWeight,
    pub(super) weight_units: i64,
    /// The positions of the candidates that come before it: the one mined just before it in its
    /// cluster, and the parents it is about to be linked to.
    pub(super) comes_after: Vec<usize>,
}

/// A candidate whose turn has come. The greatest is the one to take first.
struct Ready {
    chunk: FeeAndWeight,
    txid: Txid,
    position: usize,
}

impl Ord for Ready {
    fn cmp(&self, other: &Ready) -> Ordering {
        // The node leaves the order of equal rates and weights to its heap; the txid settles it
        // here, for the same mempool on every node of ours.
        compare_fee_rate_then_smaller_weight(self.chunk, other.chunk)
            .then_with(|| other.txid.cmp(&self.txid))
    }
}

impl PartialOrd for Ready {
    fn partial_cmp(&self, other: &Ready) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Ready {
    fn eq(&self, other: &Ready) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Ready {}

/// What becomes of one candidate.
struct Slot<'candidates> {
    candidate: &'candidates TrimCandidate,
    /// The candidates that wait for it.
    followers: Vec<usize>,
    /// How many of those it comes after are not taken yet.
    unmet_count: usize,
    is_taken: bool,
    /// Taken, the candidate its cluster was last joined by: itself for the last one.
    joined_by: usize,
    /// Of the last one to join its cluster, the cluster's transactions and weight.
    cluster_count: usize,
    cluster_weight_units: i64,
}

/// The candidates that do not fit within `limits`, in their order.
pub(super) fn transactions_beyond(
    limits: ClusterLimits,
    candidates: &[TrimCandidate],
) -> Vec<Txid> {
    let mut trim = Trim::of_candidates(limits, candidates);
    while let Some(best) = trim.ready.pop() {
        if trim.join(best.position) {
            trim.release_followers(best.position);
        }
    }
    let left_out = trim.slots.iter().filter(|slot| !slot.is_taken);
    left_out.map(|slot| slot.candidate.txid).collect()
}

struct Trim<'candidates> {
    limits: ClusterLimits,
    slots: Vec<Slot<'candidates>>,
    /// The candidates not looked at whose turn has come.
    ready: BinaryHeap<Ready>,
}

impl<'candidates> Trim<'candidates> {
    fn of_candidates(
        limits: ClusterLimits,
        candidates: &'candidates [TrimCandidate],
    ) -> Trim<'candidates> {
        let mut slots = Vec::with_capacity(candidates.len());
        for (position, candidate) in candidates.iter().enumerate() {
            slots.push(Slot {
                candidate,
                followers: Vec::new(),
                unmet_count: candidate.comes_after.len(),
                is_taken: false,
                joined_by: position,
                cluster_count: 0,
                cluster_weight_units: 0,
            });
        }
        let mut trim = Trim {
            limits,
            slots,
            ready: BinaryHeap::new(),
        };
        for (position, candidate) in candidates.iter().enumerate() {
            for before in &candidate.comes_after {
                if let Some(slot) = trim.slots.get_mut(*before) {
                    slot.followers.push(position);
                }
            }
            if candidate.comes_after.is_empty() {
                trim.make_ready(position);
            }
        }
        trim
    }

    fn make_ready(&mut self, position: usize) {
        if let Some(slot) = self.slots.get(position) {
            self.ready.push(Ready {
                chunk: slot.candidate.chunk,
                txid: slot.candidate.txid,
                position,
            });
        }
    }

    /// Takes the candidate at `position` in one cluster with those it comes after; `false`, nothing
    /// changed, when that cluster would pass the limits.
    fn join(&mut self, position: usize) -> bool {
        let Some(joining) = self.slots.get(position) else {
            return false;
        };
        let mut last_ones = Vec::with_capacity(joining.candidate.comes_after.len());
        for before in &joining.candidate.comes_after {
            last_ones.push(self.last_to_join(*before));
        }
        last_ones.sort_unstable();
        last_ones.dedup();
        let mut cluster_count: usize = 1;
        let mut cluster_weight_units = joining.candidate.weight_units;
        for last in last_ones.iter().filter_map(|last| self.slots.get(*last)) {
            cluster_count = cluster_count.saturating_add(last.cluster_count);
            cluster_weight_units = cluster_weight_units.saturating_add(last.cluster_weight_units);
        }
        if self
            .limits
            .are_exceeded_by(cluster_count, cluster_weight_units)
        {
            return false;
        }
        for last in last_ones {
            if let Some(joined) = self.slots.get_mut(last) {
                joined.joined_by = position;
            }
        }
        if let Some(taken) = self.slots.get_mut(position) {
            taken.is_taken = true;
            taken.cluster_count = cluster_count;
            taken.cluster_weight_units = cluster_weight_units;
        }
        true
    }

    /// The last candidate to have joined the cluster of the one at `position`: a walk of a
    /// cluster's size at most, which the limits bound.
    fn last_to_join(&self, position: usize) -> usize {
        let mut current = position;
        while let Some(slot) = self.slots.get(current) {
            if slot.joined_by == current {
                break;
            }
            current = slot.joined_by;
        }
        current
    }

    /// The candidate at `position` is taken: those that waited for it alone are ready.
    fn release_followers(&mut self, position: usize) {
        let followers = self
            .slots
            .get_mut(position)
            .map(|slot| std::mem::take(&mut slot.followers));
        for follower in followers.unwrap_or_default() {
            let Some(slot) = self.slots.get_mut(follower) else {
                continue;
            };
            slot.unmet_count = slot.unmet_count.saturating_sub(1);
            if slot.unmet_count == 0 {
                self.make_ready(follower);
            }
        }
    }
}

#[cfg(test)]
#[path = "known_trim_tests.rs"]
mod known_trim_tests;

#[cfg(test)]
mod tests {
    use bitcoin2050_block_template::graph::ClusterLimits;
    use bitcoin2050_mempool_cluster::FeeAndWeight;
    use bitcoin2050_primitives::{Hash256, Txid};

    use super::{TrimCandidate, transactions_beyond};

    const WEIGHT_UNITS: i64 = 400;
    /// Three transactions, of 400 weight units each.
    const LIMIT_COUNT: usize = 3;

    fn txid(number: u8) -> Txid {
        Txid::from_hash(Hash256::from_bytes([number; 32]))
    }

    /// A transaction alone in its chunk, paying `fee_sats`, after those at `comes_after`.
    fn candidate(number: u8, fee_sats: i64, comes_after: &[usize]) -> TrimCandidate {
        TrimCandidate {
            txid: txid(number),
            chunk: FeeAndWeight::transaction(fee_sats, WEIGHT_UNITS).unwrap(),
            weight_units: WEIGHT_UNITS,
            comes_after: comes_after.to_vec(),
        }
    }

    fn beyond(candidates: &[TrimCandidate]) -> Vec<Txid> {
        transactions_beyond(ClusterLimits::new(LIMIT_COUNT, i64::MAX), candidates)
    }

    #[test]
    fn passing_a_parent_keeps_its_best_children() {
        let candidates = [
            candidate(1, 500, &[]),
            candidate(2, 100, &[0]),
            candidate(3, 900, &[0]),
            candidate(4, 300, &[0]),
        ];

        assert_eq!(beyond(&candidates), [txid(2)]);
    }

    /// A cheap child of two parents comes last, once their own children are in; it no longer joins
    /// them.
    #[test]
    fn breaking_a_cheap_child_of_two_parents_does_not_join_their_clusters_first() {
        let candidates = [
            candidate(1, 500, &[]),
            candidate(2, 500, &[]),
            candidate(3, 1, &[0, 1]),
            candidate(4, 900, &[0]),
            candidate(5, 900, &[0]),
            candidate(6, 900, &[1]),
            candidate(7, 900, &[1]),
        ];

        assert_eq!(beyond(&candidates), [txid(3)]);
    }

    #[test]
    fn neutral_clusters_within_the_limits_lose_nothing() {
        let candidates = [
            candidate(1, 1, &[]),
            candidate(2, 900, &[0]),
            candidate(3, 2, &[1]),
            candidate(4, 5, &[]),
        ];

        assert_eq!(beyond(&candidates), []);
        assert_eq!(beyond(&[]), []);
    }

    /// The other way round: what comes after a transaction left out is left out too, however much
    /// it pays.
    #[test]
    fn inverse_what_follows_a_transaction_left_out_goes_with_it() {
        let candidates = [
            candidate(1, 500, &[]),
            candidate(2, 400, &[0]),
            candidate(3, 300, &[0]),
            candidate(4, 200, &[0]),
            candidate(5, 9_000, &[3]),
        ];

        assert_eq!(beyond(&candidates), [txid(4), txid(5)]);
    }

    /// The weight counts as the number does, and the choice does not depend on the order the
    /// candidates are given in.
    #[test]
    fn derived_the_weight_is_a_limit_too_and_the_order_given_changes_nothing() {
        let two_by_weight = ClusterLimits::new(100, 2 * WEIGHT_UNITS);
        let forwards = [
            candidate(1, 500, &[]),
            candidate(2, 700, &[0]),
            candidate(3, 700, &[0]),
        ];
        let backwards = [
            candidate(3, 700, &[2]),
            candidate(2, 700, &[2]),
            candidate(1, 500, &[]),
        ];

        assert_eq!(transactions_beyond(two_by_weight, &forwards), [txid(3)]);
        assert_eq!(transactions_beyond(two_by_weight, &backwards), [txid(3)]);
    }
}
