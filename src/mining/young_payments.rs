//! A neighbour rebuilds a block from the payments that it already holds and asks for the others: one round trip more before
//! it passes the block on. A payment that came a moment ago is still on its way to most of them.
//!
//! A template may therefore leave the youngest payments to the next one. A payment left out takes with it what its cluster
//! ranks after it: only there may stand a payment that spends it.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin2050_block_template::graph::ClusterId;
use bitcoin2050_block_template::{ChunkSource, MiningChunk, MissingEntry};

use crate::clock::Instant;
use crate::mempool::Mempool;

/// What a template does with the payments that have just come.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum YoungPayments {
    /// Taken as any other.
    #[default]
    Taken,
    /// Left to the next template when they came less than this long before.
    LeftWhenYoungerThan(Duration),
}

impl YoungPayments {
    /// Whether a payment that came at `arrived_at` is left out of a template made at `made_at`.
    #[must_use]
    pub fn leaves_out(self, arrived_at: Instant, made_at: Instant) -> bool {
        match self {
            YoungPayments::Taken => false,
            YoungPayments::LeftWhenYoungerThan(least_age) => {
                made_at.saturating_duration_since(arrived_at) < least_age
            }
        }
    }
}

/// Transactions to choose from, without those that are too young at `made_at`.
pub(super) struct WithoutTheYoungest<'source, Source> {
    source: &'source Source,
    /// Tells when each payment came; `None` when there is none to choose from.
    mempool: Option<&'source Mempool>,
    young_payments: YoungPayments,
    made_at: Instant,
    /// Whether a chunk was left out since: the template made of the others owes it to the next one.
    has_left_some_out: AtomicBool,
}

impl<'source, Source> WithoutTheYoungest<'source, Source> {
    /// The chunks of `source`, whose payments `mempool` holds, for a template made at `made_at`.
    pub(super) fn new(
        source: &'source Source,
        mempool: Option<&'source Mempool>,
        young_payments: YoungPayments,
        made_at: Instant,
    ) -> WithoutTheYoungest<'source, Source> {
        WithoutTheYoungest {
            source,
            mempool,
            young_payments,
            made_at,
            has_left_some_out: AtomicBool::new(false),
        }
    }

    /// The update counter that the template made of these chunks is kept under, `transactions_updated` being that of the
    /// mempool read. What was left out is owed to the next template: this one is of a mempool one payment behind, never kept
    /// as fresh.
    pub(super) fn updates_taken_in(&self, transactions_updated: u64) -> u64 {
        if self.has_left_some_out.load(Ordering::Acquire) {
            transactions_updated.saturating_sub(1)
        } else {
            transactions_updated
        }
    }
}

impl<Source: ChunkSource> ChunkSource for WithoutTheYoungest<'_, Source> {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
        let mut cut_clusters = HashSet::new();
        let chunks = self.source.chunks_in_mining_order();
        chunks.filter(move |chunk| match chunk {
            Ok(chunk) => self.takes(chunk, &mut cut_clusters),
            // A fault of the mempool: whoever chooses says it.
            Err(_missing) => true,
        })
    }
}

impl<Source> WithoutTheYoungest<'_, Source> {
    /// Whether `chunk` is taken. One that is not cuts its cluster there, which `cut_clusters` remembers.
    fn takes(&self, chunk: &MiningChunk, cut_clusters: &mut HashSet<ClusterId>) -> bool {
        if self.young_payments == YoungPayments::Taken {
            return true;
        }
        let is_cut_before = cut_clusters.contains(&chunk.cluster);
        if !is_cut_before && !self.holds_a_young_payment(chunk) {
            return true;
        }
        if !chunk.is_last_of_its_cluster {
            cut_clusters.insert(chunk.cluster);
        }
        self.has_left_some_out.store(true, Ordering::Release);
        false
    }

    fn holds_a_young_payment(&self, chunk: &MiningChunk) -> bool {
        let Some(mempool) = self.mempool else {
            return false;
        };
        (&chunk.entries).into_iter().any(|entry| {
            let arrived_at = mempool.arrived_at(&entry.identifiers.txid);
            // One that the mempool holds no more has no age: whoever chooses refuses it.
            arrived_at
                .is_some_and(|arrived_at| self.young_payments.leaves_out(arrived_at, self.made_at))
        })
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Txid;

    use super::*;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{TEST_COIN_VALUE_SATS, confirmed_outpoint, spending};

    const LEAST_AGE: Duration = Duration::from_millis(500);
    const LONG_BEFORE: Duration = Duration::from_secs(10);
    const JUST_BEFORE: Duration = Duration::from_millis(100);
    const PAYMENT_COUNT: u8 = 3;
    /// An update counter like any other.
    const UPDATES: u64 = 1_000;
    const LEFT_WHEN_YOUNG: YoungPayments = YoungPayments::LeftWhenYoungerThan(LEAST_AGE);

    /// An instant far enough from the start of the clock for ten seconds to stand before it.
    fn template_instant() -> Instant {
        Instant::now() + LONG_BEFORE + LONG_BEFORE
    }

    /// A mempool of `PAYMENT_COUNT` payments that spend nothing of one another, all come `LONG_BEFORE` before `made_at`, and
    /// their txids in the mining order.
    fn mempool_of_old_payments(made_at: Instant) -> (Mempool, Vec<Txid>) {
        let mut mempool = Mempool::new(MempoolOptions::default());
        for index in 0..PAYMENT_COUNT {
            let payment = spending(&[confirmed_outpoint(index)], &[TEST_COIN_VALUE_SATS / 2]);
            mempool.hold_for_tests(&payment);
            mempool.set_arrival_for_tests(&payment.txid(), made_at - LONG_BEFORE);
        }
        let in_mining_order = txids_given_by(&mempool);
        (mempool, in_mining_order)
    }

    fn txids_given_by(source: &impl ChunkSource) -> Vec<Txid> {
        let mut txids = Vec::new();
        for chunk in source.chunks_in_mining_order() {
            for entry in &chunk.unwrap().entries {
                txids.push(entry.identifiers.txid);
            }
        }
        txids
    }

    /// The chunks of a mempool as those of one cluster, in their order: each may spend the ones before it.
    struct AsOneCluster<'mempool>(&'mempool Mempool);

    impl ChunkSource for AsOneCluster<'_> {
        fn chunks_in_mining_order(
            &self,
        ) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
            const THE_CLUSTER: ClusterId = ClusterId::new(7);
            let chunks: Vec<_> = ChunkSource::chunks_in_mining_order(self.0).collect();
            let last_place = chunks.len().saturating_sub(1);
            chunks.into_iter().enumerate().map(move |(place, chunk)| {
                chunk.map(|chunk| MiningChunk {
                    cluster: THE_CLUSTER,
                    is_last_of_its_cluster: place == last_place,
                    ..chunk
                })
            })
        }
    }

    #[test]
    fn passing_a_payment_that_has_just_come_is_left_to_the_next_template() {
        let made_at = template_instant();
        let (mut mempool, in_mining_order) = mempool_of_old_payments(made_at);
        mempool.set_arrival_for_tests(&in_mining_order[1], made_at - JUST_BEFORE);
        let source = WithoutTheYoungest::new(&mempool, Some(&mempool), LEFT_WHEN_YOUNG, made_at);

        assert_eq!(
            txids_given_by(&source),
            [in_mining_order[0], in_mining_order[2]]
        );
        assert_eq!(source.updates_taken_in(UPDATES), UPDATES - 1);
    }

    /// A template that held the one without the other would be refused by every node.
    #[test]
    fn breaking_what_a_cluster_ranks_after_a_young_payment_is_left_out_with_it() {
        let made_at = template_instant();
        let (mut mempool, in_mining_order) = mempool_of_old_payments(made_at);
        mempool.set_arrival_for_tests(&in_mining_order[1], made_at - JUST_BEFORE);
        let one_cluster = AsOneCluster(&mempool);
        let source =
            WithoutTheYoungest::new(&one_cluster, Some(&mempool), LEFT_WHEN_YOUNG, made_at);

        assert_eq!(txids_given_by(&source), [in_mining_order[0]]);
    }

    #[test]
    fn neutral_young_payments_that_are_taken_leave_the_choice_as_the_mempool_gives_it() {
        let made_at = template_instant();
        let (mut mempool, in_mining_order) = mempool_of_old_payments(made_at);
        for txid in &in_mining_order {
            mempool.set_arrival_for_tests(txid, made_at);
        }
        let source =
            WithoutTheYoungest::new(&mempool, Some(&mempool), YoungPayments::Taken, made_at);

        assert_eq!(txids_given_by(&source), in_mining_order);
        assert_eq!(source.updates_taken_in(UPDATES), UPDATES);
        assert_eq!(YoungPayments::default(), YoungPayments::Taken);
    }

    #[test]
    fn inverse_a_payment_left_out_is_taken_once_it_is_old_enough() {
        let made_at = template_instant();
        let (mut mempool, in_mining_order) = mempool_of_old_payments(made_at);
        mempool.set_arrival_for_tests(&in_mining_order[1], made_at - JUST_BEFORE);
        let one_cluster = AsOneCluster(&mempool);
        let later = made_at + LEAST_AGE;
        let next_template =
            WithoutTheYoungest::new(&one_cluster, Some(&mempool), LEFT_WHEN_YOUNG, later);

        assert_eq!(txids_given_by(&next_template), in_mining_order);
        assert_eq!(next_template.updates_taken_in(UPDATES), UPDATES);
    }

    /// The least age is whole: a payment is left out until the very instant when it reaches it. One that came after the
    /// template was begun is the youngest of all.
    #[test]
    fn derived_a_payment_is_young_until_the_instant_when_it_reaches_the_least_age() {
        const ONE_NANOSECOND: Duration = Duration::from_nanos(1);
        let made_at = template_instant();

        assert!(!LEFT_WHEN_YOUNG.leaves_out(made_at - LEAST_AGE, made_at));
        assert!(LEFT_WHEN_YOUNG.leaves_out(made_at - LEAST_AGE + ONE_NANOSECOND, made_at));
        assert!(LEFT_WHEN_YOUNG.leaves_out(made_at + JUST_BEFORE, made_at));
        assert!(!YoungPayments::Taken.leaves_out(made_at, made_at));
        assert!(!YoungPayments::LeftWhenYoungerThan(Duration::ZERO).leaves_out(made_at, made_at));
    }
}
