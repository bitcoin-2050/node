//! A template made ahead is made for one block, and is worth nothing once another is the tip: it ends as soon as nobody waits
//! for it, and gives the mempool back.

use std::sync::{Arc, Weak};

use bitcoin2050_block_template::{ChunkSource, MiningChunk, MissingEntry};
use bitcoin2050_consensus::UnixTimeSeconds;

/// Held by who waits for a template: once it is dropped, nobody does.
#[derive(Debug, Default)]
pub struct Waiting(Arc<()>);

/// What the thread that makes the template looks at.
#[derive(Debug, Clone)]
pub struct Awaited(Weak<()>);

impl Waiting {
    /// The other end, for the thread that makes the template.
    #[must_use]
    pub fn awaited(&self) -> Awaited {
        Awaited(Arc::downgrade(&self.0))
    }
}

impl Awaited {
    /// Whether somebody still waits.
    #[must_use]
    pub fn is_awaited(&self) -> bool {
        self.0.strong_count() > 0
    }
}

/// A template asked for ahead: at which time, and by whom.
#[derive(Debug, Clone, Copy)]
pub struct AskedAhead<'thread> {
    pub now: UnixTimeSeconds,
    pub awaited: &'thread Awaited,
}

/// Transactions to choose from, which end where nobody waits for the choice any more.
pub(super) struct WhileAwaited<'source, Source> {
    pub(super) source: &'source Source,
    pub(super) awaited: &'source Awaited,
}

impl<Source: ChunkSource> ChunkSource for WhileAwaited<'_, Source> {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
        self.source
            .chunks_in_mining_order()
            .take_while(|_chunk| self.awaited.is_awaited())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{TEST_COIN_VALUE_SATS, confirmed_outpoint, spending};

    #[test]
    fn passing_a_template_is_awaited_while_somebody_waits() {
        let waiting = Waiting::default();
        let awaited = waiting.awaited();
        assert!(awaited.is_awaited());
    }

    /// The block that comes waits for the mempool: it is given back at the next payments, and not at the last.
    #[test]
    fn breaking_the_choice_ends_where_nobody_waits_any_more() {
        const PAYMENT_COUNT: u8 = 20;
        const READ_BEFORE: usize = 3;
        let mut mempool = Mempool::new(MempoolOptions::default());
        for index in 0..PAYMENT_COUNT {
            let payment = spending(&[confirmed_outpoint(index)], &[TEST_COIN_VALUE_SATS / 2]);
            mempool.hold_for_tests(&payment);
        }
        let waiting = Waiting::default();
        let awaited = waiting.awaited();
        let source = WhileAwaited {
            source: &mempool,
            awaited: &awaited,
        };
        assert_eq!(
            source.chunks_in_mining_order().count(),
            usize::from(PAYMENT_COUNT)
        );

        let mut waiting = Some(waiting);
        let mut read_count = 0;
        for _chunk in source.chunks_in_mining_order() {
            read_count += 1;
            if read_count == READ_BEFORE {
                waiting = None;
            }
        }

        assert!(waiting.is_none());
        assert_eq!(read_count, READ_BEFORE);
    }

    /// Two threads may work for the same waiter, as when a template is made anew: both know when it leaves.
    #[test]
    fn derived_every_other_end_knows_when_nobody_waits() {
        let waiting = Waiting::default();
        let ends = [waiting.awaited(), waiting.awaited()];
        drop(waiting);
        assert!(ends.iter().all(|awaited| !awaited.is_awaited()));
    }
}
