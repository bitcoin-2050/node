//! How the coins on the disk are written, for those who test the node: the size of a batch, and a node that stops itself in the middle of a write once in
//! so many, to find out what a crash there leaves.
//!
//! As with other nodes, no crash comes before the first change of the coins that takes more than a batch: a node with a small chain starts.

use std::cell::RefCell;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin2050_utxo_store::{PageStore, RunCounts};

use crate::log_error;
use crate::logging;
use crate::random::NodeRandom;

/// What the node ends with when it stops itself: nothing went wrong.
const CRASH_CODE: i32 = 0;
/// The bytes of a batch when nobody says it.
const USUAL_BATCH_BYTES: NonZeroU64 = NonZeroU64::new(32 << 20).unwrap();
/// What a coin, or its removal, takes of a batch, about: where it is, and what it holds.
const ENTRY_BYTES: u64 = 70;

/// How the state on the disk writes its coins; a state in memory has no such writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoinWrites {
    /// The bytes of one batch, `-dbbatchsize`; none for the store's own, 32 MiB.
    batch_bytes: Option<NonZeroU64>,
    /// The node stops itself at one write in this many, `-dbcrashratio`; none for never.
    writes_for_a_crash: Option<NonZeroU32>,
}

impl CoinWrites {
    /// Those of the two options as they are given. A batch below 0 has no bound, as with other nodes, and one of 0 holds a single coin.
    #[must_use]
    pub fn of_options(batch_bytes: Option<i64>, crash_ratio: Option<i64>) -> CoinWrites {
        CoinWrites {
            batch_bytes: batch_bytes.map(|bytes| {
                let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
                NonZeroU64::new(bytes).unwrap_or(NonZeroU64::MIN)
            }),
            writes_for_a_crash: crash_ratio
                .filter(|ratio| *ratio > 0)
                .and_then(|ratio| NonZeroU32::new(u32::try_from(ratio).unwrap_or(u32::MAX))),
        }
    }

    /// Whether the node stops itself now and then.
    #[must_use]
    pub const fn has_crashes(self) -> bool {
        self.writes_for_a_crash.is_some()
    }

    /// Makes `engine` write so from now on; what is to be told of each change that it writes, when some of its writes end the node.
    pub(crate) fn apply_to(self, engine: &mut PageStore) -> Option<PlannedCrashes> {
        if let Some(batch_bytes) = self.batch_bytes {
            engine.set_run_chunk_bytes(batch_bytes);
        }
        let writes = self.writes_for_a_crash?;
        let planned = PlannedCrashes {
            batch_bytes: self.batch_bytes.unwrap_or(USUAL_BATCH_BYTES),
            have_begun: Arc::default(),
        };
        let have_begun = Arc::clone(&planned.have_begun);
        engine.before_each_write(move || {
            if have_begun.load(Ordering::Relaxed) && is_drawn_once_in(writes) {
                log_error!("Simulating a crash. Goodbye.");
                // The log alone is brought to its file: whoever reads it must tell this end from another.
                logging::flush();
                std::process::exit(CRASH_CODE);
            }
        });
        Some(planned)
    }
}

/// The crashes to come, from the first change that takes more than a batch.
#[derive(Debug)]
pub(crate) struct PlannedCrashes {
    batch_bytes: NonZeroU64,
    have_begun: Arc<AtomicBool>,
}

impl PlannedCrashes {
    /// A change of so many entries is about to be written.
    pub(crate) fn note_change_of(&self, counts: RunCounts) {
        let entries = counts.coins.saturating_add(counts.deletions);
        if entries.saturating_mul(ENTRY_BYTES) > self.batch_bytes.get() {
            self.have_begun.store(true, Ordering::Relaxed);
        }
    }
}

thread_local! {
    /// The store writes on several threads, which draw each for itself. A system without randomness gives none: the node then never stops itself.
    static DRAWS: RefCell<Option<NodeRandom>> = RefCell::new(NodeRandom::from_system().ok());
}

fn is_drawn_once_in(writes: NonZeroU32) -> bool {
    DRAWS.with_borrow_mut(|draws| {
        draws
            .as_mut()
            .is_some_and(|random| random.random_range(u64::from(writes.get())) == 0)
    })
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU32, NonZeroU64};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use bitcoin2050_utxo_store::RunCounts;

    use super::{CoinWrites, ENTRY_BYTES, PlannedCrashes, is_drawn_once_in};

    #[test]
    fn passing_the_two_options_are_kept_as_they_are_given() {
        let writes = CoinWrites::of_options(Some(200_000), Some(8));

        assert_eq!(writes.batch_bytes, NonZeroU64::new(200_000));
        assert_eq!(writes.writes_for_a_crash, NonZeroU32::new(8));
        assert!(writes.has_crashes());
    }

    #[test]
    fn neutral_without_them_the_store_writes_as_it_does_by_itself() {
        assert_eq!(CoinWrites::of_options(None, None), CoinWrites::default());
        assert!(!CoinWrites::default().has_crashes());
    }

    /// The two ends of each number.
    #[test]
    fn breaking_a_number_out_of_reach_is_brought_to_the_nearest_that_has_a_meaning() {
        let smallest = CoinWrites::of_options(Some(0), Some(0));
        let below = CoinWrites::of_options(Some(-1), Some(-1));
        let largest = CoinWrites::of_options(None, Some(i64::MAX));

        assert_eq!(smallest.batch_bytes, Some(NonZeroU64::MIN));
        assert_eq!(below.batch_bytes, Some(NonZeroU64::MAX));
        assert_eq!(smallest.writes_for_a_crash, None);
        assert_eq!(below.writes_for_a_crash, None);
        assert_eq!(largest.writes_for_a_crash, Some(NonZeroU32::MAX));
    }

    /// A change that fits in a batch ends no node; the first one that does not opens the way to all those after it.
    #[test]
    fn inverse_no_crash_comes_before_a_change_of_more_than_a_batch() {
        let planned = PlannedCrashes {
            batch_bytes: NonZeroU64::new(10 * ENTRY_BYTES).unwrap(),
            have_begun: Arc::default(),
        };
        let mut begun = Vec::new();
        for (coins, deletions) in [(0, 0), (6, 4), (6, 5), (1, 0)] {
            planned.note_change_of(RunCounts { coins, deletions });
            begun.push(planned.have_begun.load(Ordering::Relaxed));
        }

        assert_eq!(begun, [false, false, true, true]);
    }

    /// One in one is every time; one in eight is near an eighth of a large number of draws.
    #[test]
    fn derived_a_crash_comes_once_in_so_many_writes() {
        const DRAWS: usize = 80_000;
        let drawn = |writes: u32| {
            let writes = NonZeroU32::new(writes).unwrap();
            (0..DRAWS).filter(|_| is_drawn_once_in(writes)).count()
        };

        assert_eq!(drawn(1), DRAWS);
        let one_in_eight = drawn(8);
        assert!((9_000..11_000).contains(&one_in_eight), "{one_in_eight}");
    }
}
