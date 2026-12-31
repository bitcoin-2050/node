//! How far the clocks of the peers are from the node's own: when most of them agree that it is wrong, the operator is told. Only the peers
//! that the node called count, so that nobody who calls it can raise the warning.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// The peers whose clock is kept, the last ones.
const KEPT_OFFSET_COUNT: usize = 50;
/// Under this number of peers, nothing is said of the clock.
const MIN_OFFSET_COUNT: usize = 5;
/// The difference that the operator is told of, once passed.
const TOLERATED_OFFSET: Duration = Duration::from_mins(10);
/// What the operator is told, in `warnings` and in the log.
const CLOCK_WARNING: &str = "The clock of this machine is more than 10 minutes away from those of its peers: the node may refuse good blocks. Set the clock, then start the node again. Without that, this warning goes once enough new peers agree with the clock. `timeoffset`, in `getpeerinfo` and `getnetworkinfo`, says how far it is.";

/// The offsets of the last peers called, shared by the pool that calls them and the interfaces that show them.
#[derive(Debug, Clone, Default)]
pub struct PeerClocks {
    /// In seconds, positive when the peer's clock is ahead; the oldest first.
    offsets_seconds: Arc<Mutex<VecDeque<i64>>>,
}

impl PeerClocks {
    /// Takes the offset of a peer just called, and tells the log when the node's clock looks wrong.
    pub fn add(&self, offset_seconds: i64) {
        {
            let mut offsets = self
                .offsets_seconds
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if offsets.len() >= KEPT_OFFSET_COUNT {
                offsets.pop_front();
            }
            offsets.push_back(offset_seconds);
        }
        if let Some(warning) = self.warning() {
            crate::log_warning!("{warning}");
        }
    }

    /// The offset that half of the peers are beyond; zero while they are too few.
    #[must_use]
    pub fn median_seconds(&self) -> i64 {
        let offsets = self
            .offsets_seconds
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if offsets.len() < MIN_OFFSET_COUNT {
            return 0;
        }
        let mut sorted: Vec<i64> = offsets.iter().copied().collect();
        drop(offsets);
        sorted.sort_unstable();
        sorted.get(sorted.len() / 2).copied().unwrap_or_default()
    }

    /// What the operator must know of the clock, if anything.
    #[must_use]
    pub fn warning(&self) -> Option<&'static str> {
        let is_tolerated = self.median_seconds().unsigned_abs() <= TOLERATED_OFFSET.as_secs();
        (!is_tolerated).then_some(CLOCK_WARNING)
    }
}

#[cfg(test)]
mod tests {
    use super::{CLOCK_WARNING, PeerClocks};

    const MINUTE: i64 = 60;

    fn clocks_of(offsets_seconds: &[i64]) -> PeerClocks {
        let clocks = PeerClocks::default();
        for offset_seconds in offsets_seconds {
            clocks.add(*offset_seconds);
        }
        clocks
    }

    /// The offsets that nodes check themselves against: how many of the same are added, and the median then.
    #[test]
    fn derived_the_median_of_the_last_fifty_is_the_known_one_after_each_peer() {
        let clocks = clocks_of(&[]);
        let known = [
            (1, 0, 0),
            (1, -1, 0),
            (1, -2, 0),
            (1, -3, 0),
            // Five of them: the median counts from here on.
            (1, -4, -2),
            (4, 5, 0),
            (41, 10, 10),
            // The oldest have left.
            (25, 15, 15),
        ];
        for (count, offset_seconds, median_seconds) in known {
            for _ in 0..count {
                clocks.add(offset_seconds);
            }
            assert_eq!(clocks.median_seconds(), median_seconds, "{offset_seconds}");
        }
    }

    #[test]
    fn passing_most_clocks_more_than_ten_minutes_away_raise_the_warning() {
        let away = [
            vec![-60 * MINUTE, -40 * MINUTE, -30 * MINUTE, 0, 10 * MINUTE],
            vec![11 * MINUTE; 5],
        ];
        for offsets_seconds in away {
            assert_eq!(clocks_of(&offsets_seconds).warning(), Some(CLOCK_WARNING));
        }
    }

    #[test]
    fn breaking_four_peers_an_hour_away_are_too_few_to_be_believed() {
        assert_eq!(clocks_of(&[60 * MINUTE; 4]).warning(), None);
    }

    #[test]
    fn neutral_ten_minutes_away_and_no_more_is_tolerated() {
        assert_eq!(clocks_of(&[3 * MINUTE; 100]).warning(), None);
        assert_eq!(clocks_of(&[-10 * MINUTE; 5]).warning(), None);
        assert_eq!(clocks_of(&[i64::MIN; 5]).warning(), Some(CLOCK_WARNING));
    }

    #[test]
    fn inverse_the_warning_goes_once_enough_new_peers_agree_with_the_clock() {
        let clocks = clocks_of(&[-60 * MINUTE; 5]);
        assert_eq!(clocks.warning(), Some(CLOCK_WARNING));
        for _ in 0..6 {
            clocks.add(1);
        }
        assert_eq!(clocks.warning(), None);
    }
}
