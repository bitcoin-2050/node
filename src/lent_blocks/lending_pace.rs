//! How much of the history one peer holds at once: what it gives in a few seconds, whatever its speed.
//! Sixteen blocks are half a second for a fast peer and half a minute for a slow one, behind which the
//! others would wait.

use std::time::Duration;

/// The longest a block may take to come, from its request: the blocks ahead of the validation last longer.
const LONGEST_DELIVERY: Duration = Duration::from_secs(5);
/// The places from which a peer is held back by nothing but its lender's own limit.
const MOST_PLACES: usize = 16;
/// The fewest: a block on its way, and the next one asked, so that the peer never waits for a request.
const FEWEST_PLACES: usize = 2;

/// How many places the blocks lent to one peer may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LendingPace {
    places: usize,
}

impl Default for LendingPace {
    fn default() -> LendingPace {
        LendingPace {
            places: MOST_PLACES,
        }
    }
}

impl LendingPace {
    /// The places the peer may take, of the `lender_limit` each may.
    pub(super) fn places_within(self, lender_limit: usize) -> usize {
        if self.places >= MOST_PLACES {
            return lender_limit;
        }
        lender_limit.min(self.places)
    }

    /// The block at `place` among those the peer held came `delivery_time` after it was asked: that many
    /// places take that long. The blocks asked together say the same of the peer, each from its own place,
    /// and hold it back once, not once each.
    pub(super) fn note_delivery(&mut self, delivery_time: Duration, place: usize) {
        let places = if delivery_time > LONGEST_DELIVERY {
            self.places.min(places_in_time(delivery_time, place))
        } else if delivery_time < LONGEST_DELIVERY / 2 {
            self.places.saturating_add(1)
        } else {
            self.places
        };
        self.places = places.clamp(FEWEST_PLACES, MOST_PLACES);
    }
}

/// How many places come within [`LONGEST_DELIVERY`] from a peer whose `place`-th came in `delivery_time`.
fn places_in_time(delivery_time: Duration, place: usize) -> usize {
    let places = u128::try_from(place).unwrap_or(u128::MAX);
    let in_time = places.saturating_mul(LONGEST_DELIVERY.as_millis());
    let kept = in_time.checked_div(delivery_time.as_millis()).unwrap_or(0);
    usize::try_from(kept).unwrap_or(MOST_PLACES)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{FEWEST_PLACES, LONGEST_DELIVERY, LendingPace, MOST_PLACES};

    /// The places of a peer after its last block of [`MOST_PLACES`] came in each of these seconds.
    fn places_after(delivery_seconds: &[u64]) -> usize {
        let mut pace = LendingPace::default();
        for seconds in delivery_seconds {
            pace.note_delivery(Duration::from_secs(*seconds), MOST_PLACES);
        }
        pace.places_within(MOST_PLACES)
    }

    /// Sixteen blocks asked together, one after the other over `total`: the first too early to say
    /// anything, the last ones late, and each of them for the same reason.
    #[test]
    fn neutral_the_blocks_asked_together_hold_the_peer_back_once() {
        for (total_seconds, expected) in [(5, 16), (10, 8), (20, 4), (40, 2)] {
            let mut pace = LendingPace::default();
            for place in 1..=16_u32 {
                let delivery_time = Duration::from_secs(total_seconds) * place / 16;
                pace.note_delivery(delivery_time, usize::try_from(place).unwrap());
            }
            assert_eq!(
                pace.places_within(MOST_PLACES),
                expected,
                "{total_seconds} s"
            );
        }
    }

    #[test]
    fn passing_a_slow_peer_holds_what_it_gives_in_time() {
        assert_eq!(places_after(&[20]), MOST_PLACES / 4);
        assert_eq!(places_after(&[10]), MOST_PLACES / 2);
    }

    /// The lender's limit, whichever it is, holds for a peer that is in time.
    #[test]
    fn neutral_the_limit_of_the_lender_is_not_changed_for_a_peer_in_time() {
        let mut pace = LendingPace::default();
        assert_eq!(pace.places_within(400), 400);
        assert_eq!(pace.places_within(3), 3);

        pace.note_delivery(LONGEST_DELIVERY * 2, MOST_PLACES);

        assert_eq!(pace.places_within(400), MOST_PLACES / 2);
        assert_eq!(pace.places_within(3), 3);
    }

    /// However slow, one block on its way and the next one asked.
    #[test]
    fn breaking_the_slowest_peer_still_holds_two_places() {
        assert_eq!(places_after(&[600; 20]), FEWEST_PLACES);
        let mut pace = LendingPace::default();
        pace.note_delivery(Duration::from_secs(600), 1);
        assert_eq!(pace.places_within(MOST_PLACES), FEWEST_PLACES);
    }

    #[test]
    fn neutral_a_peer_in_time_keeps_all_its_places() {
        assert_eq!(places_after(&[]), MOST_PLACES);
        assert_eq!(places_after(&[0, 1, 2, 3, 4, 5]), MOST_PLACES);
    }

    /// A peer that was slow for a moment has its places back, one a block.
    #[test]
    fn inverse_a_peer_fast_again_has_its_places_back() {
        assert_eq!(places_after(&[20, 1, 1]), MOST_PLACES / 4 + 2);
        let mut recovered = vec![20];
        recovered.extend([1; 40]);
        assert_eq!(places_after(&recovered), MOST_PLACES);
    }

    /// Between half the longest time and all of it, nothing changes: the places do not swing.
    #[test]
    fn derived_a_delivery_a_little_early_changes_nothing() {
        let mut pace = LendingPace::default();
        pace.note_delivery(LONGEST_DELIVERY * 4, MOST_PLACES);
        let slowed = pace;

        pace.note_delivery(LONGEST_DELIVERY, 1);
        pace.note_delivery(LONGEST_DELIVERY / 2, 1);

        assert_eq!(pace, slowed);
    }
}
