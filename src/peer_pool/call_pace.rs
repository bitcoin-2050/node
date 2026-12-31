//! How fast the node calls the peers that it picks. It fills its empty places at once; but where every call fails as soon as it
//! is made, behind a proxy that is down or without any network, nothing would hold the next one back: the same addresses would
//! be called thousands of times a second.

use std::time::Duration;

use crate::clock::Instant;

/// Between two calls, once so many in a row have failed at once.
const SPACING: Duration = Duration::from_millis(500);
/// As many as the places of a node: a few addresses that refuse at once are common, all of them are not.
const FAILURES_BEFORE_SPACING: u32 = 10;

/// When the last call was made, and how many have failed at once since somebody answered.
#[derive(Debug, Default)]
pub(super) struct CallPace {
    last_call_at: Option<Instant>,
    failures_at_once: u32,
}

impl CallPace {
    /// Whether a peer may be called at `now`.
    pub(super) fn lets_call(&self, now: Instant) -> bool {
        if self.failures_at_once < FAILURES_BEFORE_SPACING {
            return true;
        }
        self.last_call_at
            .is_none_or(|called_at| now >= called_at + SPACING)
    }

    pub(super) fn note_call(&mut self, now: Instant) {
        self.last_call_at = Some(now);
    }

    /// The call made at `called_at` has failed at `now`: one that took its time holds nobody back.
    pub(super) fn note_failure(&mut self, called_at: Instant, now: Instant) {
        if now.saturating_duration_since(called_at) < SPACING {
            self.failures_at_once = self.failures_at_once.saturating_add(1);
        }
    }

    /// Somebody answered: the way is open again.
    pub(super) fn note_answer(&mut self) {
        self.failures_at_once = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT_ONCE: Duration = Duration::from_millis(1);

    /// A pace after as many calls failed at once as it takes to slow down, all made at the moment given back.
    fn after_a_round_of_failures() -> (CallPace, Instant) {
        let start = Instant::now();
        let mut pace = CallPace::default();
        for _ in 0..FAILURES_BEFORE_SPACING {
            assert!(pace.lets_call(start));
            pace.note_call(start);
            pace.note_failure(start, start + AT_ONCE);
        }
        (pace, start)
    }

    #[test]
    fn passing_the_places_are_filled_at_once() {
        let start = Instant::now();
        let mut pace = CallPace::default();
        for _ in 0..FAILURES_BEFORE_SPACING * 2 {
            assert!(pace.lets_call(start));
            pace.note_call(start);
        }
    }

    #[test]
    fn breaking_after_a_round_of_failures_each_call_waits() {
        let (mut pace, start) = after_a_round_of_failures();

        assert!(!pace.lets_call(start + AT_ONCE));
        assert!(pace.lets_call(start + SPACING));
        pace.note_call(start + SPACING);
        assert!(!pace.lets_call(start + SPACING + AT_ONCE));
    }

    #[test]
    fn neutral_a_call_that_took_its_time_to_fail_holds_nobody_back() {
        let start = Instant::now();
        let mut pace = CallPace::default();
        for _ in 0..FAILURES_BEFORE_SPACING * 2 {
            pace.note_call(start);
            pace.note_failure(start, start + SPACING);
        }
        assert!(pace.lets_call(start));
    }

    #[test]
    fn inverse_once_somebody_answers_nobody_waits() {
        let (mut pace, start) = after_a_round_of_failures();
        pace.note_answer();
        assert!(pace.lets_call(start + AT_ONCE));
    }

    /// Two calls a second at most, for as long as nobody answers.
    #[test]
    fn derived_a_minute_without_a_way_out_costs_two_calls_a_second() {
        const LOOKS: u32 = 6_000;
        const BETWEEN_LOOKS: Duration = Duration::from_millis(10);
        const CALLS_IN_A_MINUTE: u32 = 120;
        let (mut pace, start) = after_a_round_of_failures();
        let mut call_count = 0;
        for look in 1..=LOOKS {
            let now = start + BETWEEN_LOOKS * look;
            if pace.lets_call(now) {
                pace.note_call(now);
                pace.note_failure(now, now + AT_ONCE);
                call_count += 1;
            }
        }
        assert_eq!(call_count, CALLS_IN_A_MINUTE);
    }
}
