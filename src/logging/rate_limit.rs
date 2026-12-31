//! The limit on what the lines always written may add to the file: one place of the code that
//! writes more than 1 MiB in an hour is silent in the file until the hour is over.

use std::collections::HashMap;
use std::panic::Location;
use std::time::Duration;

use crate::clock::Instant;

/// What one place may write to the file in a window.
pub(super) const MAX_BYTES_PER_WINDOW: u64 = 1 << 20;
/// How long a window lasts.
pub(super) const WINDOW: Duration = Duration::from_hours(1);

/// Whether a line, or a whole log, is held to the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimit {
    /// As every line always written.
    Applies,
    /// Written whatever its volume: the debug lines, and the one a stranger cannot trigger without
    /// the work of a block.
    Exempt,
}

/// What becomes of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LineFate {
    /// Written to the file.
    Written,
    /// Written, and the last of its place in this window: a warning says so first.
    LastWritten,
    /// Kept out of the file.
    Suppressed,
}

/// One place's window.
#[derive(Debug, Clone, Copy)]
struct PlaceUsage {
    available_bytes: u64,
    dropped_bytes: u64,
}

/// A place whose lines were kept out of the file in the window that ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SilencedPlace {
    /// The place.
    pub(super) place: &'static Location<'static>,
    /// The bytes that were not written.
    pub(super) dropped_bytes: u64,
}

/// The limiter of one log.
#[derive(Debug)]
pub(super) struct RateLimiter {
    usage_by_place: HashMap<&'static Location<'static>, PlaceUsage>,
    window_started_at: Instant,
    /// Whether a place is silent, known without looking at each.
    is_silencing: bool,
}

impl RateLimiter {
    pub(super) fn new(now: Instant) -> RateLimiter {
        RateLimiter {
            usage_by_place: HashMap::new(),
            window_started_at: now,
            is_silencing: false,
        }
    }

    /// Starts a new window once the last is over (`Reset`): the places it had silenced.
    pub(super) fn start_window_if_over(&mut self, now: Instant) -> Vec<SilencedPlace> {
        if now.saturating_duration_since(self.window_started_at) < WINDOW {
            return Vec::new();
        }
        self.window_started_at = now;
        self.is_silencing = false;
        let mut silenced = Vec::new();
        for (place, usage) in self.usage_by_place.drain() {
            if usage.dropped_bytes > 0 {
                silenced.push(SilencedPlace {
                    place,
                    dropped_bytes: usage.dropped_bytes,
                });
            }
        }
        silenced
    }

    /// Counts `line_bytes` more for `place` (`Consume`): the line that passes the limit is the last
    /// written.
    pub(super) fn consume(
        &mut self,
        place: &'static Location<'static>,
        line_bytes: u64,
    ) -> LineFate {
        let usage = self.usage_by_place.entry(place).or_insert(PlaceUsage {
            available_bytes: MAX_BYTES_PER_WINDOW,
            dropped_bytes: 0,
        });
        if let Some(left) = usage.available_bytes.checked_sub(line_bytes) {
            usage.available_bytes = left;
            if usage.dropped_bytes == 0 {
                return LineFate::Written;
            }
            return LineFate::Suppressed;
        }
        self.is_silencing = true;
        let is_first_dropped = usage.dropped_bytes == 0;
        usage.available_bytes = 0;
        usage.dropped_bytes = usage.dropped_bytes.saturating_add(line_bytes);
        if is_first_dropped {
            LineFate::LastWritten
        } else {
            LineFate::Suppressed
        }
    }

    /// Whether a place is silent now
    pub(super) const fn is_silencing(&self) -> bool {
        self.is_silencing
    }
}

#[cfg(test)]
mod tests {
    use std::panic::Location;
    use std::time::Duration;

    use super::{LineFate, MAX_BYTES_PER_WINDOW, RateLimiter, SilencedPlace, WINDOW};
    use crate::clock::Instant;

    #[track_caller]
    fn here() -> &'static Location<'static> {
        Location::caller()
    }

    #[test]
    fn passing_a_place_writes_up_to_its_limit() {
        let mut limiter = RateLimiter::new(Instant::now());
        let place = here();

        assert_eq!(
            limiter.consume(place, MAX_BYTES_PER_WINDOW),
            LineFate::Written
        );
        assert!(!limiter.is_silencing());
    }

    #[test]
    fn breaking_a_place_past_its_limit_writes_one_last_line_then_nothing() {
        let mut limiter = RateLimiter::new(Instant::now());
        let place = here();
        limiter.consume(place, MAX_BYTES_PER_WINDOW);

        assert_eq!(limiter.consume(place, 10), LineFate::LastWritten);
        assert_eq!(limiter.consume(place, 10), LineFate::Suppressed);
        // The node counts a line of no byte as one that fits, and suppresses it all the same.
        assert_eq!(limiter.consume(place, 0), LineFate::Suppressed);
        assert!(limiter.is_silencing());
    }

    #[test]
    fn neutral_another_place_is_not_held_by_the_first() {
        let mut limiter = RateLimiter::new(Instant::now());
        let (noisy, quiet) = (here(), Location::caller());
        limiter.consume(noisy, MAX_BYTES_PER_WINDOW + 1);

        assert_eq!(limiter.consume(quiet, 100), LineFate::Written);
    }

    #[test]
    fn inverse_the_next_window_gives_the_place_its_lines_back_and_names_it() {
        let begun = Instant::now();
        let mut limiter = RateLimiter::new(begun);
        let place = here();
        limiter.consume(place, MAX_BYTES_PER_WINDOW + 1);
        limiter.consume(place, 9);
        let before_the_end = begun + Duration::from_secs(3_599);
        assert_eq!(limiter.start_window_if_over(before_the_end), []);

        let silenced = limiter.start_window_if_over(begun + WINDOW);

        assert_eq!(
            silenced,
            [SilencedPlace {
                place,
                dropped_bytes: MAX_BYTES_PER_WINDOW + 10
            }]
        );
        assert_eq!(limiter.consume(place, 100), LineFate::Written);
        assert!(!limiter.is_silencing());
    }

    /// The bytes that nodes try their own limit with: two places, each to its last byte and one past it, then a window later.
    #[test]
    fn derived_two_places_reach_their_limit_at_the_same_byte_in_each_window() {
        let begun = Instant::now();
        let mut limiter = RateLimiter::new(begun);
        let (first, second) = (here(), Location::caller());

        for line_bytes in [MAX_BYTES_PER_WINDOW - 1, 1] {
            assert_eq!(limiter.consume(first, line_bytes), LineFate::Written);
        }
        assert!(!limiter.is_silencing());
        assert_eq!(limiter.consume(first, 1), LineFate::LastWritten);
        assert_eq!(limiter.consume(first, 1), LineFate::Suppressed);
        for _ in 0..2 {
            let half = MAX_BYTES_PER_WINDOW / 2;
            assert_eq!(limiter.consume(second, half), LineFate::Written);
        }
        assert_eq!(limiter.consume(second, 500), LineFate::LastWritten);
        assert!(limiter.is_silencing());

        let mut silenced = limiter.start_window_if_over(begun + WINDOW);
        silenced.sort_by_key(|silenced_place| silenced_place.dropped_bytes);
        let expected = [(first, 2), (second, 500)].map(|(place, dropped_bytes)| SilencedPlace {
            place,
            dropped_bytes,
        });
        assert_eq!(silenced, expected);
        assert!(!limiter.is_silencing());
        for place in [first, second] {
            let fate = limiter.consume(place, MAX_BYTES_PER_WINDOW);
            assert_eq!(fate, LineFate::Written);
        }
    }

    #[test]
    fn derived_the_limits_are_as_expected() {
        assert_eq!(MAX_BYTES_PER_WINDOW, 1_048_576);
        assert_eq!(WINDOW, Duration::from_secs(3_600));
    }
}
