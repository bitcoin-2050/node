//! The time of the day, read here by the whole node. On regtest it can be set by hand
//! (`setmocktime`), so that a test does not have to wait for a day to pass: a clock moved forward is time
//! gone by, for the delays the node keeps as for the dates it writes ([`Instant`]).

use std::ops::{Add, AddAssign, Sub};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// No time was set: the system's clock is read.
pub const FOLLOWS_THE_SYSTEM: u32 = 0;

/// The time set by hand, in seconds since 1970. There is one for the process, as there is one clock:
/// every thread reads the time, and none is told of it by another.
static SET_BY_HAND: AtomicU32 = AtomicU32::new(FOLLOWS_THE_SYSTEM);

/// How far the clock was moved forward by hand since the start of the program, in seconds, all moves added:
/// what [`Instant`] counts beside the time that really passes. A move back takes nothing away, no more than
/// it makes a delay start again.
static MOVED_FORWARD_SECONDS: AtomicU64 = AtomicU64::new(0);

/// When the clock was last stopped by hand, `None` while it follows the system.
static STOPPED_AT: Mutex<Option<std::time::Instant>> = Mutex::new(None);

/// Stops the clock at `seconds` since 1970, or gives it back to the system with
/// [`FOLLOWS_THE_SYSTEM`].
pub fn set_by_hand(seconds: u32) {
    let now = std::time::Instant::now();
    let is_stopped_now = seconds != FOLLOWS_THE_SYSTEM;
    let mut stopped_at = STOPPED_AT.lock().unwrap_or_else(PoisonError::into_inner);
    let stopped_before = std::mem::replace(&mut *stopped_at, is_stopped_now.then_some(now));
    if is_stopped_now {
        let passed_since = stopped_before.map(|then| now.saturating_duration_since(then));
        let moved_forward = forward_move(
            unix_seconds(),
            u64::from(seconds),
            passed_since.unwrap_or_default(),
        );
        MOVED_FORWARD_SECONDS.fetch_add(moved_forward, Ordering::Relaxed);
    }
    SET_BY_HAND.store(seconds, Ordering::Relaxed);
}

/// How much later than the system the delays are once the clock goes from `shown` to `asked`, in seconds: they went on
/// for `passed_since` while the clock stood, and that time is not counted again. Of a second begun, nothing is taken away:
/// a delay is over once the clock says so.
fn forward_move(shown: u64, asked: u64, passed_since: Duration) -> u64 {
    asked
        .saturating_sub(shown)
        .saturating_sub(passed_since.as_secs())
}

/// Whether the clock may be moved by hand: on regtest alone.
static MAY_BE_MOVED: AtomicBool = AtomicBool::new(false);
/// How long a thread of a node whose clock may be moved sleeps at most before it looks at the time again.
const LONGEST_NAP_UNDER_A_MOVABLE_CLOCK: Duration = Duration::from_millis(100);

/// The clock may be moved from now on: every thread that waits for an instant looks at the time often, since
/// nobody can wake them all when it changes.
pub fn let_it_be_moved() {
    MAY_BE_MOVED.store(true, Ordering::Relaxed);
}

/// How long to sleep when `remaining` is left before the instant awaited.
#[must_use]
pub fn nap_within(remaining: Duration) -> Duration {
    if MAY_BE_MOVED.load(Ordering::Relaxed) {
        remaining.min(LONGEST_NAP_UNDER_A_MOVABLE_CLOCK)
    } else {
        remaining
    }
}

/// The instant since which the clock stands where it was set by hand; `None` while it goes. For what is earned with the time that whoever reads the clock
/// sees go by.
#[must_use]
pub fn stands_since() -> Option<Instant> {
    let stopped_at = STOPPED_AT.lock().unwrap_or_else(PoisonError::into_inner);
    stopped_at.map(Instant::from)
}

/// Has the delays of the node pass by `duration` at once, and leaves the time of the day as it is.
pub fn pass_over(duration: Duration) {
    MOVED_FORWARD_SECONDS.fetch_add(duration.as_secs(), Ordering::Relaxed);
}

/// An instant of the node, from which it measures its delays: that of the system, and as much later as the
/// clock was moved forward by hand. On every chain that others follow the clock is never moved, and it is
/// the one of the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(std::time::Instant);

impl Instant {
    #[must_use]
    pub fn now() -> Instant {
        Instant::from(std::time::Instant::now())
    }

    /// The time gone since.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        Instant::now().saturating_duration_since(*self)
    }

    /// The time from `earlier` to this instant, none when it is not earlier.
    #[must_use]
    pub fn duration_since(&self, earlier: Instant) -> Duration {
        self.saturating_duration_since(earlier)
    }

    /// [`Instant::duration_since`], under the name that says it.
    #[must_use]
    pub fn saturating_duration_since(&self, earlier: Instant) -> Duration {
        self.0.saturating_duration_since(earlier.0)
    }

    /// The same, `None` when `earlier` is later.
    #[must_use]
    pub fn checked_duration_since(&self, earlier: Instant) -> Option<Duration> {
        self.0.checked_duration_since(earlier.0)
    }

    #[must_use]
    pub fn checked_add(&self, duration: Duration) -> Option<Instant> {
        self.0.checked_add(duration).map(Instant)
    }

    #[must_use]
    pub fn checked_sub(&self, duration: Duration) -> Option<Instant> {
        self.0.checked_sub(duration).map(Instant)
    }
}

impl From<std::time::Instant> for Instant {
    fn from(of_the_system: std::time::Instant) -> Instant {
        let moved_forward = Duration::from_secs(MOVED_FORWARD_SECONDS.load(Ordering::Relaxed));
        Instant(
            of_the_system
                .checked_add(moved_forward)
                .unwrap_or(of_the_system),
        )
    }
}

impl Add<Duration> for Instant {
    type Output = Instant;

    fn add(self, duration: Duration) -> Instant {
        Instant(self.0 + duration)
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, duration: Duration) {
        self.0 += duration;
    }
}

impl Sub<Duration> for Instant {
    type Output = Instant;

    fn sub(self, duration: Duration) -> Instant {
        // The clock may have started with the computer: nothing is before that.
        Instant(self.0.checked_sub(duration).unwrap_or(self.0))
    }
}

impl Sub for Instant {
    type Output = Duration;

    fn sub(self, earlier: Instant) -> Duration {
        self.duration_since(earlier)
    }
}

/// An instant and the time of the day then, for a delay that is shown: while the clock stands where it was set by hand,
/// no time goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    pub instant: Instant,
    date: SystemTime,
}

impl Moment {
    #[must_use]
    pub fn now() -> Moment {
        Moment {
            instant: Instant::now(),
            date: now(),
        }
    }

    /// The time gone since, as whoever reads the clock counts it.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        if time_set_by_hand().is_some() {
            return now().duration_since(self.date).unwrap_or_default();
        }
        self.instant.elapsed()
    }
}

impl From<Instant> for Moment {
    fn from(instant: Instant) -> Moment {
        let date = now().checked_sub(instant.elapsed());
        Moment {
            instant,
            date: date.unwrap_or(UNIX_EPOCH),
        }
    }
}

/// The time set by hand, if one is.
#[must_use]
pub fn time_set_by_hand() -> Option<u32> {
    let seconds = SET_BY_HAND.load(Ordering::Relaxed);
    (seconds != FOLLOWS_THE_SYSTEM).then_some(seconds)
}

/// The time now.
#[must_use]
pub fn now() -> SystemTime {
    time_set_by_hand().map_or_else(SystemTime::now, |seconds| {
        UNIX_EPOCH + Duration::from_secs(u64::from(seconds))
    })
}

/// The time gone since 1970, none before it.
#[must_use]
pub fn since_1970() -> Duration {
    now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// The nanoseconds gone since 1970 by the clock of the system, whatever was set by hand: a number that
/// changes from one call to the next.
#[must_use]
pub fn system_nanoseconds() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

/// The seconds gone since 1970.
#[must_use]
pub fn unix_seconds() -> u64 {
    since_1970().as_secs()
}

/// [`unix_seconds`] as a block or an address writes them, at most what 32 bits hold.
#[must_use]
pub fn seconds_now() -> u32 {
    u32::try_from(unix_seconds()).unwrap_or(u32::MAX)
}

/// [`unix_seconds`], signed.
#[must_use]
pub fn signed_unix_seconds() -> i64 {
    i64::try_from(unix_seconds()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No test of this program sets the clock: it is one for them all. What setting it does is tried on
    /// a whole node, in `tests/rpc_clock.rs`.
    #[test]
    fn neutral_a_clock_that_nobody_set_is_the_system_s() {
        let before = SystemTime::now();
        let read = now();
        let after = SystemTime::now();

        assert_eq!(time_set_by_hand(), None);
        assert!(before <= read && read <= after);
    }

    #[test]
    fn passing_a_clock_moved_at_once_moves_the_delays_as_much() {
        assert_eq!(forward_move(1_000, 1_600, Duration::ZERO), 600);
        assert_eq!(forward_move(1_000, 1_600, Duration::from_millis(900)), 600);
    }

    /// A test that moves the clock every second of true time: the delays are not twice as short.
    #[test]
    fn breaking_a_clock_moved_as_the_true_time_goes_by_is_not_counted_twice() {
        assert_eq!(forward_move(1_000, 1_010, Duration::from_secs(10)), 0);
        assert_eq!(forward_move(1_000, 1_600, Duration::from_secs(10)), 590);
    }

    #[test]
    fn inverse_a_clock_moved_back_takes_nothing_away() {
        assert_eq!(forward_move(1_000, 400, Duration::ZERO), 0);
        assert_eq!(forward_move(1_000, 1_005, Duration::from_secs(60)), 0);
    }

    #[test]
    fn derived_every_form_of_the_time_says_the_same_second() {
        let before = unix_seconds();
        let forms = [
            u64::from(seconds_now()),
            u64::try_from(signed_unix_seconds()).unwrap(),
            since_1970().as_secs(),
        ];
        let after = unix_seconds();

        for form in forms {
            assert!((before..=after).contains(&form));
        }
    }
}
