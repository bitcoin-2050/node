//! Work that the follower's loop does again whenever something changed, and whose cost a peer can
//! raise: walking the branches of a full tree of headers, publishing them to the interfaces.

use std::time::Duration;

use crate::clock::Instant;

/// How many times longer than a long work took the loop waits before doing it again: it then takes
/// a twentieth of the loop's time at most.
const REST_FACTOR: u32 = 20;
/// What a work may take and be done at every turn. On an ordinary node it takes some tens of
/// microseconds: the request of a new block never waits.
const SHORT_WORK: Duration = Duration::from_micros(200);

/// When such a work may be done again.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Pacing {
    /// `None` when it may be done at once.
    next_time: Option<Instant>,
    /// Whether the work was wanted since, and put off.
    is_awaited: bool,
}

impl Pacing {
    /// Whether the work may be done at `now`.
    pub(super) fn is_due(self, now: Instant) -> bool {
        self.next_time.is_none_or(|next_time| now >= next_time)
    }

    /// Whether the work wanted at `now` may be done; put off, it is awaited until it may.
    pub(super) fn take_turn(&mut self, now: Instant) -> bool {
        let is_due = self.is_due(now);
        self.is_awaited = !is_due;
        is_due
    }

    /// The work was done from `started` to `ended`.
    pub(super) fn note_done(&mut self, started: Instant, ended: Instant) {
        let taken = ended.saturating_duration_since(started);
        self.next_time = rest_after(taken).and_then(|rest| ended.checked_add(rest));
    }

    /// As [`Pacing::note_done`], for a work that nobody waits for: it rests `least_rest` at least, however short it was.
    pub(super) fn note_done_unhurried(
        &mut self,
        started: Instant,
        ended: Instant,
        least_rest: Duration,
    ) {
        self.note_done(started, ended);
        self.next_time = self.next_time.max(ended.checked_add(least_rest));
    }

    /// The work was done, and was a small one: it may be done again at once, however long it lasted. A small work that lasted was
    /// interrupted by the other programs of the computer: resting after it would only add to the time they took.
    pub(super) fn note_small_done(&mut self) {
        self.next_time = None;
    }

    /// When the work that was put off may be done; `None` when none was.
    pub(super) fn awaited_at(self) -> Option<Instant> {
        self.next_time.filter(|_| self.is_awaited)
    }
}

/// The rest after a work that took `taken`; `None` after a short one.
fn rest_after(taken: Duration) -> Option<Duration> {
    (taken > SHORT_WORK).then(|| taken.saturating_mul(REST_FACTOR))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORK: Duration = Duration::from_millis(3);

    fn after_one_work(started: Instant) -> Pacing {
        let mut pacing = Pacing::default();
        pacing.note_done(started, started + WORK);
        pacing
    }

    #[test]
    fn passing_the_first_time_is_always_due() {
        assert!(Pacing::default().is_due(Instant::now()));
    }

    #[test]
    fn breaking_a_long_work_is_not_due_before_its_rest_is_over() {
        let started = Instant::now();
        let pacing = after_one_work(started);

        assert!(!pacing.is_due(started + WORK));
        assert!(!pacing.is_due(started + WORK + 19 * WORK));
    }

    /// Nobody waits for the work: it rests as asked however short it was, and longer when it was long.
    #[test]
    fn derived_an_unhurried_work_rests_for_the_longer_of_the_two_times() {
        const LEAST_REST: Duration = Duration::from_millis(50);
        let started = Instant::now();
        for (taken, rest) in [
            (SHORT_WORK, LEAST_REST),
            (WORK, 20 * WORK),
            (WORK / 3, LEAST_REST),
        ] {
            let ended = started + taken;
            let mut pacing = Pacing::default();
            pacing.note_done_unhurried(started, ended, LEAST_REST);

            assert!(!pacing.is_due(ended + rest - Duration::from_micros(1)));
            assert!(pacing.is_due(ended + rest));
        }
    }

    #[test]
    fn neutral_a_short_work_is_due_again_at_once() {
        let started = Instant::now();
        let ended = started + SHORT_WORK;
        let mut pacing = Pacing::default();

        pacing.note_done(started, ended);

        assert!(pacing.is_due(ended));
    }

    /// A small work after a long one: the rest of the long one is over with it.
    #[test]
    fn neutral_a_small_work_is_due_again_at_once_whatever_it_lasted() {
        let started = Instant::now();
        let mut pacing = after_one_work(started);

        pacing.note_small_done();

        assert!(pacing.is_due(started + WORK));
        assert_eq!(pacing.awaited_at(), None);
    }

    #[test]
    fn inverse_a_work_is_due_once_its_rest_is_over() {
        let started = Instant::now();

        assert!(after_one_work(started).is_due(started + WORK + 20 * WORK));
    }

    /// The loop is woken for a work it put off, once: when its turn comes there may be nothing left
    /// to do, and a loop woken again and again would never sleep.
    #[test]
    fn derived_a_work_put_off_is_awaited_until_its_turn() {
        let started = Instant::now();
        let due_at = started + WORK + 20 * WORK;
        let mut pacing = after_one_work(started);
        assert_eq!(pacing.awaited_at(), None);

        assert!(!pacing.take_turn(started + WORK));
        assert_eq!(pacing.awaited_at(), Some(due_at));

        assert!(pacing.take_turn(due_at));
        assert_eq!(pacing.awaited_at(), None);
    }

    #[test]
    fn derived_a_long_work_takes_a_twentieth_of_the_time_at_most() {
        assert_eq!(rest_after(WORK), Some(Duration::from_millis(60)));
    }
}
