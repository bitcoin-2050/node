//! How long the index worked, by kind of work: what it costs whoever connects the blocks, and what it
//! does beside.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::clock::Instant;

/// One kind of work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Work {
    /// The rows of the blocks taken and handed over, on the thread that stores the blocks, the waits
    /// included: the only one the blocks wait for.
    Taking,
    /// The files written.
    Writing,
    /// The files put together.
    Merging,
}

/// How long the index worked since the start, by kind of work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkSoFar {
    /// Taking the blocks, on the thread that stores them, the waits included.
    pub taking: Duration,
    /// Writing its files.
    pub writing: Duration,
    /// Putting them together.
    pub merging: Duration,
}

/// The time each kind of work took since the start.
#[derive(Debug, Default)]
pub(super) struct WorkTimes {
    taking: WorkClock,
    writing: WorkClock,
    merging: WorkClock,
}

/// A time that several threads add to.
#[derive(Debug, Default)]
struct WorkClock {
    nanos: AtomicU64,
}

impl WorkTimes {
    fn clock_of(&self, work: Work) -> &WorkClock {
        match work {
            Work::Taking => &self.taking,
            Work::Writing => &self.writing,
            Work::Merging => &self.merging,
        }
    }

    /// Adds the time since `started` to `work`.
    pub(super) fn add_since(&self, work: Work, started: Instant) {
        let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.clock_of(work)
            .nanos
            .fetch_add(nanos, Ordering::Relaxed);
    }

    /// The time each took so far.
    pub(super) fn so_far(&self) -> WorkSoFar {
        let time_of = |clock: &WorkClock| Duration::from_nanos(clock.nanos.load(Ordering::Relaxed));
        WorkSoFar {
            taking: time_of(&self.taking),
            writing: time_of(&self.writing),
            merging: time_of(&self.merging),
        }
    }
}
