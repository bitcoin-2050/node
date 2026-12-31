//! How many calls wait for an old block at once: each one holds a thread that answers everybody else.

use std::sync::{Mutex, MutexGuard, PoisonError};

/// The part of the answering threads that may wait for old blocks.
const WAITING_SHARE_DIVISOR: usize = 2;

/// The calls that wait, and the most there may be.
#[derive(Debug)]
pub struct WaitingCalls {
    most: usize,
    waiting: Mutex<usize>,
}

/// A place among the calls that wait, given back when this goes.
#[derive(Debug)]
pub struct WaitingCall<'calls> {
    calls: &'calls WaitingCalls,
}

impl Drop for WaitingCall<'_> {
    fn drop(&mut self) {
        let mut waiting = self.calls.lock();
        *waiting = waiting.saturating_sub(1);
    }
}

impl WaitingCalls {
    /// As many as half of `answering_threads`, and one at least: the others go on answering.
    #[must_use]
    pub fn among(answering_threads: usize) -> WaitingCalls {
        WaitingCalls {
            most: (answering_threads / WAITING_SHARE_DIVISOR).max(1),
            waiting: Mutex::new(0),
        }
    }

    /// A place, or `None` when enough calls wait already.
    #[must_use]
    pub fn enter(&self) -> Option<WaitingCall<'_>> {
        let mut waiting = self.lock();
        if *waiting >= self.most {
            return None;
        }
        *waiting = waiting.saturating_add(1);
        drop(waiting);
        Some(WaitingCall { calls: self })
    }

    fn lock(&self) -> MutexGuard<'_, usize> {
        // A number is written whole.
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is the test failure")]
mod tests {
    use super::*;

    #[test]
    fn passing_half_of_the_threads_may_wait() {
        let calls = WaitingCalls::among(4);
        let _first = calls.enter().unwrap();
        let _second = calls.enter().unwrap();
        assert!(calls.enter().is_none());
    }

    #[test]
    fn inverse_a_place_given_back_is_taken_again() {
        let calls = WaitingCalls::among(3);
        for _ in 0..5 {
            let place = calls.enter().unwrap();
            assert!(calls.enter().is_none());
            drop(place);
        }
    }

    /// With one thread, a call that waits holds them all: it still may, or no old block would come.
    #[test]
    fn neutral_with_a_single_thread_one_call_may_wait() {
        for threads in [0, 1] {
            let calls = WaitingCalls::among(threads);
            assert!(calls.enter().is_some());
        }
    }
}
