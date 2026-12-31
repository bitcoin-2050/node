//! What a peer sent and the node's loop has not finished with.
//!
//! A peer that sends a block, then a `ping`, learns from the `pong` that the block was judged: other nodes do
//! their work in the order it comes, and tools count on it. Here a peer's own thread answers its pings, at once
//! as long as the loop owes the peer nothing; otherwise the `ping` takes its turn behind what came before it. During the
//! first synchronization the loop only hands the blocks on, to the threads that check them: the `pong` then says that
//! the block was taken, no more.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// How many events of one peer the loop was given and has not finished with, shared by the thread of the peer and the
/// pool.
#[derive(Debug, Clone, Default)]
pub struct EventsInHand(Arc<AtomicUsize>);

impl EventsInHand {
    /// One more is given to the loop.
    pub fn note_given(&self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    /// The loop, which alone takes from the count, is done with one. One that was never counted takes nothing away.
    pub fn note_done(&self) {
        if self.is_any() {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Whether the loop is not done with some.
    #[must_use]
    pub fn is_any(&self) -> bool {
        self.0.load(Ordering::Acquire) > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_an_event_is_in_hand_until_the_loop_is_done_with_it() {
        let in_hand = EventsInHand::default();
        in_hand.note_given();
        assert!(in_hand.is_any());
        in_hand.note_done();
        assert!(!in_hand.is_any());
    }

    #[test]
    fn breaking_an_event_never_counted_takes_nothing_from_the_next() {
        let in_hand = EventsInHand::default();
        in_hand.note_done();
        in_hand.note_given();
        assert!(in_hand.is_any());
    }

    #[test]
    fn neutral_a_peer_that_sent_nothing_has_nothing_in_hand() {
        assert!(!EventsInHand::default().is_any());
    }

    #[test]
    fn inverse_as_many_done_as_given_leave_nothing() {
        let in_hand = EventsInHand::default();
        for _ in 0..3 {
            in_hand.note_given();
        }
        in_hand.note_done();
        in_hand.note_done();
        assert!(in_hand.is_any());
        in_hand.note_done();
        assert!(!in_hand.is_any());
    }

    #[test]
    fn derived_the_thread_of_the_peer_sees_what_the_pool_counts() {
        let of_the_pool = EventsInHand::default();
        let of_the_thread = of_the_pool.clone();
        of_the_thread.note_given();
        assert!(of_the_pool.is_any());
        of_the_pool.note_done();
        assert!(!of_the_thread.is_any());
    }
}
