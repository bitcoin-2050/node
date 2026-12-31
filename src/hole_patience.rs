//! How long a chainstate waits for the one block that holds all its others back, before that block
//! is asked of a second peer too.

use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use crate::block_scheduler::{
    STALLING_TIMEOUT_DEFAULT, STALLING_TIMEOUT_MAX, relaxed_stalling_timeout,
};
use crate::clock::Instant;
use crate::peer_pool::PeerId;

/// The peers a block is asked of at once, at most: the count for a compact block.
pub(crate) const MOST_PEERS_ASKED_FOR_A_BLOCK: usize = 3;

/// The weight of the last block delivered in the mean time blocks take to come, as a divisor: the
/// mean over about the last sixteen blocks.
const DELIVERY_TIME_WEIGHT_DIVISOR: u32 = 16;

/// How many times the usual time a block may take before it counts as held back by its peer: on a
/// line where each block takes a minute, one asked a minute ago is on its way.
const LATE_AFTER_USUAL_TIMES: u32 = 3;

/// The time blocks usually take to come: the mean of the last ones.
#[derive(Debug, Default)]
pub(crate) struct UsualDeliveryTime {
    /// `None` before the first block.
    mean: Option<Duration>,
}

impl UsualDeliveryTime {
    /// Takes the time a block took to come into the mean.
    pub(crate) fn note(&mut self, delivery_time: Duration) {
        let mean = match self.mean {
            None => delivery_time,
            Some(mean) => {
                let kept = mean.saturating_sub(mean / DELIVERY_TIME_WEIGHT_DIVISOR);
                kept.saturating_add(delivery_time / DELIVERY_TIME_WEIGHT_DIVISOR)
            }
        };
        self.mean = Some(mean);
    }

    /// How long after it was asked a block is later than blocks usually are; `None` before the
    /// first one came, when nothing says how fast the line is.
    pub(crate) fn late_after(&self) -> Option<Duration> {
        Some(self.mean?.saturating_mul(LATE_AFTER_USUAL_TIMES))
    }

    /// Whether a block asked `waited` ago is later than blocks usually are.
    pub(crate) fn is_exceeded_by(&self, waited: Duration) -> bool {
        self.late_after()
            .is_some_and(|late_after| waited > late_after)
    }
}

/// A block asked of a peer, which holds the others back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockingRequest {
    pub(crate) block_hash: BlockHash,
    pub(crate) peer: PeerId,
}

/// The wait for the block that holds the others back.
#[derive(Debug)]
pub(crate) struct HolePatience {
    /// The request waited for, and since when it holds the others back.
    waited_for: Option<(BlockingRequest, Instant)>,
    timeout: Duration,
}

impl Default for HolePatience {
    fn default() -> HolePatience {
        HolePatience {
            waited_for: None,
            timeout: STALLING_TIMEOUT_DEFAULT,
        }
    }
}

impl HolePatience {
    /// Notes what holds the others back at `now`, if anything does; whether it has for longer than
    /// the wait, `shortest_wait` at least, which then doubles for the next one.
    pub(crate) fn runs_out(
        &mut self,
        blocking: Option<BlockingRequest>,
        shortest_wait: Duration,
        now: Instant,
    ) -> bool {
        let Some(blocking) = blocking else {
            self.waited_for = None;
            return false;
        };
        let since = match self.waited_for {
            Some((waited_for, since)) if waited_for == blocking => since,
            Some(_) | None => now,
        };
        self.waited_for = Some((blocking, since));
        if now.saturating_duration_since(since) <= self.timeout.max(shortest_wait) {
            return false;
        }
        self.waited_for = None;
        self.timeout = self.timeout.saturating_mul(2).min(STALLING_TIMEOUT_MAX);
        true
    }

    /// How long `blocking` has held the others back at `now`, as far as was noted.
    pub(crate) fn waited(&self, blocking: BlockingRequest, now: Instant) -> Duration {
        match self.waited_for {
            Some((waited_for, since)) if waited_for == blocking => {
                now.saturating_duration_since(since)
            }
            Some(_) | None => Duration::ZERO,
        }
    }

    /// A block was taken in its turn: the wait shortens.
    pub(crate) fn note_block_taken(&mut self) {
        self.timeout = relaxed_stalling_timeout(self.timeout);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{BlockingRequest, HolePatience, UsualDeliveryTime};
    use crate::clock::Instant;
    use crate::peer_pool::PeerId;

    fn request(number: u8) -> BlockingRequest {
        BlockingRequest {
            block_hash: BlockHash::from_hash(Hash256::from_bytes([number; 32])),
            peer: PeerId::for_tests(u64::from(number)),
        }
    }

    /// No wait but the patience's own.
    const NO_SHORTEST_WAIT: Duration = Duration::ZERO;

    const fn seconds(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    #[test]
    fn passing_a_block_that_holds_the_others_back_past_two_seconds_runs_the_wait_out() {
        let mut patience = HolePatience::default();
        let start = Instant::now();

        assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, start));
        assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, start + seconds(2)));
        assert!(patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, start + seconds(3)));
    }

    /// Another block, or the same one from another peer, has its own wait.
    #[test]
    fn breaking_another_request_never_inherits_the_wait_of_the_one_before() {
        let mut patience = HolePatience::default();
        let start = Instant::now();
        let same_block_elsewhere = BlockingRequest {
            peer: PeerId::for_tests(9),
            ..request(1)
        };

        assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, start));
        assert!(!patience.runs_out(
            Some(same_block_elsewhere),
            NO_SHORTEST_WAIT,
            start + seconds(3)
        ));
        assert!(!patience.runs_out(Some(request(2)), NO_SHORTEST_WAIT, start + seconds(6)));
    }

    /// Where blocks take a minute each, one is waited for that long at least.
    #[test]
    fn neutral_a_slow_line_is_waited_for_as_long_as_its_blocks_take() {
        let mut usual = UsualDeliveryTime::default();
        assert_eq!(usual.late_after(), None);
        usual.note(seconds(60));
        let late_after = usual.late_after().unwrap();
        let mut patience = HolePatience::default();
        let start = Instant::now();

        assert!(!patience.runs_out(Some(request(1)), late_after, start));
        assert!(!patience.runs_out(Some(request(1)), late_after, start + seconds(180)));
        assert!(patience.runs_out(Some(request(1)), late_after, start + seconds(181)));
        assert!(!usual.is_exceeded_by(seconds(180)));
        assert!(usual.is_exceeded_by(seconds(181)));
    }

    #[test]
    fn neutral_nothing_held_back_never_runs_out_and_forgets_the_wait() {
        let mut patience = HolePatience::default();
        let start = Instant::now();

        assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, start));
        assert!(!patience.runs_out(None, NO_SHORTEST_WAIT, start + seconds(3)));
        assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, start + seconds(6)));
    }

    /// Doubled at each wait that runs out, never past 64 seconds; back to two as blocks are taken.
    #[test]
    fn inverse_the_wait_doubles_when_it_runs_out_and_shortens_as_blocks_are_taken() {
        let mut patience = HolePatience::default();
        let mut now = Instant::now();
        for expected_seconds in [2, 4, 8, 16, 32, 64, 64] {
            assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, now));
            now += seconds(expected_seconds);
            assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, now));
            now += seconds(1);
            assert!(
                patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, now),
                "{expected_seconds} s"
            );
        }

        for _ in 0..40 {
            patience.note_block_taken();
        }

        assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, now));
        assert!(patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, now + seconds(3)));
    }

    /// The time told is that of the request waited for, and no other's.
    #[test]
    fn neutral_the_time_waited_is_read_without_a_change() {
        let mut patience = HolePatience::default();
        let start = Instant::now();
        assert_eq!(patience.waited(request(1), start), Duration::ZERO);
        assert!(!patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, start));

        assert_eq!(patience.waited(request(1), start + seconds(3)), seconds(3));
        assert_eq!(
            patience.waited(request(2), start + seconds(3)),
            Duration::ZERO
        );

        assert!(patience.runs_out(Some(request(1)), NO_SHORTEST_WAIT, start + seconds(3)));
    }

    /// The wait is that of the active chainstate's window.
    #[test]
    fn derived_the_first_wait_is_the_stalling_timeout() {
        let patience = HolePatience::default();

        assert_eq!(
            patience.timeout,
            crate::block_scheduler::STALLING_TIMEOUT_DEFAULT
        );
        assert_eq!(patience.timeout, seconds(2));
    }
}
