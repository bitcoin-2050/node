//! From which time on somebody reads the blocks the node connects: a wallet reads those its keys may be paid in, an
//! index every one. A node that prunes writes, far from the tip, only the blocks that are wanted
//! ([`crate::blocks_to_store`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// How far under the time wanted a block is written already: the clocks of the miners, which the times of the blocks
/// follow, may differ by hours.
const TIME_MARGIN_SECONDS: i64 = 24 * 60 * 60;

/// What the readers of the chain want of its next blocks, shared by them and by the thread that stores the blocks.
#[derive(Debug, Clone, Default)]
pub struct BlocksWanted {
    shared: Arc<SharedWants>,
}

#[derive(Debug, Default)]
struct SharedWants {
    /// The earliest time asked for; `None` while nobody reads the blocks. Held by the thread that stores a batch until
    /// its blocks are published.
    from_time_seconds: Mutex<Option<i64>>,
    /// Whether a block of that time came: every one after it is wanted. Apart, so that nobody waits for a batch to read
    /// it.
    is_time_reached: AtomicBool,
}

impl BlocksWanted {
    /// Asks for every block to come whose time is `time_seconds` or later. Once this returns, the blocks stored so far
    /// are published, written or not, and those after them follow what was asked.
    pub fn want_from(&self, time_seconds: i64) {
        let mut from_time_seconds = self.lock();
        let is_earlier = from_time_seconds.is_none_or(|wanted| time_seconds < wanted);
        if is_earlier {
            *from_time_seconds = Some(time_seconds);
        }
    }

    /// Asks for every block to come.
    pub fn want_every_block(&self) {
        self.want_from(i64::MIN);
        self.shared.is_time_reached.store(true, Ordering::Release);
    }

    /// Whether the blocks have reached the time asked for: every one is written from there on.
    #[must_use]
    pub fn is_time_reached(&self) -> bool {
        self.shared.is_time_reached.load(Ordering::Acquire)
    }

    /// What is wanted now, held still until the blocks looked at are stored and published: whoever asks for more
    /// meanwhile waits, and never finds a block missing above the published tip.
    #[must_use]
    pub fn hold_still(&self) -> WantsHeldStill<'_> {
        WantsHeldStill {
            from_time_seconds: self.lock(),
            is_time_reached: &self.shared.is_time_reached,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<i64>> {
        // Each change is one assignment: a thread that panicked left it whole.
        self.shared
            .from_time_seconds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the readers want, which nobody changes while this lives.
#[derive(Debug)]
pub struct WantsHeldStill<'wanted> {
    from_time_seconds: MutexGuard<'wanted, Option<i64>>,
    is_time_reached: &'wanted AtomicBool,
}

impl WantsHeldStill<'_> {
    /// Whether somebody reads the next block, of time `block_time_seconds`. Given in the order of the chain: the first
    /// one wanted has every one after it wanted too, whatever its time.
    #[must_use]
    pub fn takes_block_of(&self, block_time_seconds: u32) -> bool {
        if self.is_time_reached.load(Ordering::Acquire) {
            return true;
        }
        let Some(wanted_seconds) = *self.from_time_seconds else {
            return false;
        };
        let first_time_seconds = wanted_seconds.saturating_sub(TIME_MARGIN_SECONDS);
        let is_reached = i64::from(block_time_seconds) >= first_time_seconds;
        if is_reached {
            self.is_time_reached.store(true, Ordering::Release);
        }
        is_reached
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::Duration;

    use super::{BlocksWanted, TIME_MARGIN_SECONDS};

    const BIRTH_SECONDS: i64 = 1_700_000_000;
    /// Longer than a thread takes to ask.
    const LONG_ENOUGH: Duration = Duration::from_millis(100);

    fn time_from_birth(seconds: i64) -> u32 {
        u32::try_from(BIRTH_SECONDS + seconds).unwrap()
    }

    #[test]
    fn passing_the_blocks_are_wanted_from_the_time_asked_for() {
        let wanted = BlocksWanted::default();
        wanted.want_from(BIRTH_SECONDS);
        let wants = wanted.hold_still();
        assert!(!wants.takes_block_of(time_from_birth(-TIME_MARGIN_SECONDS - 1)));
        assert!(wants.takes_block_of(time_from_birth(-TIME_MARGIN_SECONDS)));
        // The clock of the next miner is late.
        assert!(wants.takes_block_of(time_from_birth(-TIME_MARGIN_SECONDS - 7_200)));
        drop(wants);
        assert!(wanted.is_time_reached());
    }

    #[test]
    fn neutral_without_a_reader_no_block_is_wanted() {
        let wanted = BlocksWanted::default();
        assert!(!wanted.hold_still().takes_block_of(u32::MAX));
        assert!(!wanted.is_time_reached());
    }

    #[test]
    fn inverse_a_later_time_takes_nothing_from_an_earlier_one() {
        let wanted = BlocksWanted::default();
        wanted.want_from(BIRTH_SECONDS);
        wanted.want_from(BIRTH_SECONDS + 1_000_000);
        assert!(wanted.hold_still().takes_block_of(time_from_birth(0)));
    }

    #[test]
    fn derived_an_index_wants_every_block_from_the_first() {
        let wanted = BlocksWanted::default();
        wanted.want_every_block();
        assert!(wanted.is_time_reached());
        assert!(wanted.hold_still().takes_block_of(0));
    }

    /// Asked for in the middle of a batch, the change waits for its end.
    #[test]
    fn breaking_what_is_wanted_does_not_change_while_blocks_are_stored() {
        let wanted = BlocksWanted::default();
        let wants = wanted.hold_still();
        let (sender, asked) = mpsc::channel();
        let asking = {
            let wanted = wanted.clone();
            thread::spawn(move || {
                wanted.want_every_block();
                sender.send(()).unwrap();
            })
        };
        let while_held = asked.recv_timeout(LONG_ENOUGH);
        assert_eq!(while_held, Err(RecvTimeoutError::Timeout));
        assert!(!wants.takes_block_of(time_from_birth(0)));
        drop(wants);
        asking.join().unwrap();
        assert!(wanted.hold_still().takes_block_of(time_from_birth(0)));
    }
}
