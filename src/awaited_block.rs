//! The block the validation waits for, when it waits: who owes it, and how far each is from giving
//! it.

use std::fmt;
use std::time::Duration;

use crate::clock::Instant;
use crate::peer_pool::PeerId;

/// How long the validation waits for a block before the node says so, and how often it says it
/// again.
const REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// Where the block the validation waits for is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AwaitedState {
    /// Asked of no peer yet, or late from those asked: the next peer with room is asked.
    ToBeAsked,
    /// Asked of a peer.
    Asked,
    /// Come, its check on receipt under way.
    UnderCheck,
}

impl fmt::Display for AwaitedState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            AwaitedState::ToBeAsked => "to be asked",
            AwaitedState::Asked => "asked",
            AwaitedState::UnderCheck => "under check",
        })
    }
}

/// A peer that owes the block the validation waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwingPeer {
    pub peer: PeerId,
    /// The blocks it owes before that one.
    pub blocks_before: usize,
    /// Since when it has given no block.
    pub silent_for: Duration,
}

/// The block the validation waits for ([`crate::block_scheduler::BlockScheduler::awaited_block`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwaitedBlock {
    /// Its position in the download.
    pub position: usize,
    /// Where it is.
    pub state: AwaitedState,
    /// The peers that owe it.
    pub owed_by: Vec<OwingPeer>,
    /// How many peers of the download do not owe it.
    pub other_peer_count: usize,
    /// How many of those owe no block at all.
    pub idle_peer_count: usize,
}

impl fmt::Display for AwaitedBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.state)?;
        for owing in &self.owed_by {
            write!(
                formatter,
                ", owed by peer={} after {} more, silent for {:.1} s",
                owing.peer.number(),
                owing.blocks_before,
                owing.silent_for.as_secs_f64()
            )?;
        }
        write!(
            formatter,
            "; {} other peers, {} of them idle",
            self.other_peer_count, self.idle_peer_count
        )
    }
}

/// How long the validation has waited for its next block.
#[derive(Debug, Default)]
pub(crate) struct ValidationWait {
    /// The position waited for, since when, and when the node last said so.
    waited_for: Option<(usize, Instant, Instant)>,
}

impl ValidationWait {
    /// Notes that the validation waits at `now` for the block at `position`; how long it has, when
    /// it is time to say so.
    pub(crate) fn note(&mut self, position: usize, now: Instant) -> Option<Duration> {
        let (since, last_said) = match self.waited_for {
            Some((waited_for, since, last_said)) if waited_for == position => (since, last_said),
            Some(_) | None => (now, now),
        };
        let is_due = now.saturating_duration_since(last_said) >= REPORT_INTERVAL;
        let last_said = if is_due { now } else { last_said };
        self.waited_for = Some((position, since, last_said));
        is_due.then(|| now.saturating_duration_since(since))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{AwaitedBlock, AwaitedState, OwingPeer, REPORT_INTERVAL, ValidationWait};
    use crate::clock::Instant;
    use crate::peer_pool::PeerId;

    #[test]
    fn passing_a_long_wait_is_said_every_five_seconds() {
        let mut wait = ValidationWait::default();
        let start = Instant::now();
        let mut said = Vec::new();

        for second in 0..12 {
            said.extend(wait.note(7, start + Duration::from_secs(second)));
        }

        assert_eq!(said, [REPORT_INTERVAL, 2 * REPORT_INTERVAL]);
    }

    #[test]
    fn breaking_another_block_never_inherits_the_wait_of_the_one_before() {
        let mut wait = ValidationWait::default();
        let start = Instant::now();
        wait.note(7, start);

        assert_eq!(wait.note(8, start + REPORT_INTERVAL), None);
        assert_eq!(
            wait.note(8, start + 2 * REPORT_INTERVAL),
            Some(REPORT_INTERVAL)
        );
    }

    #[test]
    fn neutral_a_short_wait_is_never_said() {
        let mut wait = ValidationWait::default();
        let start = Instant::now();

        for position in 0..100_u32 {
            let now = start + position * Duration::from_secs(4);
            let place = usize::try_from(position).unwrap();
            assert_eq!(wait.note(place, now), None);
        }
    }

    #[test]
    fn derived_the_line_names_who_owes_the_block_and_who_could_give_it() {
        let awaited = AwaitedBlock {
            position: 7,
            state: AwaitedState::Asked,
            owed_by: vec![OwingPeer {
                peer: PeerId::for_tests(3),
                blocks_before: 2,
                silent_for: Duration::from_millis(1_500),
            }],
            other_peer_count: 8,
            idle_peer_count: 6,
        };

        assert_eq!(
            awaited.to_string(),
            "asked, owed by peer=3 after 2 more, silent for 1.5 s; 8 other peers, 6 of them idle"
        );
    }

    /// The other way round: waiting again for the first block after another one starts anew.
    #[test]
    fn inverse_a_block_waited_for_again_starts_a_new_wait() {
        let mut wait = ValidationWait::default();
        let start = Instant::now();
        wait.note(7, start);
        wait.note(8, start + Duration::from_secs(1));

        assert_eq!(wait.note(7, start + REPORT_INTERVAL), None);
    }
}
