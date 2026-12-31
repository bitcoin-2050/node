//! The lines of the tip log that wait to be written together. Each write is a call to the system: a thousand small blocks that come
//! in a row would cost a thousand of them, longer than their validation.

use std::time::Duration;

use super::{FollowError, Follower};
use crate::clock::Instant;
use crate::state::UtxoState;
use crate::storage_sink::StorageSink;

/// The most lines that wait.
const MOST_LINES_WAITING: usize = 100;
/// How long a line waits at most.
const LONGEST_WAIT: Duration = Duration::from_secs(1);

/// Whether other blocks are on their way: their lines are written with those that wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlocksToCome {
    Some,
    None,
}

/// The lines not written yet, in order.
#[derive(Debug, Default)]
pub(super) struct TipLogLines {
    lines: String,
    count: usize,
    /// Since when the first of them waits.
    waiting_since: Option<Instant>,
}

impl TipLogLines {
    /// `line`, its end included, is written after those that wait.
    pub(super) fn note(&mut self, line: &str, now: Instant) {
        self.lines.push_str(line);
        self.count = self.count.saturating_add(1);
        self.waiting_since.get_or_insert(now);
    }

    /// The lines to write at `now`: all of them, once no block is to come, or when they are many or have waited for long.
    fn take_due(&mut self, blocks_to_come: BlocksToCome, now: Instant) -> Option<String> {
        let waiting_since = self.waiting_since?;
        let has_waited_for_long = now.saturating_duration_since(waiting_since) >= LONGEST_WAIT;
        let may_wait = blocks_to_come == BlocksToCome::Some
            && self.count < MOST_LINES_WAITING
            && !has_waited_for_long;
        if may_wait {
            return None;
        }
        Some(std::mem::take(self).lines)
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Writes the lines of the tip log that are due.
    pub(super) fn write_tip_log_lines(
        &mut self,
        blocks_to_come: BlocksToCome,
    ) -> Result<(), FollowError> {
        let Some(lines) = self.tip_log_lines.take_due(blocks_to_come, Instant::now()) else {
            return Ok(());
        };
        let storage = self.session.storage.as_mut();
        let storage = storage.ok_or(FollowError::NoStorage)?;
        let mut sink = StorageSink::new(Some(storage)).map_err(FollowError::Sink)?;
        sink.append_tip_lines(&lines).map_err(FollowError::Sink)
    }

    /// Whether the node has asked for blocks that have not come.
    pub(super) fn blocks_to_come(&self) -> BlocksToCome {
        if self.in_flight.is_empty() {
            BlocksToCome::None
        } else {
            BlocksToCome::Some
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{BlocksToCome, LONGEST_WAIT, MOST_LINES_WAITING, TipLogLines};
    use crate::clock::Instant;

    #[test]
    fn passing_the_lines_of_a_row_of_blocks_are_written_together() {
        let now = Instant::now();
        let mut lines = TipLogLines::default();
        lines.note("one\n", now);
        assert_eq!(lines.take_due(BlocksToCome::Some, now), None);
        lines.note("two\n", now);

        let due = lines.take_due(BlocksToCome::None, now);

        assert_eq!(due.as_deref(), Some("one\ntwo\n"));
    }

    #[test]
    fn breaking_no_line_waits_past_its_time() {
        let now = Instant::now();
        let mut lines = TipLogLines::default();
        lines.note("one\n", now);
        lines.note("two\n", now + LONGEST_WAIT / 2);
        let almost = now + LONGEST_WAIT.saturating_sub(Duration::from_millis(1));

        assert_eq!(lines.take_due(BlocksToCome::Some, almost), None);

        let due = lines.take_due(BlocksToCome::Some, now + LONGEST_WAIT);
        assert_eq!(due.as_deref(), Some("one\ntwo\n"));
    }

    #[test]
    fn neutral_the_line_of_a_block_alone_is_written_at_once() {
        let now = Instant::now();
        let mut lines = TipLogLines::default();
        lines.note("one\n", now);

        assert_eq!(
            lines.take_due(BlocksToCome::None, now).as_deref(),
            Some("one\n")
        );
    }

    #[test]
    fn inverse_lines_written_are_not_written_again() {
        let now = Instant::now();
        let mut lines = TipLogLines::default();
        lines.note("one\n", now);
        lines.take_due(BlocksToCome::None, now);

        assert_eq!(lines.take_due(BlocksToCome::None, now), None);
        lines.note("two\n", now + LONGEST_WAIT);
        assert_eq!(lines.take_due(BlocksToCome::Some, now + LONGEST_WAIT), None);
    }

    #[test]
    fn derived_so_many_lines_wait_and_no_more() {
        let now = Instant::now();
        let mut lines = TipLogLines::default();
        for _ in 1..MOST_LINES_WAITING {
            lines.note("line\n", now);
        }
        assert_eq!(lines.take_due(BlocksToCome::Some, now), None);
        lines.note("line\n", now);

        let due = lines.take_due(BlocksToCome::Some, now).unwrap();

        assert_eq!(due.lines().count(), MOST_LINES_WAITING);
    }
}
