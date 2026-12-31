//! The messages that wait for one subscriber: as many as its high-water mark says, and no memory held for those that do not come.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvError, Sender};

/// The high-water mark of a subscriber that loses nothing, however late it is.
pub(super) const NO_MARK: usize = 0;

/// Why a message is not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotQueued {
    /// As many wait as may.
    Full,
    /// Nobody writes them any more.
    Gone,
}

/// The publisher's end.
#[derive(Debug)]
pub(super) struct QueueEntry<Message> {
    messages: Sender<Message>,
    waiting: Arc<AtomicUsize>,
    high_water_mark: usize,
}

/// The end of the thread that writes to the subscriber.
#[derive(Debug)]
pub(super) struct QueueExit<Message> {
    messages: Receiver<Message>,
    waiting: Arc<AtomicUsize>,
}

/// A queue where up to `high_water_mark` messages wait, or any number for [`NO_MARK`].
pub(super) fn message_queue<Message>(
    high_water_mark: usize,
) -> (QueueEntry<Message>, QueueExit<Message>) {
    // Not the bounded channel of the standard library: it takes at once the memory of all that may wait, and the mark of an
    // operator who wants to lose nothing is in millions, for each subscriber.
    let (entry, exit) = mpsc::channel();
    let waiting = Arc::new(AtomicUsize::new(0));
    let entry = QueueEntry {
        messages: entry,
        waiting: Arc::clone(&waiting),
        high_water_mark,
    };
    let exit = QueueExit {
        messages: exit,
        waiting,
    };
    (entry, exit)
}

impl<Message> QueueEntry<Message> {
    /// Queues `message`, or says at once why it is lost. One thread at a time.
    pub(super) fn try_send(&self, message: Message) -> Result<(), NotQueued> {
        let is_marked = self.high_water_mark != NO_MARK;
        if is_marked && self.waiting.load(Ordering::Acquire) >= self.high_water_mark {
            return Err(NotQueued::Full);
        }
        // Counted before it is there: whoever takes it takes it off the count.
        self.waiting.fetch_add(1, Ordering::AcqRel);
        self.messages
            .send(message)
            .map_err(|_unsent| NotQueued::Gone)
    }
}

impl<Message> QueueExit<Message> {
    /// The next message, waited for; an error once the publisher's end is dropped and nothing waits.
    pub(super) fn recv(&self) -> Result<Message, RecvError> {
        let message = self.messages.recv()?;
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Far more than any memory holds, were it taken at once.
    const HIGHEST_MARK: usize = i32::MAX as usize;

    #[test]
    fn passing_messages_leave_in_the_order_they_came() {
        let (entry, exit) = message_queue(3);

        for message in 1..=3 {
            entry.try_send(message).unwrap();
        }

        assert_eq!([exit.recv(), exit.recv(), exit.recv()], [1, 2, 3].map(Ok));
    }

    #[test]
    fn breaking_a_message_past_the_mark_is_lost_until_one_leaves() {
        let (entry, exit) = message_queue(2);
        entry.try_send("first").unwrap();
        entry.try_send("second").unwrap();

        assert_eq!(entry.try_send("lost"), Err(NotQueued::Full));

        assert_eq!(exit.recv(), Ok("first"));
        assert_eq!(entry.try_send("third"), Ok(()));
    }

    #[test]
    fn breaking_a_message_for_nobody_is_told() {
        let (entry, exit) = message_queue(2);
        drop(exit);

        assert_eq!(entry.try_send("late"), Err(NotQueued::Gone));
    }

    #[test]
    fn neutral_without_a_mark_nothing_is_lost() {
        let (entry, exit) = message_queue(NO_MARK);

        for message in 0..100_000 {
            assert_eq!(entry.try_send(message), Ok(()));
        }

        assert_eq!(exit.recv(), Ok(0));
    }

    #[test]
    fn inverse_what_waits_is_still_given_once_the_publisher_is_gone() {
        let (entry, exit) = message_queue(1);
        entry.try_send("last").unwrap();
        drop(entry);

        assert_eq!(exit.recv(), Ok("last"));
        assert_eq!(exit.recv(), Err(RecvError));
    }

    /// The highest mark that the option takes: the memory of so many places would end the program.
    #[test]
    fn derived_a_mark_takes_no_memory_by_itself() {
        let (entry, exit) = message_queue::<[u8; 64]>(HIGHEST_MARK);

        assert_eq!(entry.try_send([7; 64]), Ok(()));
        assert_eq!(exit.recv(), Ok([7; 64]));
    }
}
