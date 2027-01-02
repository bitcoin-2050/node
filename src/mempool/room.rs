//! The room that those who read the mempool leave to the node's loop, the only one that changes it.
//!
//! The loop also takes the blocks, so it never waits for a template, which takes long to make on a full mempool: what it
//! has to change is put off, and goes through as soon as the template is made. Templates made without a break would put it
//! off for ever: past [`ROOM_ASKED_AFTER`], the next one lets the loop through before it starts.
//!
//! When the loop does wait, for the commands, the lock alone would not let it through: it is free for an instant at the end of a
//! reading, and a command that starts another at once takes it before the loop is awake, for as long as commands follow one
//! another. So nobody starts to read while the loop waits.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use crate::services::requests::{LocalRequest, LocalRequests};

/// How long changes are put off before the next template lets them through: several times what a template takes.
pub const ROOM_ASKED_AFTER: Duration = Duration::from_millis(200);
/// How long changes are put off before the loop waits for the other readers, the commands: never while a template is made.
pub const READERS_AWAITED_AFTER: Duration = Duration::from_secs(1);
/// What a template waits at most for the loop to go through: only a loop that has stopped takes so long.
const ROOM_LEFT_AT_MOST: Duration = Duration::from_secs(1);

/// Who is reading, and what waits for them.
#[derive(Debug, Default)]
pub(super) struct Room {
    /// Whether the loop has changes put off: whoever ends reading wakes it.
    has_changes_put_off: AtomicBool,
    templates_being_made: AtomicUsize,
    /// Whether the next template lets the loop through first.
    is_asked: Mutex<bool>,
    is_given: Condvar,
    /// Whether the loop waits for those who read to be done: nobody else starts meanwhile.
    is_entry_closed: Mutex<bool>,
    entry_opened: Condvar,
    /// The way to the loop, once it is known.
    loop_waker: OnceLock<LocalRequests>,
}

impl Room {
    pub(super) fn wake_through(&self, loop_waker: LocalRequests) {
        // The loop of a mempool never changes: the first way to it is the one.
        self.loop_waker.set(loop_waker).ok();
    }

    /// The loop puts changes off, or has none left.
    pub(super) fn note_changes_put_off(&self, are_put_off: bool) {
        self.has_changes_put_off
            .store(are_put_off, Ordering::Release);
        // With the fence of `ReadingInRoom`: either the loop finds the mempool free, or whoever frees it sees that it waits.
        fence(Ordering::SeqCst);
    }

    pub(super) fn ask(&self) {
        *self.lock_is_asked() = true;
    }

    /// The loop is through, or is about to wait for a template itself: nobody waits for it any more.
    pub(super) fn withdraw(&self) {
        *self.lock_is_asked() = false;
        self.is_given.notify_all();
    }

    fn lock_is_asked(&self) -> MutexGuard<'_, bool> {
        self.is_asked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Nobody starts to read from now on, until what is returned is dropped: the loop waits for those who read already, and for
    /// no other.
    pub(super) fn close_the_entry(&self) -> ClosedEntry<'_> {
        *self.lock_is_entry_closed() = true;
        ClosedEntry(self)
    }

    /// Before reading: waits for as long as the loop waits for its turn. Whoever reads already must not come here again, or the
    /// two would wait for each other.
    pub(super) fn wait_at_the_entry(&self) {
        let is_closed = self.lock_is_entry_closed();
        let opened = self
            .entry_opened
            .wait_while(is_closed, |is_closed| *is_closed);
        drop(opened);
    }

    /// Whether the loop waits for its turn.
    #[cfg(test)]
    pub(super) fn is_entry_closed(&self) -> bool {
        *self.lock_is_entry_closed()
    }

    fn lock_is_entry_closed(&self) -> MutexGuard<'_, bool> {
        self.is_entry_closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn is_a_template_being_made(&self) -> bool {
        self.templates_being_made.load(Ordering::Acquire) > 0
    }

    /// Before a template that somebody asked for reads the mempool: lets the loop through when it asked for it. The ones made
    /// ahead do not come here: the loop itself starts them, and wants them beside what it does.
    pub(super) fn let_the_loop_through(&self) {
        let is_asked = self.lock_is_asked();
        let waited = self
            .is_given
            .wait_timeout_while(is_asked, ROOM_LEFT_AT_MOST, |is_asked| *is_asked);
        drop(waited);
    }

    pub(super) fn start_a_template(&self) -> TemplateInRoom<'_> {
        self.templates_being_made.fetch_add(1, Ordering::AcqRel);
        TemplateInRoom(self)
    }
}

/// The entry closed to those who would start to read, until this is dropped.
#[derive(Debug)]
pub(super) struct ClosedEntry<'mempool>(&'mempool Room);

impl Drop for ClosedEntry<'_> {
    fn drop(&mut self) {
        *self.0.lock_is_entry_closed() = false;
        self.0.entry_opened.notify_all();
    }
}

/// A reading that ends once this is dropped: the loop is woken if something waits for it.
#[derive(Debug)]
pub(super) struct ReadingInRoom<'mempool>(pub(super) &'mempool Room);

impl Drop for ReadingInRoom<'_> {
    fn drop(&mut self) {
        fence(Ordering::SeqCst);
        if !self.0.has_changes_put_off.load(Ordering::Acquire) {
            return;
        }
        if let Some(loop_waker) = self.0.loop_waker.get() {
            // A loop that has stopped needs no waking.
            loop_waker.send(LocalRequest::MempoolRequestWaiting).ok();
        }
    }
}

/// A template being made, until this is dropped.
#[derive(Debug)]
pub(super) struct TemplateInRoom<'mempool>(&'mempool Room);

impl Drop for TemplateInRoom<'_> {
    fn drop(&mut self) {
        self.0.templates_being_made.fetch_sub(1, Ordering::AcqRel);
        drop(ReadingInRoom(self.0));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;

    use super::*;

    /// What a thread waits when nobody lets it through.
    const SHORT_WAIT: Duration = Duration::from_millis(50);
    /// Far more than a thread let through needs to say so.
    const LONG_WAIT: Duration = Duration::from_mins(1);

    /// A thread that goes through `wait`, and tells when it could.
    fn waiting_beside(room: &Arc<Room>, wait: fn(&Room)) -> mpsc::Receiver<()> {
        let (started, has_started) = mpsc::channel();
        let room = Arc::clone(room);
        thread::spawn(move || {
            wait(&room);
            started.send(())
        });
        has_started
    }

    /// A thread that starts a template, and tells when it could.
    fn template_beside(room: &Arc<Room>) -> mpsc::Receiver<()> {
        waiting_beside(room, Room::let_the_loop_through)
    }

    #[test]
    fn breaking_whoever_would_read_waits_while_the_loop_does() {
        let room = Arc::new(Room::default());
        let closed = room.close_the_entry();
        let has_started = waiting_beside(&room, Room::wait_at_the_entry);
        assert_eq!(
            has_started.recv_timeout(SHORT_WAIT),
            Err(RecvTimeoutError::Timeout)
        );
        drop(closed);
        assert_eq!(has_started.recv_timeout(LONG_WAIT), Ok(()));
    }

    /// The loop goes through many times: the entry is as open after the last as before the first.
    #[test]
    fn inverse_an_entry_opened_again_holds_nobody() {
        let room = Room::default();
        room.wait_at_the_entry();
        for _ in 0..3 {
            drop(room.close_the_entry());
            room.wait_at_the_entry();
        }
    }

    #[test]
    fn passing_a_template_starts_at_once_when_nothing_is_asked() {
        let room = Room::default();
        assert!(!room.is_a_template_being_made());
        let template = room.start_a_template();
        assert!(room.is_a_template_being_made());
        drop(template);
        assert!(!room.is_a_template_being_made());
    }

    #[test]
    fn breaking_a_template_waits_for_the_loop_that_asked_for_room() {
        let room = Arc::new(Room::default());
        room.ask();
        let has_started = template_beside(&room);
        assert_eq!(
            has_started.recv_timeout(SHORT_WAIT),
            Err(RecvTimeoutError::Timeout)
        );
        room.withdraw();
        assert_eq!(has_started.recv_timeout(ROOM_LEFT_AT_MOST), Ok(()));
    }

    /// The loop may have stopped after it asked: a template is made all the same.
    #[test]
    fn derived_a_loop_that_never_comes_does_not_hold_a_template_for_ever() {
        let room = Arc::new(Room::default());
        room.ask();
        let has_started = template_beside(&room);
        assert_eq!(has_started.recv_timeout(ROOM_LEFT_AT_MOST * 10), Ok(()));
    }

    /// Room asked for and withdrawn before anybody came changes nothing.
    #[test]
    fn neutral_a_room_withdrawn_holds_nobody() {
        let room = Room::default();
        room.ask();
        room.withdraw();
        room.let_the_loop_through();
    }

    /// Two templates at once: the last to end leaves the room.
    #[test]
    fn inverse_as_many_ends_as_starts_leave_no_template() {
        let room = Room::default();
        let first = room.start_a_template();
        let second = room.start_a_template();
        drop(first);
        assert!(room.is_a_template_being_made());
        drop(second);
        assert!(!room.is_a_template_being_made());
    }
}
