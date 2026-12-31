//! A thread the system refuses to a connection costs that connection alone
//! ([`crate::connection_threads`]).

use std::io;
use std::time::Duration;

use super::{AddressReach, ConnectionError, PeerEvent, PeerId, PeerPool};
use crate::clock::Instant;
use crate::peer::PeerError;

/// How long the pool opens no connection after a refusal: a peer that leaves gives its threads
/// back, and the address book is not run through for nothing.
const PAUSE_AFTER_REFUSAL: Duration = Duration::from_secs(1);

impl PeerPool {
    /// `peer`, just registered, got no thread: its connection failed.
    pub(super) fn note_refused_thread(&mut self, peer: PeerId, refusal: &io::Error) {
        self.thread_refused_at = Some(Instant::now());
        let error = PeerError::NoThread {
            kind: refusal.kind(),
        };
        let event = PeerEvent::ConnectionFailed {
            peer,
            error: ConnectionError::Connect(error),
            reach: AddressReach::NotReached,
        };
        // The pool holds the receiving end itself: the send cannot fail.
        self.events_sender.send(event).ok();
    }

    /// Whether the system refused a thread less than [`PAUSE_AFTER_REFUSAL`] before `now`.
    pub(super) fn is_short_of_threads(&self, now: Instant) -> bool {
        self.thread_refused_at
            .is_some_and(|refused_at| now.duration_since(refused_at) < PAUSE_AFTER_REFUSAL)
    }
}
