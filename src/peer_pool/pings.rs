//! The pings of one peer: sent by its own thread every two minutes, and by a command (`ping`) at any
//! time; each `pong` is timed.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bitcoin2050_p2p::message::{NetworkMessage, PingNonce};

use super::{PING_INTERVAL, PING_TIMEOUT, PeerPool};
use crate::clock::{Instant, Moment};
use crate::logging::LogCategory;
use crate::peer::{PeerError, PeerLink, UNREADABLE_PONG};

/// What a `pong` holds: its nonce.
const PONG_BYTES: usize = 8;

/// When the next `ping` is due, and the one awaiting its `pong`: shared by the thread of the peer and
/// the pool.
#[derive(Debug, Clone)]
pub(super) struct SharedPings(Arc<Mutex<PingState>>);

/// The same, held by one of them.
#[derive(Debug)]
pub(super) struct PingState {
    pub(super) next_at: Instant,
    pub(super) outstanding: Option<(PingNonce, Moment)>,
}

/// Why a `pong` answers no `ping` of ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WrongPong {
    /// None is awaited.
    Unsolicited,
    /// It is another than the one awaited, as when two pings cross.
    Mismatch { awaited: PingNonce },
    /// It says nothing of the ping it answers: none is awaited any more.
    Zero { awaited: PingNonce },
}

impl WrongPong {
    /// The line for the `pong` of `nonce` that the peer `peer_number` sent.
    fn text(self, nonce: PingNonce, peer_number: u64) -> String {
        let (problem, awaited) = match self {
            WrongPong::Unsolicited => ("Unsolicited pong without ping", PingNonce(0)),
            WrongPong::Mismatch { awaited } => ("Nonce mismatch", awaited),
            WrongPong::Zero { awaited } => ("Nonce zero", awaited),
        };
        format!(
            "pong peer={peer_number}: {problem}, {:x} expected, {:x} received, {PONG_BYTES} bytes",
            awaited.0, nonce.0
        )
    }
}

impl PingState {
    /// When the next `ping` leaves: none while one awaits its `pong`, or the wait of a peer that
    /// never answers would start again every two minutes.
    pub(super) fn due_at(&self, now: Instant) -> Instant {
        if self.outstanding.is_some() {
            return now + PING_TIMEOUT;
        }
        self.next_at
    }

    /// The round trip of the ping that the `pong` of `nonce` answers, or why it answers none.
    pub(super) fn judge_pong(&mut self, nonce: PingNonce) -> Result<Duration, WrongPong> {
        let Some((awaited, sent_at)) = self.outstanding else {
            return Err(WrongPong::Unsolicited);
        };
        if nonce == UNREADABLE_PONG {
            self.outstanding = None;
            return Err(WrongPong::Zero { awaited });
        }
        if awaited != nonce {
            return Err(WrongPong::Mismatch { awaited });
        }
        self.outstanding = None;
        Ok(sent_at.elapsed())
    }

    /// A `ping` that leaves at `now`: the one awaited until then, if any, is forgotten.
    fn start_one(&mut self, now: impl Into<Moment>) -> NetworkMessage {
        let now = now.into();
        // The nonce only pairs a `pong` with its `ping`: the clock's nanoseconds make it differ from
        // one ping to the next, which is all it needs.
        let nanoseconds = crate::clock::system_nanoseconds();
        let nonce = PingNonce(u64::try_from(nanoseconds % u128::from(u64::MAX)).unwrap_or(1));
        self.next_at = now.instant + PING_INTERVAL;
        self.outstanding = Some((nonce, now));
        NetworkMessage::Ping(nonce)
    }
}

impl SharedPings {
    /// Of a new peer: its first `ping` is due at once.
    pub(super) fn new() -> SharedPings {
        SharedPings(Arc::new(Mutex::new(PingState {
            next_at: Instant::now(),
            outstanding: None,
        })))
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, PingState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Takes the `pong` of `nonce` that came on `link`: its round trip, if it answers the ping awaited.
pub(super) fn take_pong(
    link: &PeerLink,
    pings: &SharedPings,
    nonce: PingNonce,
    peer_number: u64,
) -> Option<Duration> {
    let mut state = pings.lock();
    let judged = state.judge_pong(nonce);
    if state.outstanding.is_none() {
        link.traffic().note_ping_answered();
    }
    drop(state);
    judged
        .inspect_err(|wrong| {
            crate::log_debug!(LogCategory::Net, "{}", wrong.text(nonce, peer_number));
        })
        .ok()
}

/// Sends a `ping` once it is due, and notes it.
pub(super) fn send_ping_when_due(
    link: &mut PeerLink,
    pings: &SharedPings,
) -> Result<(), PeerError> {
    let now = Moment::now();
    let message = {
        let mut state = pings.lock();
        if now.instant < state.due_at(now.instant) {
            return Ok(());
        }
        state.start_one(now)
    };
    link.send(&message)?;
    link.traffic().note_ping_sent(now);
    Ok(())
}

impl PeerPool {
    /// Sends a `ping` to every peer now: `getpeerinfo` shows how long each takes to answer. It leaves
    /// behind the messages that wait already, so it measures them too.
    pub fn ping_every_peer(&mut self) {
        let now = Moment::now();
        for peer in self.all_connected_peers() {
            let Some(running) = self.peers.get(&peer) else {
                continue;
            };
            let message = running.pings.lock().start_one(now);
            running.traffic.note_ping_sent(now);
            // A peer that left meanwhile has nothing to answer.
            let _is_there = self.send(peer, message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AWAITED: PingNonce = PingNonce(0x2050);

    fn awaiting() -> PingState {
        PingState {
            next_at: Instant::now(),
            outstanding: Some((AWAITED, Moment::now())),
        }
    }

    #[test]
    fn breaking_each_pong_that_answers_nothing_says_why() {
        let awaited = AWAITED;
        let cases = [
            (
                PingNonce(1),
                WrongPong::Mismatch { awaited },
                "Nonce mismatch, 2050",
            ),
            (
                UNREADABLE_PONG,
                WrongPong::Zero { awaited },
                "Nonce zero, 2050",
            ),
        ];
        for (nonce, wrong, words) in cases {
            assert_eq!(awaiting().judge_pong(nonce), Err(wrong));
            let line = wrong.text(nonce, 3);
            assert!(line.starts_with("pong peer=3: "), "{line}");
            assert!(line.contains(words), "{line}");
        }
    }

    #[test]
    fn inverse_a_pong_that_nobody_awaits_is_told_as_such() {
        let mut quiet = awaiting();
        assert!(quiet.judge_pong(AWAITED).is_ok());

        let again = quiet.judge_pong(AWAITED);

        assert_eq!(again, Err(WrongPong::Unsolicited));
        assert_eq!(
            WrongPong::Unsolicited.text(PingNonce(0), 0),
            "pong peer=0: Unsolicited pong without ping, 0 expected, 0 received, 8 bytes"
        );
    }

    /// A wrong number may be the answer to the ping before; none at all is a fault of the peer's program.
    #[test]
    fn neutral_only_a_pong_of_nothing_ends_the_wait() {
        let awaited = AWAITED;
        let mut mismatched = awaiting();
        assert_eq!(
            mismatched.judge_pong(PingNonce(1)),
            Err(WrongPong::Mismatch { awaited })
        );
        assert!(mismatched.outstanding.is_some());

        let mut empty = awaiting();
        assert_eq!(
            empty.judge_pong(UNREADABLE_PONG),
            Err(WrongPong::Zero { awaited })
        );
        assert!(empty.outstanding.is_none());
    }
}
