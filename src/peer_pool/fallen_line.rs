//! The node's own line fell, then came back.
//!
//! While a line is down, the system of each peer tries again and again to give the node what it has for it, and doubles its wait each time:
//! once the line is back, the node hears nothing for as long again as it was cut, and learns no block meanwhile. A new connection carries at
//! once. So, when every peer that the node called falls silent together, one of them after the other is called as a feeler calls, every two seconds:
//! once one answers after two had not, the line is back, and those that still say nothing are left and called again, at the same addresses.
//!
//! A line that never fell answers the first call: the peers had nothing to say. Nobody is left, and the next silence is waited for longer.

use std::time::Duration;

use super::{AddressReach, CandidateOrder, ConnectionKind, PeerId, PeerPool};
use crate::clock::Instant;
use crate::misbehaviour::DropCause;
use crate::peer_endpoint::PeerEndpoint;

/// On the main network, ten peers together are never silent for so long: each tells of payments every few seconds.
const LEAST_SILENCE: Duration = Duration::from_secs(10);
/// A chain where peers have little to say is not called more often than that.
const LONGEST_WAIT: Duration = Duration::from_mins(20);
/// With fewer peers, their silence together says little.
const LEAST_PEERS: usize = 4;
/// One call that fails may be the fault of the peer called; two in a row, to two peers, are that of the line.
const LEAST_FAILURES: usize = 2;
/// How long a call waits for its answer: half the world away and back, twice.
pub(super) const CALL_TIMEOUT: Duration = Duration::from_secs(2);
/// Between two looks at the peers, and between two calls while the line is down.
const LOOK_INTERVAL: Duration = Duration::from_secs(1);
const CALL_INTERVAL: Duration = Duration::from_secs(2);

/// What is to be done now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineStep {
    Nothing,
    /// One of the peers is to be called, the one of this turn.
    CallOne(usize),
    /// The line fell and is back: the peers that are still silent are left and called again.
    CallThemAgain,
}

/// The calls made since every peer fell silent.
#[derive(Debug, Clone, Copy)]
struct Doubt {
    next_call_at: Instant,
    call_count: usize,
    /// The calls that failed one after the other.
    failure_count: usize,
}

impl Doubt {
    fn has_the_line_fallen(&self) -> bool {
        self.failure_count >= LEAST_FAILURES
    }
}

/// Whether the node's line is up, as far as its peers show.
#[derive(Debug, Clone, Copy)]
pub(super) struct FallenLine {
    /// The silence from which the line is doubted.
    patience: Duration,
    doubt: Option<Doubt>,
    next_look_at: Option<Instant>,
}

impl Default for FallenLine {
    fn default() -> FallenLine {
        FallenLine {
            patience: LEAST_SILENCE,
            doubt: None,
            next_look_at: None,
        }
    }
}

impl FallenLine {
    /// Whether it is time to look at the peers.
    fn is_look_due(&mut self, now: Instant) -> bool {
        if self.next_look_at.is_some_and(|next| now < next) {
            return false;
        }
        self.next_look_at = Some(now + LOOK_INTERVAL);
        true
    }

    /// Every one of the peers has been silent for `silence` at the least, or `None` when there are too few to say.
    fn look(&mut self, silence: Option<Duration>, now: Instant) -> LineStep {
        let is_silent = silence.is_some_and(|silence| silence >= self.patience);
        if let Some(doubt) = self.doubt.as_mut().filter(|_| is_silent) {
            if now < doubt.next_call_at {
                return LineStep::Nothing;
            }
            let turn = doubt.call_count;
            doubt.call_count = turn.saturating_add(1);
            doubt.next_call_at = now + CALL_INTERVAL;
            return LineStep::CallOne(turn);
        }
        if is_silent {
            self.doubt = Some(Doubt {
                next_call_at: now + CALL_INTERVAL,
                call_count: 1,
                failure_count: 0,
            });
            return LineStep::CallOne(0);
        }
        // A peer spoke by itself: if the line had fallen, it is back, and the others may be deaf.
        match self.doubt.take() {
            Some(doubt) if doubt.has_the_line_fallen() => self.is_back(),
            Some(_) | None => LineStep::Nothing,
        }
    }

    /// What became of a call.
    fn note_call(&mut self, reach: AddressReach) -> LineStep {
        let Some(doubt) = self.doubt.as_mut() else {
            return LineStep::Nothing;
        };
        if reach == AddressReach::NotReached {
            doubt.failure_count = doubt.failure_count.saturating_add(1);
            return LineStep::Nothing;
        }
        let had_fallen = doubt.has_the_line_fallen();
        self.doubt = None;
        if had_fallen {
            return self.is_back();
        }
        self.patience = (self.patience * 2).min(LONGEST_WAIT);
        LineStep::Nothing
    }

    fn is_back(&mut self) -> LineStep {
        self.patience = LEAST_SILENCE;
        LineStep::CallThemAgain
    }
}

/// A peer that the node called, and since when it says nothing.
#[derive(Debug, Clone, Copy)]
struct CalledPeer {
    peer: PeerId,
    address: PeerEndpoint,
    kind: ConnectionKind,
    silence: Duration,
}

impl PeerPool {
    /// Looks at whether every peer that the node called is silent, and calls one of them when they are. A node that keeps to the
    /// peers of its operator calls nobody by itself.
    pub(super) fn tend_the_line(&mut self, now: Instant) {
        let picks_its_peers = self.candidate_order == CandidateOrder::Random;
        if self.is_network_off || !picks_its_peers || !self.fallen_line.is_look_due(now) {
            return;
        }
        let called = self.called_peers();
        let shortest_silence = called.iter().map(|one| one.silence).min();
        let silence = shortest_silence.filter(|_| called.len() >= LEAST_PEERS);
        let step = self.fallen_line.look(silence, now);
        self.follow_the_line(step, &called);
    }

    /// What became of a call to one of the peers.
    pub(super) fn take_line_outcome(&mut self, reach: AddressReach) {
        let step = self.fallen_line.note_call(reach);
        let called = self.called_peers();
        self.follow_the_line(step, &called);
    }

    fn follow_the_line(&mut self, step: LineStep, called: &[CalledPeer]) {
        match step {
            LineStep::Nothing => {}
            LineStep::CallOne(turn) => {
                let one = turn
                    .checked_rem(called.len())
                    .and_then(|position| called.get(position));
                if let (Some(one), None) = (one, self.feelers.in_progress) {
                    self.call_to_try_the_line(one.address);
                }
            }
            LineStep::CallThemAgain => self.call_the_silent_again(called),
        }
    }

    fn call_the_silent_again(&mut self, called: &[CalledPeer]) {
        let silent: Vec<&CalledPeer> = called
            .iter()
            .filter(|one| one.silence >= LEAST_SILENCE)
            .collect();
        crate::log_info!(
            "The line of the node fell and is back: {} of its {} peers still say nothing, and are called again",
            silent.len(),
            called.len()
        );
        for one in silent {
            self.drop_peer(one.peer, DropCause::LineFell);
            self.spawn_peer(one.address, one.kind);
        }
    }

    /// The connected peers that the node called by itself.
    fn called_peers(&self) -> Vec<CalledPeer> {
        let mut called = Vec::new();
        for (peer, running) in &self.peers {
            if running.is_connected && running.kind.is_automatic() {
                called.push(CalledPeer {
                    peer: *peer,
                    address: running.address,
                    kind: running.kind,
                    silence: running.traffic.nothing_received_for(),
                });
            }
        }
        called
    }
}

#[cfg(test)]
#[path = "fallen_line_tests.rs"]
mod fallen_line_tests;
