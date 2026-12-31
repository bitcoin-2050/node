//! The DNS seeds asked by turns ([`super::seed_turns`]), then again once the book has nothing left and no automatic peer has been
//! connected for [`SEED_REQUERY_DELAY`], on a thread of their own: a name that nobody answers takes
//! as long as the system likes, and the node goes on meanwhile.

use std::fmt;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use super::SEED_REQUERY_DELAY;
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::dns_seeds::{HostResolver, SeedAnswer, query_these_seeds};

type Resolver = Box<dyn HostResolver + Send>;

/// How long the node waits for the answers itself: those the system has at hand come at once.
const ANSWERS_AT_HAND_WAIT: Duration = Duration::from_millis(250);

pub(super) struct SeedRequery {
    /// Lent to the thread while it asks.
    resolver: Option<Resolver>,
    /// Where the thread that asks gives its answers.
    asking: Option<Receiver<SeedsHeard>>,
    /// When an automatic peer was last seen connected, or the seeds last asked.
    last_progress: Instant,
    last_reason: AskingReason,
}

/// Why the seeds are asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AskingReason {
    /// It is their turn.
    Turn,
    /// The node has nobody left to call.
    Stuck,
}

struct SeedsHeard {
    resolver: Resolver,
    answers: Vec<SeedAnswer>,
}

impl fmt::Debug for SeedRequery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SeedRequery")
            .field("last_progress", &self.last_progress)
            .finish_non_exhaustive()
    }
}

impl SeedRequery {
    pub(super) fn new(resolver: Resolver, now: Instant) -> SeedRequery {
        SeedRequery {
            resolver: Some(resolver),
            asking: None,
            last_progress: now,
            last_reason: AskingReason::Turn,
        }
    }

    /// Why the seeds were asked last.
    pub(super) const fn last_reason(&self) -> AskingReason {
        self.last_reason
    }

    /// Whether a thread asks them now.
    pub(super) const fn is_asking(&self) -> bool {
        self.asking.is_some()
    }

    pub(super) fn note_automatic_peer(&mut self, now: Instant) {
        self.last_progress = now;
    }

    /// The seeds were asked by another way than the resolver.
    pub(super) fn note_asked(&mut self, now: Instant) {
        self.last_progress = now;
    }

    pub(super) fn is_due(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_progress) >= SEED_REQUERY_DELAY
    }

    /// Asks the seeds of `chain`, unless a thread still does; their answers, if they are at hand.
    pub(super) fn ask(&mut self, chain: ChainName, now: Instant) -> Option<Vec<SeedAnswer>> {
        let seeds = chain.dns_seeds().to_vec();
        self.ask_these(seeds, chain.default_port(), AskingReason::Stuck, now)
    }

    /// The same with `seeds` alone, for `reason`.
    pub(super) fn ask_these(
        &mut self,
        seeds: Vec<&'static str>,
        port: u16,
        reason: AskingReason,
        now: Instant,
    ) -> Option<Vec<SeedAnswer>> {
        self.last_progress = now;
        if let Some(resolver) = self.resolver.take() {
            self.last_reason = reason;
            self.start_asking(seeds, port, resolver);
        }
        self.answers_within(ANSWERS_AT_HAND_WAIT)
    }

    /// The answers of a thread that was still asking, once they came.
    pub(super) fn answers_since(&mut self) -> Option<Vec<SeedAnswer>> {
        self.answers_within(Duration::ZERO)
    }

    fn start_asking(&mut self, seeds: Vec<&'static str>, port: u16, resolver: Resolver) {
        let to_lend = Arc::new(Mutex::new(Some(resolver)));
        let lent = Arc::clone(&to_lend);
        let (heard, asking) = mpsc::channel();
        let ask_seeds = move || {
            let Some(borrowed) = taken_from(&lent) else {
                return;
            };
            let answers = query_these_seeds(&seeds, port, borrowed.as_ref());
            let seeds_heard = SeedsHeard {
                resolver: borrowed,
                answers,
            };
            // The pool may be gone: nobody then waits for the answers.
            heard.send(seeds_heard).ok();
        };
        let started = thread::Builder::new()
            .name("dns-seeds".to_owned())
            .spawn(ask_seeds);
        match started {
            Ok(_thread) => self.asking = Some(asking),
            Err(error) => {
                crate::log_warning!("dns seeds: no thread to ask them: {error}");
                self.resolver = taken_from(&to_lend);
            }
        }
    }

    fn answers_within(&mut self, wait: Duration) -> Option<Vec<SeedAnswer>> {
        let asking = self.asking.as_ref()?;
        match asking.recv_timeout(wait) {
            Ok(heard) => {
                self.resolver = Some(heard.resolver);
                self.asking = None;
                Some(heard.answers)
            }
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                self.asking = None;
                None
            }
        }
    }
}

fn taken_from(lent: &Mutex<Option<Resolver>>) -> Option<Resolver> {
    lent.lock().unwrap_or_else(PoisonError::into_inner).take()
}
