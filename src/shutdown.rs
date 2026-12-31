//! What a SIGINT or a SIGTERM does: the same request as the RPC's `stop`.

use std::io;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

#[cfg(windows)]
use signal_hook::consts::SIGBREAK;
use signal_hook::consts::{SIGINT, SIGTERM};
#[cfg(unix)]
use signal_hook::iterator::Signals;

use bitcoin2050_primitives::BlockHash;

use crate::services::chain_view::{PublishedChain, TipReference, TipWaitEnd};
use crate::services::requests::{LocalRequest, LocalRequests, RequestFailure};

/// What asks the node to stop: Ctrl-C, and the request to end that `kill` and the service managers send.
#[cfg(unix)]
pub const STOP_SIGNALS: [i32; 2] = [SIGINT, SIGTERM];
/// What asks the node to stop: Ctrl-C and Ctrl-Break, which one program sends another.
#[cfg(windows)]
pub const STOP_SIGNALS: [i32; 3] = [SIGINT, SIGTERM, SIGBREAK];

/// How often the node looks whether it was asked to stop: a thread of Windows cannot sleep until then.
#[cfg(windows)]
const STOP_POLL: Duration = Duration::from_millis(100);
/// What is read while no signal came.
#[cfg(windows)]
const NO_SIGNAL: usize = 0;

/// The signals that ask the node to stop, taken from the system from now on.
#[derive(Debug)]
pub struct StopSignals {
    #[cfg(unix)]
    signals: Signals,
    #[cfg(windows)]
    last_signal: Arc<AtomicUsize>,
}

impl StopSignals {
    /// Takes them from the system, which would end the program.
    ///
    /// # Errors
    ///
    /// The system's refusal.
    #[cfg(unix)]
    pub fn watch() -> io::Result<StopSignals> {
        let signals = Signals::new(STOP_SIGNALS)?;
        Ok(StopSignals { signals })
    }

    /// Takes them from the system, which would end the program.
    ///
    /// # Errors
    ///
    /// The system's refusal.
    #[cfg(windows)]
    pub fn watch() -> io::Result<StopSignals> {
        let last_signal = Arc::new(AtomicUsize::new(NO_SIGNAL));
        for signal in STOP_SIGNALS {
            let number = usize::try_from(signal).unwrap_or(NO_SIGNAL);
            signal_hook::flag::register_usize(signal, Arc::clone(&last_signal), number)?;
        }
        Ok(StopSignals { last_signal })
    }

    /// Calls `answer` with each one that comes, for as long as the program runs.
    #[cfg(unix)]
    pub fn answer_each(mut self, mut answer: impl FnMut(i32)) {
        for signal in self.signals.forever() {
            answer(signal);
        }
    }

    /// Calls `answer` with each one that comes, for as long as the program runs.
    #[cfg(windows)]
    pub fn answer_each(self, mut answer: impl FnMut(i32)) {
        loop {
            thread::sleep(STOP_POLL);
            let number = self.last_signal.swap(NO_SIGNAL, Ordering::SeqCst);
            if number != NO_SIGNAL {
                answer(i32::try_from(number).unwrap_or(SIGTERM));
            }
        }
    }
}

/// What the node does on a stop signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownAction {
    /// The sync or the follower was asked to stop, as by `stop`: it writes what it holds, then the
    /// node exits.
    StopRequested,
    /// Neither yet: the process exits at once, its state standing at its last write.
    ExitNow,
    /// The node is stopping already.
    AlreadyStopping,
}

/// Stops the node once `chain` has a new block at `height` or above (`-stopatheight`), as a signal would; returns when it is
/// asked to stop, for that reason or another. The blocks that come before it does are taken.
pub fn stop_once_at(height: u32, requests: &LocalRequests, chain: &PublishedChain) {
    // The chain of the last run, however high, is where this one starts.
    let mut tip = next_tip(chain, None);
    while let Some(seen) = tip {
        tip = next_tip(chain, Some(&seen.block_hash));
        if tip.is_some_and(|reached| reached.height >= height) {
            break;
        }
    }
    if tip.is_none() {
        return;
    }
    crate::log_info!("a block at height {height} is reached: stopping");
    if answer_stop_signal(requests) == ShutdownAction::StopRequested {
        chain.announce_shutdown();
    }
}

/// How often a node that starts is asked again to stop.
const ASKED_AGAIN_EVERY: Duration = Duration::from_millis(100);

/// Asks the node behind `requests` to stop, as a signal does, as soon as somebody takes the request: it may still be starting.
pub(crate) fn stop_once_heard(requests: &LocalRequests, chain: &PublishedChain) {
    while !chain.is_shutting_down() {
        match answer_stop_signal(requests) {
            ShutdownAction::ExitNow => thread::sleep(ASKED_AGAIN_EVERY),
            ShutdownAction::StopRequested | ShutdownAction::AlreadyStopping => {
                chain.announce_shutdown();
            }
        }
    }
}

/// The tip that comes after `seen`; `None` when the node stops first.
fn next_tip(chain: &PublishedChain, seen: Option<&BlockHash>) -> Option<TipReference> {
    let waited = chain.wait_for_tip_unless(seen, None, &|| false);
    waited.tip.filter(|_| waited.ended_by == TipWaitEnd::Moved)
}

/// Asks the sync or the follower behind `requests` to stop, and says what the signal does.
#[must_use]
pub fn answer_stop_signal(requests: &LocalRequests) -> ShutdownAction {
    match requests.send(LocalRequest::Stop) {
        Ok(()) => ShutdownAction::StopRequested,
        Err(RequestFailure::WarmingUp) => ShutdownAction::ExitNow,
        Err(RequestFailure::ShutDown) => ShutdownAction::AlreadyStopping,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::{ShutdownAction, answer_stop_signal};
    use crate::peer_pool::PeerEvent;
    use crate::services::requests::{LocalRequest, LocalRequests};

    #[test]
    fn passing_a_signal_asks_the_follower_to_stop() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach(events_sender);

        assert_eq!(answer_stop_signal(&requests), ShutdownAction::StopRequested);
        let Ok(PeerEvent::Local(request)) = events.try_recv() else {
            panic!("the follower receives the request");
        };
        assert!(matches!(*request, LocalRequest::Stop));
    }

    #[test]
    fn breaking_a_signal_before_the_sync_starts_exits_at_once() {
        let requests = LocalRequests::new();

        assert_eq!(answer_stop_signal(&requests), ShutdownAction::ExitNow);
    }

    /// The initial sync takes the stop as the follower does: it has blocks to write.
    #[test]
    fn passing_a_signal_asks_the_initial_sync_to_stop() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach_during_initial_sync(events_sender);

        assert_eq!(answer_stop_signal(&requests), ShutdownAction::StopRequested);
        let Ok(PeerEvent::Local(request)) = events.try_recv() else {
            panic!("the sync receives the request");
        };
        assert!(matches!(*request, LocalRequest::Stop));
    }

    #[test]
    fn neutral_a_signal_to_a_follower_gone_changes_nothing() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach(events_sender);
        drop(events);

        assert_eq!(
            answer_stop_signal(&requests),
            ShutdownAction::AlreadyStopping
        );
    }

    #[test]
    fn inverse_a_follower_detached_again_exits_at_once_again() {
        let requests = LocalRequests::new();
        let (events_sender, _events) = mpsc::channel();
        requests.attach(events_sender);
        requests.detach();

        assert_eq!(answer_stop_signal(&requests), ShutdownAction::ExitNow);
    }

    /// The signal's request is the RPC's `stop`, nothing more: one request per signal.
    #[test]
    fn derived_each_signal_sends_one_stop_request() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach(events_sender);

        let first = answer_stop_signal(&requests);
        let second = answer_stop_signal(&requests);

        assert_eq!(first, ShutdownAction::StopRequested);
        assert_eq!(second, ShutdownAction::StopRequested);
        let received: Vec<PeerEvent> = events.try_iter().collect();
        assert_eq!(received.len(), 2);
        for event in received {
            let PeerEvent::Local(request) = event else {
                panic!("only local requests are sent");
            };
            assert!(matches!(*request, LocalRequest::Stop));
        }
    }
}
