//! What an accept loop does when `accept` fails, one rule for the P2P listener, the RPC server, the
//! ZMQ sockets, the IPC and the measures.

use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::clock::Instant;
use crate::log_warning;

/// The pause after a failed accept, 50 ms.
pub const ACCEPT_FAILURE_PAUSE: Duration = Duration::from_millis(50);

/// How often the log says that accepts keep failing: once a minute at most, so that a lasting
/// failure does not fill the log.
pub const ACCEPT_FAILURE_LOG_INTERVAL: Duration = Duration::from_mins(1);

/// What an accept loop does after `accept` gave an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptStep {
    /// No connection was waiting on a non-blocking listener: the loop waits for one as it usually
    /// does.
    WaitForConnection,
    /// A real failure: counted, and the loop pauses [`ACCEPT_FAILURE_PAUSE`] before it tries again.
    PauseAfterFailure,
}

/// The step after `error`, the one rule of every accept loop.
#[must_use]
pub fn accept_step_after(error: &io::Error) -> AcceptStep {
    match error.kind() {
        io::ErrorKind::WouldBlock => AcceptStep::WaitForConnection,
        _ => AcceptStep::PauseAfterFailure,
    }
}

/// The failed accepts of one listener: how many, and when the log last said so.
#[derive(Debug)]
pub struct AcceptFailures {
    /// The listener, as the log names it.
    listener_name: &'static str,
    count: AtomicU64,
    last_logged_at: Mutex<Option<Instant>>,
}

impl AcceptFailures {
    /// No failure yet for the listener named `listener_name` in the log.
    #[must_use]
    pub fn new(listener_name: &'static str) -> AcceptFailures {
        AcceptFailures {
            listener_name,
            count: AtomicU64::new(0),
            last_logged_at: Mutex::new(None),
        }
    }

    /// Takes `error`, given at `now`: what the loop does next. A real failure is counted and
    /// written to the log, at most once per [`ACCEPT_FAILURE_LOG_INTERVAL`].
    pub fn take(&self, error: &io::Error, now: Instant) -> AcceptStep {
        let step = accept_step_after(error);
        if step == AcceptStep::PauseAfterFailure {
            let count = self.count.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            if self.is_log_due(now) {
                log_warning!(
                    "{}: socket error accept failed: {error} ({count} failed accepts so far)",
                    self.listener_name
                );
            }
        }
        step
    }

    /// Counts a failure that came after the accept itself (an accepted socket that could not be set
    /// up), without a log line of its own.
    pub fn count_failure(&self) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// The failed accepts so far, "no connection waiting" left out.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Whether the log may say it again at `now`, noting that it does.
    fn is_log_due(&self, now: Instant) -> bool {
        // A lock poisoned by a thread that panicked holding it: the time it holds is whole, a
        // single assignment.
        let mut last_logged_at = match self.last_logged_at.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let is_due = last_logged_at.is_none_or(|logged_at| {
            now.saturating_duration_since(logged_at) >= ACCEPT_FAILURE_LOG_INTERVAL
        });
        if is_due {
            *last_logged_at = Some(now);
        }
        is_due
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{ACCEPT_FAILURE_LOG_INTERVAL, AcceptFailures, AcceptStep, accept_step_after};
    use crate::clock::Instant;

    /// The sources that accept connections in a loop of the node.
    fn accept_loop_sources(directory: &Path, sources: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                accept_loop_sources(&path, sources);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy();
            let is_rust = path.extension().is_some_and(|extension| extension == "rs");
            if name.contains("test") || !is_rust {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let of_the_node = text.split("#[cfg(test)]").next().unwrap();
            if of_the_node.contains(".accept()") || of_the_node.contains(".incoming()") {
                sources.push(path);
            }
        }
    }

    /// No connection waiting is the usual wait, not a failure.
    #[test]
    fn passing_no_connection_waiting_is_the_usual_wait() {
        let would_block = io::Error::from(io::ErrorKind::WouldBlock);

        assert_eq!(
            accept_step_after(&would_block),
            AcceptStep::WaitForConnection
        );
    }

    /// A failure such as no descriptor left pauses the loop and is counted, where the RPC and ZMQ
    /// loops went straight back to `accept`.
    #[test]
    fn breaking_an_accept_failure_pauses_the_accept_loop() {
        let failures = AcceptFailures::new("test");
        let no_descriptor_left = io::Error::from_raw_os_error(24);

        let step = failures.take(&no_descriptor_left, Instant::now());

        assert_eq!(step, AcceptStep::PauseAfterFailure);
        assert_eq!(failures.count(), 1);
    }

    /// The usual wait counts nothing.
    #[test]
    fn neutral_the_usual_wait_counts_no_failure() {
        let failures = AcceptFailures::new("test");
        let would_block = io::Error::from(io::ErrorKind::WouldBlock);

        let step = failures.take(&would_block, Instant::now());

        assert_eq!(step, AcceptStep::WaitForConnection);
        assert_eq!(failures.count(), 0);
    }

    /// The log says it once, then not again within the minute, then again after it.
    #[test]
    fn inverse_the_log_is_due_again_once_the_minute_has_passed() {
        let failures = AcceptFailures::new("test");
        let start = Instant::now();

        let first = failures.is_log_due(start);
        let just_before = ACCEPT_FAILURE_LOG_INTERVAL.saturating_sub(Duration::from_millis(1));
        let within = failures.is_log_due(start + just_before);
        let after = failures.is_log_due(start + ACCEPT_FAILURE_LOG_INTERVAL);

        assert_eq!((first, within, after), (true, false, true));
    }

    /// One rule: each accept loop of the node takes its failures through this module.
    #[test]
    fn derived_every_accept_loop_takes_its_failures_through_one_rule() {
        let mut sources = Vec::new();
        accept_loop_sources(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );

        assert!(sources.len() >= 4, "{sources:?}");
        for source in sources {
            let text = std::fs::read_to_string(&source).unwrap();
            assert!(
                text.contains("AcceptFailures"),
                "{} has its own rule",
                source.display()
            );
        }
    }
}
