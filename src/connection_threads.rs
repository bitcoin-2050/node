//! The threads the node's connections take, and how close the process is to its system's limits.

#[cfg(test)]
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::{io, thread};

use crate::clock::Instant;
use crate::file_descriptors::current_file_descriptor_limit;
use crate::memory_owners::PeriodicLine;

/// Where a system lists the open descriptors of the process that reads it.
const OPEN_DESCRIPTORS_DIRECTORY: &str = "/dev/fd";
/// Where Linux lists the threads of the process that reads it; no such place elsewhere.
const THREADS_DIRECTORY: &str = "/proc/self/task";

/// What a thread does for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionThread {
    /// Opens a peer's connection, then reads it.
    PeerReader,
    /// Writes to a peer.
    PeerWriter,
    /// Tries an address.
    Feeler,
    /// Asks a host for the addresses it knows.
    AddressFetch,
    /// Carries one payment to a peer.
    PrivateLink,
    /// Serves an RPC or REST client.
    RpcClient,
    /// Serves a ZMQ subscriber: one thread that reads, one that writes.
    ZmqSubscriber,
    /// Serves an IPC client.
    IpcClient,
}

/// Every use, in the order of the line.
const ALL_USES: [ConnectionThread; 8] = [
    ConnectionThread::PeerReader,
    ConnectionThread::PeerWriter,
    ConnectionThread::Feeler,
    ConnectionThread::AddressFetch,
    ConnectionThread::PrivateLink,
    ConnectionThread::RpcClient,
    ConnectionThread::ZmqSubscriber,
    ConnectionThread::IpcClient,
];

impl ConnectionThread {
    /// Its name, the thread's and the line's: at most the 15 bytes Linux keeps.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            ConnectionThread::PeerReader => "peer-reader",
            ConnectionThread::PeerWriter => "peer-writer",
            ConnectionThread::Feeler => "feeler",
            ConnectionThread::AddressFetch => "addr-fetch",
            ConnectionThread::PrivateLink => "private-link",
            ConnectionThread::RpcClient => "rpc-client",
            ConnectionThread::ZmqSubscriber => "zmq-subscriber",
            ConnectionThread::IpcClient => "ipc-client",
        }
    }

    const fn slot(self) -> usize {
        self as usize
    }
}

/// The threads running, by use, and those the system refused.
#[derive(Debug)]
struct ThreadGauges {
    running_by_slot: [AtomicUsize; ALL_USES.len()],
    refused: AtomicU64,
}

/// The node's gauges: every connection of the process counts in the same system limits.
static GAUGES: ThreadGauges = ThreadGauges {
    running_by_slot: [const { AtomicUsize::new(0) }; ALL_USES.len()],
    refused: AtomicU64::new(0),
};

/// When the refusals were last told: a flood of connections writes no flood of lines.
static REFUSAL_LINE: PeriodicLine = PeriodicLine::new();

/// A thread counted as running until dropped, however it ends: a panic included, or never started.
struct RunningThread {
    used_as: ConnectionThread,
}

impl RunningThread {
    fn counted(used_as: ConnectionThread) -> RunningThread {
        if let Some(running) = GAUGES.running_by_slot.get(used_as.slot()) {
            running.fetch_add(1, Ordering::Relaxed);
        }
        RunningThread { used_as }
    }
}

impl Drop for RunningThread {
    fn drop(&mut self) {
        if let Some(running) = GAUGES.running_by_slot.get(self.used_as.slot()) {
            running.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// How many threads run for `used_as`.
#[must_use]
pub fn running_count(used_as: ConnectionThread) -> usize {
    GAUGES
        .running_by_slot
        .get(used_as.slot())
        .map_or(0, |running| running.load(Ordering::Relaxed))
}

/// Starts a thread for a connection.
///
/// # Errors
///
/// The system's refusal: `body`, and the connection it holds, are then dropped.
pub fn start_thread(
    used_as: ConnectionThread,
    body: impl FnOnce() + Send + 'static,
) -> io::Result<()> {
    let running = RunningThread::counted(used_as);
    let spawned = thread::Builder::new()
        .name(used_as.name().to_owned())
        .spawn(move || {
            body();
            drop(running);
        });
    match spawned {
        Ok(_detached) => Ok(()),
        Err(refusal) => {
            note_refusal(used_as, &refusal);
            Err(refusal)
        }
    }
}

fn note_refusal(used_as: ConnectionThread, refusal: &io::Error) {
    let refused = GAUGES.refused.fetch_add(1, Ordering::Relaxed);
    if REFUSAL_LINE.is_due(Instant::now()) {
        crate::log_warning!(
            "the system gives no thread for a connection ({}): {refusal}; {} refused since the start",
            used_as.name(),
            refused.saturating_add(1)
        );
    }
}

/// Where a pool of peers takes its threads.
#[derive(Debug, Clone, Default)]
pub(crate) enum ThreadSource {
    /// The system, as long as it gives some.
    #[default]
    System,
    /// A test's system, which gives this many threads more.
    #[cfg(test)]
    Counted(Arc<AtomicUsize>),
}

impl ThreadSource {
    /// A system that gives `thread_count` threads, then refuses.
    #[cfg(test)]
    pub(crate) fn giving(thread_count: usize) -> ThreadSource {
        ThreadSource::Counted(Arc::new(AtomicUsize::new(thread_count)))
    }

    /// As [`start_thread`].
    pub(crate) fn start(
        &self,
        used_as: ConnectionThread,
        body: impl FnOnce() + Send + 'static,
    ) -> io::Result<()> {
        match self {
            ThreadSource::System => start_thread(used_as, body),
            #[cfg(test)]
            ThreadSource::Counted(threads_left) => {
                let taken = threads_left.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                });
                if taken.is_err() {
                    let refusal = io::Error::from(io::ErrorKind::WouldBlock);
                    note_refusal(used_as, &refusal);
                    return Err(refusal);
                }
                start_thread(used_as, body)
            }
        }
    }
}

/// The entries of `directory`, one of the lists a system gives of the process; `None` where there
/// is no such list.
fn entry_count(directory: &str) -> Option<usize> {
    std::fs::read_dir(directory).ok().map(Iterator::count)
}

/// The line of the threads and descriptors at `step`.
#[must_use]
pub fn line_at(step: &str) -> String {
    let mut parts = Vec::with_capacity(ALL_USES.len());
    for used_as in ALL_USES {
        parts.push(format!("{} {}", used_as.name(), running_count(used_as)));
    }
    // Reading the list opens a descriptor of its own.
    let descriptors = entry_count(OPEN_DESCRIPTORS_DIRECTORY)
        .map_or("unknown".to_owned(), |count| {
            count.saturating_sub(1).to_string()
        });
    let descriptor_limit =
        current_file_descriptor_limit().map_or("no limit".to_owned(), |limit| limit.to_string());
    let process_threads = entry_count(THREADS_DIRECTORY)
        .map_or(String::new(), |count| format!("; process threads {count}"));
    format!(
        "connections at {step}: threads {}, refused {}{process_threads}; descriptors {descriptors} of {descriptor_limit}",
        parts.join(", "),
        GAUGES.refused.load(Ordering::Relaxed)
    )
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    #[cfg(unix)]
    use super::line_at;
    use super::{ALL_USES, ConnectionThread, ThreadSource, running_count, start_thread};

    const WITHIN: Duration = Duration::from_secs(60);

    /// The feelers' and IPC clients' gauges are written by these tests alone.
    #[test]
    fn passing_a_running_thread_is_counted_until_it_ends() {
        let (end, ended) = mpsc::channel::<()>();
        let (report, reported) = mpsc::channel();

        start_thread(ConnectionThread::IpcClient, move || {
            report
                .send(running_count(ConnectionThread::IpcClient))
                .unwrap();
            ended.recv().ok();
        })
        .unwrap();
        let running_inside = reported.recv_timeout(WITHIN).unwrap();
        drop(end);
        let started = crate::clock::Instant::now();
        while running_count(ConnectionThread::IpcClient) > 0 && started.elapsed() < WITHIN {
            std::thread::yield_now();
        }

        assert_eq!(running_inside, 1);
        assert_eq!(running_count(ConnectionThread::IpcClient), 0);
    }

    /// Refused, the body is dropped with what it holds, and nothing is left counted.
    #[test]
    fn breaking_a_refused_thread_drops_what_it_would_have_held() {
        let source = ThreadSource::giving(0);
        let (held, holder) = mpsc::channel::<()>();

        let refusal = source.start(ConnectionThread::RpcClient, move || drop(held));

        assert_eq!(refusal.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(holder.recv(), Err(mpsc::RecvError));
        assert_eq!(running_count(ConnectionThread::RpcClient), 0);
    }

    #[test]
    fn neutral_a_source_with_threads_left_starts_them_as_the_system_does() {
        let source = ThreadSource::giving(1);
        let (report, reported) = mpsc::channel();

        let first = source.start(ConnectionThread::PeerReader, move || {
            report.send(()).unwrap();
        });
        let second = source.start(ConnectionThread::PeerReader, || {});

        assert!(first.is_ok());
        assert_eq!(reported.recv_timeout(WITHIN), Ok(()));
        assert!(second.is_err());
    }

    /// The names are what a system shows, 15 bytes at most on Linux, and each its own slot.
    #[test]
    fn derived_every_use_has_its_slot_and_a_name_a_system_shows_whole() {
        for (slot, used_as) in ALL_USES.into_iter().enumerate() {
            assert_eq!(used_as.slot(), slot);
            assert!(used_as.name().len() <= 15, "{}", used_as.name());
        }
    }

    /// The line read back: descriptors opened are in it, where the system lists them.
    #[cfg(unix)]
    #[test]
    fn inverse_descriptors_opened_show_in_the_line() {
        const OPENED: usize = 60;
        let mut files = Vec::new();
        for _ in 0..OPENED {
            files.push(std::fs::File::open("/dev/null").unwrap());
        }

        let line = line_at("a test");

        let (_, after) = line.split_once("; descriptors ").unwrap();
        let count: usize = after.split(' ').next().unwrap().parse().unwrap();
        assert!(count >= files.len(), "{line}");
        assert!(line.starts_with("connections at a test: threads peer-reader "));
    }
}
