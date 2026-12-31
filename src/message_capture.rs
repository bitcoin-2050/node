//! Each message exchanged with a peer kept on the disk as it is (`-capturemessages`), for who studies what nodes say to each other. A folder for each
//! address, a file for each direction, in the form that the tools of the protocol read: the time in microseconds, the name of the message, its size,
//! its bytes.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bitcoin2050_p2p::message::MessageFrame;
use bitcoin2050_utxo_store::held_files;

use crate::clock;
use crate::clock::Instant;
use crate::peer_endpoint::PeerEndpoint;

/// How often at most the operator is told that captures are not kept: a full or read-only disk, with a talkative peer, would
/// otherwise draw a line of the log for every message, as fast as they come. The same rule as the pool's failures.
const CAPTURE_FAILURE_INTERVAL: Duration = Duration::from_secs(60);

/// The folder of the captures, in that of the network.
const CAPTURES_DIRECTORY_NAME: &str = "message_capture";
const RECEIVED_FILE_NAME: &str = "msgs_recv.dat";
const SENT_FILE_NAME: &str = "msgs_sent.dat";
/// The name of a message takes this many bytes, filled with zeros.
const NAME_BYTES: usize = 12;

/// Whether the messages exchanged with the peers are kept (`-capturemessages`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CaptureMode {
    #[default]
    Off,
    OnTheDisk,
}

/// Which way a message went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MessageWay {
    Received,
    Sent,
}

impl MessageWay {
    const fn file_name(self) -> &'static str {
        match self {
            MessageWay::Received => RECEIVED_FILE_NAME,
            MessageWay::Sent => SENT_FILE_NAME,
        }
    }
}

/// How many captures failed since the operator was last told, and when that was: so a lasting failure is told once an interval, not once a message.
#[derive(Debug, Default)]
struct FailureReports {
    last_told: Mutex<Option<Instant>>,
    failures_since_told: AtomicU64,
}

impl FailureReports {
    /// A capture failed at `now`: the number of failures since the operator was last told, when an interval has passed and it is told again; `None` to stay silent.
    fn failed(&self, now: Instant) -> Option<u64> {
        let failures = self
            .failures_since_told
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let mut last_told = self
            .last_told
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let is_time = last_told
            .is_none_or(|told| now.saturating_duration_since(told) >= CAPTURE_FAILURE_INTERVAL);
        if !is_time {
            return None;
        }
        *last_told = Some(now);
        self.failures_since_told.store(0, Ordering::Relaxed);
        Some(failures)
    }
}

/// Where the messages are kept.
#[derive(Debug, Clone)]
pub struct MessageCapture {
    directory: PathBuf,
    reports: Arc<FailureReports>,
}

impl MessageCapture {
    /// In the folder of the network, beside its blocks.
    #[must_use]
    pub fn within(network_directory: &Path) -> MessageCapture {
        MessageCapture {
            directory: network_directory.join(CAPTURES_DIRECTORY_NAME),
            reports: Arc::default(),
        }
    }

    /// Adds the message to the file of `peer`. One that cannot be written is told in the log, and the connection goes on; a failure that lasts
    /// is told once an interval, with the number of messages lost meanwhile, not once a message.
    pub(crate) fn keep(&self, peer: PeerEndpoint, way: MessageWay, frame: &MessageFrame) {
        if let Err(refusal) = self.append(peer, way, frame)
            && let Some(lost_messages) = self.reports.failed(Instant::now())
        {
            crate::log_warning!(
                "-capturemessages: {lost_messages} message(s) not kept in {} since last told: {refusal}",
                self.directory.display()
            );
        }
    }

    fn append(&self, peer: PeerEndpoint, way: MessageWay, frame: &MessageFrame) -> io::Result<()> {
        // No name of a folder has a colon on Windows.
        let peer_directory = self.directory.join(peer.to_string().replace(':', "_"));
        std::fs::create_dir_all(&peer_directory)?;
        let path = peer_directory.join(way.file_name());
        let mut file = held_files::open_with(OpenOptions::new().create(true).append(true), path)?;
        file.write_all(&captured_bytes(frame)?)
    }
}

/// A message as its file holds it, in one write: two connections to one address then never mix theirs.
fn captured_bytes(frame: &MessageFrame) -> io::Result<Vec<u8>> {
    let time_micros = i64::try_from(clock::since_1970().as_micros()).unwrap_or(i64::MAX);
    let size = u32::try_from(frame.payload.len())
        .map_err(|_too_large| io::Error::from(io::ErrorKind::InvalidData))?;
    let mut name = frame.command.as_text().as_bytes().to_vec();
    name.resize(NAME_BYTES, 0);
    let mut bytes = Vec::with_capacity(size_of::<i64>() + NAME_BYTES + size_of::<u32>());
    bytes.extend_from_slice(&time_micros.to_le_bytes());
    bytes.extend_from_slice(&name);
    bytes.extend_from_slice(&size.to_le_bytes());
    bytes.extend_from_slice(&frame.payload);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The very first failure is told at once, and it is one message.
    #[test]
    fn passing_the_first_capture_failure_is_told() {
        let reports = FailureReports::default();

        assert_eq!(reports.failed(Instant::now()), Some(1));
    }

    /// A talkative peer on a full disk fails for every message; the operator is told once an interval, not once a message.
    #[test]
    fn breaking_a_lasting_capture_failure_is_told_once_an_interval() {
        let reports = FailureReports::default();
        let start = Instant::now();

        let told_within_the_interval = (0..1_000)
            .filter(|_message| reports.failed(start).is_some())
            .count();

        assert_eq!(
            told_within_the_interval, 1,
            "a line of the log for every message"
        );
    }

    /// Between two tellings, a failure changes nothing that the operator sees.
    #[test]
    fn neutral_a_failure_before_the_interval_is_not_told() {
        let reports = FailureReports::default();
        let start = Instant::now();
        assert_eq!(reports.failed(start), Some(1));

        let before_the_interval = start + CAPTURE_FAILURE_INTERVAL - Duration::from_secs(1);

        assert_eq!(reports.failed(before_the_interval), None);
    }

    /// Once an interval has passed, the operator is told again, and the count starts over.
    #[test]
    fn inverse_a_new_interval_tells_again_and_resets_the_count() {
        let reports = FailureReports::default();
        let start = Instant::now();
        assert_eq!(reports.failed(start), Some(1));
        let next_interval = start + CAPTURE_FAILURE_INTERVAL;

        let told_again = reports.failed(next_interval);

        assert_eq!(
            told_again,
            Some(1),
            "the count of the first interval is not carried over"
        );
    }

    /// What is told is the number of messages lost since the operator was last told, silent ones included.
    #[test]
    fn derived_the_number_told_counts_every_failure_since_the_last_telling() {
        let reports = FailureReports::default();
        let start = Instant::now();
        assert_eq!(
            reports.failed(start),
            Some(1),
            "the first is told, and the count starts over"
        );
        for _silent_message in 0..9 {
            assert_eq!(reports.failed(start), None);
        }

        let told = reports.failed(start + CAPTURE_FAILURE_INTERVAL);

        assert_eq!(told, Some(10), "nine silent failures and this one");
    }
}
