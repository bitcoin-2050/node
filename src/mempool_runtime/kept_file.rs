//! The payments written to their file from time to time while the node runs. A node that is killed, or whose machine loses its power, starts again with
//! nearly all of them; without, its next blocks would have almost none to offer.

use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::MempoolRuntime;
use crate::clock::Instant;
use crate::mempool::arguments::MempoolFile;

/// How often: what a start misses is what came since. A full mempool writes some hundreds of megabytes each time.
pub const MEMPOOL_KEEP_INTERVAL: Duration = Duration::from_mins(10);

/// When the file was last written, and by whom it is.
#[derive(Debug)]
pub(super) struct FileKeeping {
    interval: Duration,
    looked_at: Instant,
    /// The mempool's update counter at the last writing.
    updates_written: u64,
    writer: Option<JoinHandle<()>>,
}

impl FileKeeping {
    pub(super) fn every(interval: Duration) -> FileKeeping {
        FileKeeping {
            interval,
            looked_at: Instant::now(),
            updates_written: 0,
            writer: None,
        }
    }

    fn is_writing(&self) -> bool {
        self.writer
            .as_ref()
            .is_some_and(|writer| !writer.is_finished())
    }
}

impl MempoolRuntime {
    /// Writes the payments to their file every `interval` instead of [`MEMPOOL_KEEP_INTERVAL`].
    #[must_use]
    pub fn written_every(self, interval: Duration) -> MempoolRuntime {
        MempoolRuntime {
            file_keeping: FileKeeping::every(interval),
            ..self
        }
    }

    /// Starts to write the payments to the file at `path` when it is time and they have changed, on a thread of its own: the loop has blocks to take.
    /// Never over those of the last run, as long as they are not back.
    pub fn keep_file_when_due(&mut self, path: &Path) {
        let keeping = &mut self.file_keeping;
        if keeping.looked_at.elapsed() < keeping.interval || keeping.is_writing() {
            return;
        }
        keeping.looked_at = Instant::now();
        let updates = self.shared.transactions_updated();
        let is_kept = self.file == MempoolFile::Kept && !self.shared.is_last_run_awaited();
        if !is_kept || updates == keeping.updates_written {
            return;
        }
        keeping.updates_written = updates;
        let shared = self.shared.clone();
        let path = path.to_path_buf();
        let write = move || {
            if let Err(error) = shared.write_file(&path) {
                crate::log_warning!("mempool: {} not written: {error}", path.display());
            }
        };
        let started = thread::Builder::new().name("mempool-file".to_owned());
        match started.spawn(write) {
            Ok(writer) => keeping.writer = Some(writer),
            Err(error) => crate::log_warning!("mempool: its file is not written: {error}"),
        }
    }
}
