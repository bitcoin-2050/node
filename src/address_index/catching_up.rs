//! The old blocks of a node that keeps them all, read behind it when the index is asked for after they
//! were validated.

use std::sync::mpsc::Receiver;
use std::time::Duration;

use super::alignment::StoredBlock;
use super::contents::FIRST_HEIGHT;
use super::damage::MendRequest;
use super::{AddressIndex, BlockAt, FeedError, IndexError};
use crate::index_walk::WaysToHaveTheBlockAgain;
use crate::logging::LogCategory;
use crate::services::chain_view::PublishedChain;
use crate::thread_priority::go_behind_the_others;

/// The wait before looking again whether a block is there to read.
const PAUSE: Duration = Duration::from_millis(500);
/// The blocks read between two writes: so many are read again after a cut.
const BLOCKS_BETWEEN_FLUSHES: u32 = 10_000;
/// The blocks between two lines of the log.
const BLOCKS_BETWEEN_LINES: u32 = 50_000;

/// How the reading of a block ended.
enum Reading {
    Read,
    /// The chain does not have it to give at the moment.
    NotThere,
}

impl AddressIndex {
    /// The thread that reads the blocks missing between those the index has, out of `chain`.
    /// Between two of them, it reads again those that a damaged file held.
    pub(super) fn catch_up_until_stopped(
        &self,
        chain: &PublishedChain,
        mend_requests: &Receiver<MendRequest>,
    ) {
        go_behind_the_others();
        let mut pause = Duration::ZERO;
        while !self.is_stopping() && !chain.is_shutting_down() {
            self.mend_when_asked(chain, mend_requests, pause);
            let reading = self
                .first_missing()
                .map(|height| self.read_from(chain, height));
            pause = match reading {
                Some(Ok(Reading::Read)) => Duration::ZERO,
                Some(Ok(Reading::NotThere)) | None => PAUSE,
                Some(Err(FeedError::Index(IndexError::File(error))))
                    if error.damaged_file().is_some() =>
                {
                    self.note_damage(&error);
                    PAUSE
                }
                Some(Err(error)) => {
                    let way_out = if let FeedError::Unreadable { .. } = error {
                        format!(".\n{WaysToHaveTheBlockAgain}")
                    } else {
                        String::new()
                    };
                    crate::log_error!(
                        "{error}: the old blocks stay out of the address index{way_out}"
                    );
                    self.old_blocks_out.get_or_init(|| error.to_string());
                    return;
                }
            };
        }
    }

    fn read_from(&self, chain: &PublishedChain, height: u32) -> Result<Reading, FeedError> {
        let Some(entry) = chain.active_at(height) else {
            return Ok(Reading::NotThere);
        };
        if !chain.holds_block(&entry) || !chain.holds_undo(&entry) {
            return Ok(Reading::NotThere);
        }
        let read = chain
            .read_block(&entry)
            .ok()
            .zip(chain.read_undo(&entry).ok());
        let stored = read
            .and_then(|(block_bytes, undo)| StoredBlock::decode(height, &block_bytes, undo))
            .ok_or(FeedError::Unreadable { height })?;
        match self.add_block(&stored.as_indexed()?) {
            Err(FeedError::AnotherBranch { .. }) => {
                self.leave_the_other_branch(chain, height)?;
                return Ok(Reading::Read);
            }
            added => added?,
        }
        if height.is_multiple_of(BLOCKS_BETWEEN_LINES) {
            crate::log_info!("address index: read up to height {height}");
        }
        let is_the_last = self.first_missing().is_none();
        if is_the_last || height.is_multiple_of(BLOCKS_BETWEEN_FLUSHES) {
            self.flush()?;
        }
        if is_the_last {
            crate::log_debug!(
                LogCategory::Bench,
                "address index: every block is in it since height {height}"
            );
            self.tidy();
        }
        Ok(Reading::Read)
    }

    /// Forgets the blocks under `height` that `chain` has replaced since they were read.
    fn leave_the_other_branch(
        &self,
        chain: &PublishedChain,
        height: u32,
    ) -> Result<(), IndexError> {
        for kept_height in (0..height).rev() {
            let Some(entry) = chain.active_at(kept_height) else {
                return Ok(());
            };
            let kept = BlockAt {
                height: kept_height,
                block_hash: entry.block_hash,
            };
            if kept_height < FIRST_HEIGHT || self.has(kept) {
                return self.go_back_to(kept);
            }
        }
        Ok(())
    }
}
