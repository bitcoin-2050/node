//! A file of the index that the disk changed or lost: what it held is read again from the blocks of the node.
//!
//! The index forgets every block from the first one of that file, and is then as if it had been asked for on a node already far. The
//! blocks to come go on in a series of their own, and those between are read behind them. A node that has deleted one of these blocks
//! cannot give it again: it goes on without the index if it runs, and says what its owner may do when it starts.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::Duration;

use super::block_rows::BlockConnected;
use super::contents::FIRST_HEIGHT;
use super::table_file::{TableFileError, first_height_in_the_name};
use super::{AddressIndex, BlockAt, FeedError, IndexError};
use crate::services::chain_view::PublishedChain;

/// A file that does not hold what was written in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Damage {
    path: PathBuf,
    /// The first block whose rows are lost.
    pub(super) first_height: u32,
    /// What was found, with the name of the file.
    pub(super) reason: String,
}

impl Damage {
    /// The damage that `error` tells; `None` for a disk that refuses, or a file of another version.
    pub(super) fn told_by(error: &TableFileError) -> Option<Damage> {
        let path = error.damaged_file()?;
        Some(Damage {
            path: path.to_path_buf(),
            // A name that says nothing: every block is read again.
            first_height: first_height_in_the_name(path).unwrap_or(FIRST_HEIGHT),
            reason: error.to_string(),
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl IndexError {
    pub(super) fn damage(&self) -> Option<Damage> {
        match self {
            IndexError::File(error) => Damage::told_by(error),
            _ => None,
        }
    }
}

impl FeedError {
    pub(super) fn damage(&self) -> Option<Damage> {
        match self {
            FeedError::Index(error) => error.damage(),
            _ => None,
        }
    }
}

/// The blocks that a node still has, to read again what was lost.
pub(super) trait BlocksAtHand {
    /// The block just under `first_height`, once every block from there to `next_height`, not included, is known to be there to read.
    ///
    /// # Errors
    ///
    /// The height of a block that is not.
    fn block_under(&self, first_height: u32, next_height: u32) -> Result<Option<BlockAt>, u32>;
}

impl BlocksAtHand for PublishedChain {
    fn block_under(&self, first_height: u32, next_height: u32) -> Result<Option<BlockAt>, u32> {
        for height in first_height..next_height {
            let entry = self.active_at(height).ok_or(height)?;
            if !self.holds_block(&entry) || !self.holds_undo(&entry) {
                return Err(height);
            }
        }
        let under = first_height.saturating_sub(1);
        let entry = self.active_at(under);
        Ok(entry.map(|entry| BlockAt {
            height: under,
            block_hash: entry.block_hash,
        }))
    }
}

/// What the thread that connects the blocks asks of the one that reads the old ones, and waits for.
#[derive(Debug)]
pub(super) struct MendRequest {
    damage: Damage,
    /// The block that comes next.
    next_height: u32,
    answer: SyncSender<Result<Mending, IndexError>>,
}

/// How a mending ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mending {
    /// What was lost is forgotten: the blocks from this height are read again.
    ReadAgainFrom(u32),
    /// The node has deleted this block.
    BlockDeleted(u32),
}

impl AddressIndex {
    /// Notes a damage met by a search or by a thread of the index: it is mended with the next block that connects.
    pub(super) fn note_damage(&self, error: &TableFileError) {
        if let Some(damage) = Damage::told_by(error) {
            self.lock_noted_damage().get_or_insert(damage);
        }
    }

    /// Mends what was noted, before the blocks from `next_height` are taken. What cannot be mended stays as it is: only the answers that
    /// read it are refused.
    pub(super) fn mend_what_was_noted(&self, next_height: u32) -> Result<(), IndexError> {
        let Some(damage) = self.lock_noted_damage().take() else {
            return Ok(());
        };
        if let Mending::BlockDeleted(height) = self.ask_to_mend(&damage, next_height)? {
            crate::log_warning!(
                "{}. The node has deleted the block at height {height}, and cannot make this file again: what is read in it is refused, and the index goes on",
                damage.reason
            );
        }
        Ok(())
    }

    /// Takes `blocks` once `damage`, which keeps them out, is mended. Without its old blocks, the node goes on and the index stops.
    pub(super) fn mend_then_take(
        &self,
        damage: &Damage,
        blocks: &[BlockConnected<'_>],
    ) -> Result<(), FeedError> {
        let Some(next_height) = blocks.first().map(BlockConnected::height) else {
            return Ok(());
        };
        match self.ask_to_mend(damage, next_height)? {
            Mending::ReadAgainFrom(_) => self.take_blocks(blocks),
            Mending::BlockDeleted(height) => {
                self.stop_for_good(damage, height);
                Ok(())
            }
        }
    }

    fn stop_for_good(&self, damage: &Damage, deleted_height: u32) {
        let reason = format!(
            "{}. This file must be made again, and the node has deleted the block at height {deleted_height}: the address index stops here, and the node goes on without it. Start the node again: it says how to make the index again, or start it without -addressindex",
            damage.reason
        );
        crate::log_error!("{reason}");
        *self.lock_stopped_by() = Some(reason);
    }

    /// Why the index takes no block any more, when a damage that cannot be mended stopped it.
    #[must_use]
    pub fn why_it_stopped(&self) -> Option<String> {
        self.lock_stopped_by().clone()
    }

    /// Why some old blocks stay out of the index, which takes the new ones all the same.
    #[must_use]
    pub fn why_old_blocks_stay_out(&self) -> Option<String> {
        self.old_blocks_out.get().cloned()
    }

    fn ask_to_mend(&self, damage: &Damage, next_height: u32) -> Result<Mending, IndexError> {
        let (answer, answered) = sync_channel(1);
        let request = MendRequest {
            damage: damage.clone(),
            next_height,
            answer,
        };
        // Without the thread, or once it stops, nobody reads the old blocks again.
        let nobody = Mending::BlockDeleted(damage.first_height);
        if self.mend_requests.send(request).is_err() {
            return Ok(nobody);
        }
        answered.recv().unwrap_or(Ok(nobody))
    }

    /// Waits `patience` for a mending to do, and does it from the blocks of `chain`.
    pub(super) fn mend_when_asked(
        &self,
        chain: &PublishedChain,
        requests: &Receiver<MendRequest>,
        patience: Duration,
    ) {
        match requests.recv_timeout(patience) {
            Ok(request) => {
                let mended = self.mend(chain, request.damage, request.next_height);
                // An asker gone meanwhile needs no answer.
                request.answer.send(mended).ok();
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
        }
    }

    /// Forgets what `damage` cost, and every block above; those from `next_height` go on in a series of their own.
    fn mend(
        &self,
        chain: &PublishedChain,
        damage: Damage,
        next_height: u32,
    ) -> Result<Mending, IndexError> {
        let mending = self.forget_what_is_lost(chain, vec![damage], next_height)?;
        if let Mending::ReadAgainFrom(_) = mending {
            self.begin_at(next_height);
        }
        Ok(mending)
    }

    /// Forgets the blocks from the first one that `damages` cost, if `blocks` has them all up to `next_height`, and touches nothing
    /// otherwise. Another damage met on the way is mended with them.
    pub(super) fn forget_what_is_lost(
        &self,
        blocks: &impl BlocksAtHand,
        mut damages: Vec<Damage>,
        next_height: u32,
    ) -> Result<Mending, IndexError> {
        loop {
            let first_lost = damages.iter().map(|damage| damage.first_height).min();
            let first_height = self
                .end_of_the_first_series()
                .min(first_lost.unwrap_or(FIRST_HEIGHT));
            let last_kept = match blocks.block_under(first_height, next_height) {
                Ok(last_kept) => last_kept,
                Err(height) => return Ok(Mending::BlockDeleted(height)),
            };
            let forgotten = self.forget_from(first_height, last_kept, &damages);
            let Some(another) = forgotten.as_ref().err().and_then(IndexError::damage) else {
                forgotten?;
                let reasons: Vec<&str> = damages.iter().map(|one| one.reason.as_str()).collect();
                crate::log_warning!(
                    "{}: the blocks from height {first_height} are read again for the address index",
                    reasons.join("; ")
                );
                return Ok(Mending::ReadAgainFrom(first_height));
            };
            damages.push(another);
        }
    }
}
