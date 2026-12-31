//! The historical blocks delivered ahead of their turn: in memory up to a budget, on disk past it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use bitcoin2050_primitives::BlockHash;

use super::{DeliveredBlock, LentBlocks, LoanBook};
use crate::block_spill::{BlockSpill, SpillError, SpilledBlock};
use crate::peer_pool::PeerId;

/// The bytes of the blocks in memory and in flight, at the tip: the 32 MiB in memory and ten peers
/// of sixteen blocks of 1.8 MB.
pub(super) const AHEAD_MEMORY_BYTES: usize = 320 * 1024 * 1024;

/// The memory kept free for the blocks asked next: with none, a peer that has just delivered would
/// wait for the disk before it is asked for more.
const ROOM_FOR_REQUESTS_BYTES: usize = 64 * 1024 * 1024;

/// The most the blocks delivered take of that memory. Those in flight take none until they come:
/// without a share of their own, the blocks delivered would fill it whole behind a slow validation.
const DELIVERED_MEMORY_BYTES: usize = 128 * 1024 * 1024;

/// The bytes of all the blocks ahead, on disk, in memory and in flight.
pub(super) const AHEAD_DISK_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// The room the blocks ahead leave on the disk: as much as they may take. The writes of the state,
/// which the node cannot do without, never lack room because of them.
pub(crate) const AHEAD_LEAST_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// The name of the thread that writes the blocks.
const WRITER_THREAD_NAME: &str = "history-ahead";

/// The bytes of a block delivered and not taken yet.
#[derive(Debug, Clone)]
pub(super) enum WaitingBytes {
    /// In memory, shared with the writing thread while it writes them.
    InMemory(Arc<Vec<u8>>),
    /// In the spill.
    OnDisk(SpilledBlock),
}

/// A block delivered, waiting for the borrower.
#[derive(Debug, Clone)]
pub(super) struct WaitingBlock {
    pub(super) block_hash: BlockHash,
    pub(super) bytes: WaitingBytes,
    /// The peer that sent it.
    pub(super) peer: PeerId,
    /// The peers that failed it before, kept should it be asked again.
    pub(super) refused_by: Vec<PeerId>,
}

impl WaitingBlock {
    /// The memory its bytes take: none once they are on disk.
    pub(super) fn memory_bytes(&self) -> usize {
        match &self.bytes {
            WaitingBytes::InMemory(payload) => payload.len(),
            WaitingBytes::OnDisk(_) => 0,
        }
    }

    /// The disk its bytes take: none while they are in memory.
    fn disk_bytes(&self) -> usize {
        match &self.bytes {
            WaitingBytes::InMemory(_) => 0,
            WaitingBytes::OnDisk(spilled) => spilled.length_bytes(),
        }
    }
}

/// The spill of the history's blocks, shared by the borrower, which reads it, and the writing
/// thread.
#[derive(Debug, Clone)]
pub(crate) struct SharedSpill {
    blocks: Arc<Mutex<BlockSpill>>,
    memory_budget_bytes: usize,
}

impl SharedSpill {
    fn new(spill: BlockSpill) -> SharedSpill {
        SharedSpill {
            memory_budget_bytes: spill.memory_budget_bytes(),
            blocks: Arc::new(Mutex::new(spill)),
        }
    }

    /// Bytes of blocks kept in memory before the others go to the spill.
    pub(crate) fn memory_budget_bytes(&self) -> usize {
        self.memory_budget_bytes
    }

    fn lock(&self) -> MutexGuard<'_, BlockSpill> {
        // A thread that panicked in the spill left at worst a block nobody reads.
        self.blocks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes a block's bytes.
    pub(crate) fn write(&self, payload: &[u8]) -> Result<SpilledBlock, SpillError> {
        self.lock().write(payload)
    }

    /// Reads a block's bytes back; the spill holds them no more.
    pub(crate) fn read(&self, spilled: SpilledBlock) -> Result<Vec<u8>, SpillError> {
        self.lock().read(spilled)
    }

    fn forget(&self, spilled: SpilledBlock) -> Result<(), SpillError> {
        self.lock().forget(spilled)
    }
}

/// The spill as the loan holds it.
#[derive(Debug)]
pub(super) struct LoanSpill {
    spill: SharedSpill,
    /// Not once its disk refused a block, nor once the download ends: what it holds is still read
    /// from it.
    takes_more: bool,
    memory_use: MemoryUse,
}

/// The memory the blocks delivered take before the highest go to the spill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryUse {
    /// The spill's budget.
    SpillBudget,
    /// What the blocks in flight leave of [`AHEAD_MEMORY_BYTES`], up to [`DELIVERED_MEMORY_BYTES`],
    /// and the spill's budget at least.
    WhatTheFlightLeaves,
}

/// A block the writing thread takes to the disk.
struct BlockToWrite {
    height: u32,
    payload: Arc<Vec<u8>>,
}

/// What became of a block once written.
enum Written {
    /// It still waits: the borrower will read it from the disk.
    StillWaiting,
    /// It was taken from memory, or dropped, in the meantime.
    NoLongerWaiting,
}

impl LoanBook {
    /// Whether more blocks may go to the spill.
    pub(super) fn takes_more_on_disk(&self) -> bool {
        self.spill.as_ref().is_some_and(|held| held.takes_more)
    }

    /// The memory for the blocks delivered.
    fn delivered_budget_bytes(&self, held: &LoanSpill) -> usize {
        let spill_budget_bytes = held.spill.memory_budget_bytes;
        match held.memory_use {
            MemoryUse::SpillBudget => spill_budget_bytes,
            MemoryUse::WhatTheFlightLeaves => AHEAD_MEMORY_BYTES
                .saturating_sub(ROOM_FOR_REQUESTS_BYTES)
                .saturating_sub(self.in_flight_bytes())
                .min(DELIVERED_MEMORY_BYTES)
                .max(spill_budget_bytes),
        }
    }

    /// The highest block in memory while the blocks there pass the budget.
    fn next_past_the_budget(&self) -> Option<BlockToWrite> {
        let held = self.spill.as_ref()?;
        if !self.goes_far_ahead() || self.delivered_bytes <= self.delivered_budget_bytes(held) {
            return None;
        }
        for (height, waiting) in self.delivered.iter().rev() {
            if let WaitingBytes::InMemory(payload) = &waiting.bytes {
                return Some(BlockToWrite {
                    height: *height,
                    payload: Arc::clone(payload),
                });
            }
        }
        None
    }

    /// Takes the block at `height` out of those that wait.
    pub(super) fn take_waiting(&mut self, height: u32) -> Option<WaitingBlock> {
        let waiting = self.delivered.remove(&height)?;
        self.leave_out(&waiting);
        self.hole_patience.note_block_taken();
        Some(waiting)
    }

    /// Counts `waiting`, which no longer waits, out of the bytes held.
    pub(super) fn leave_out(&mut self, waiting: &WaitingBlock) {
        self.delivered_bytes = self.delivered_bytes.saturating_sub(waiting.memory_bytes());
        self.disk_bytes = self.disk_bytes.saturating_sub(waiting.disk_bytes());
    }

    /// Wants again, from others, every block delivered by `peer` and not taken yet; the places on
    /// disk nobody waits for any more.
    fn want_copies_of_again(&mut self, peer: PeerId) -> Vec<SpilledBlock> {
        let mut heights = Vec::new();
        for (height, waiting) in &self.delivered {
            if waiting.peer == peer {
                heights.push(*height);
            }
        }
        let mut places = Vec::new();
        for height in heights {
            let Some(waiting) = self.delivered.remove(&height) else {
                continue;
            };
            self.leave_out(&waiting);
            if let WaitingBytes::OnDisk(spilled) = waiting.bytes {
                places.push(spilled);
            }
            self.want_again(height, waiting.block_hash, waiting.refused_by, peer);
        }
        places
    }
}

impl LentBlocks {
    /// The active chainstate caught up with its peers: the history may use all that the line and
    /// the disk leave.
    pub(crate) fn note_active_caught_up(&self) {
        self.book().has_active_caught_up = true;
        self.shared.write_signal.notify_all();
    }

    /// From now on, the blocks past the budget of `spill` go there, once the active chainstate
    /// caught up with its peers.
    fn start_writing_ahead(&self, spill: SharedSpill) {
        self.book().spill = Some(LoanSpill {
            spill,
            takes_more: true,
            memory_use: MemoryUse::SpillBudget,
        });
    }

    /// From now on, the blocks delivered stay in memory as long as those in flight leave room for
    /// them there.
    fn fill_the_memory(&self) {
        if let Some(held) = self.book().spill.as_mut() {
            held.memory_use = MemoryUse::WhatTheFlightLeaves;
        }
    }

    /// Whether the blocks delivered stay in memory as long as the flight leaves them room.
    #[cfg(test)]
    pub(crate) fn fills_the_memory(&self) -> bool {
        let book = self.book();
        let memory_use = book.spill.as_ref().map(|held| held.memory_use);
        memory_use == Some(MemoryUse::WhatTheFlightLeaves)
    }

    /// Nothing more goes to the spill: what it holds is still read from it.
    fn stop_writing_ahead(&self) {
        if let Some(held) = self.book().spill.as_mut() {
            held.takes_more = false;
        }
        self.shared.write_signal.notify_all();
    }

    /// Drops every copy of `peer`, which sent a bad one, and wants their blocks from others.
    pub(super) fn drop_copies_of(&self, peer: PeerId) {
        let mut book = self.book();
        let places = book.want_copies_of_again(peer);
        let spill = book.spill.as_ref().map(|held| held.spill.clone());
        drop(book);
        let Some(spill) = spill else {
            return;
        };
        for spilled in places {
            if let Err(error) = spill.forget(spilled) {
                crate::log_warning!("[background validation] {error}");
            }
        }
    }

    /// The spill goes: the blocks it still holds are wanted again, from any peer that did not fail
    /// them.
    fn end_spill(&self) {
        let mut book = self.book();
        book.spill = None;
        let mut heights_on_disk = Vec::new();
        for (height, waiting) in &book.delivered {
            if matches!(waiting.bytes, WaitingBytes::OnDisk(_)) {
                heights_on_disk.push(*height);
            }
        }
        for height in heights_on_disk {
            if let Some(waiting) = book.delivered.remove(&height) {
                book.leave_out(&waiting);
                book.want_anew(height, waiting.block_hash, waiting.refused_by);
            }
        }
    }

    /// The next block to write, once the blocks in memory pass the budget; `None` when nothing more
    /// goes to the spill.
    fn next_to_write(&self) -> Option<BlockToWrite> {
        let mut book = self.book();
        loop {
            if !book.takes_more_on_disk() {
                return None;
            }
            if let Some(next) = book.next_past_the_budget() {
                return Some(next);
            }
            book = self
                .shared
                .write_signal
                .wait(book)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Notes that `written` lies at `spilled`, unless it no longer waits.
    fn note_written(&self, written: &BlockToWrite, spilled: SpilledBlock) -> Written {
        let mut book = self.book();
        let Some(waiting) = book.delivered.get_mut(&written.height) else {
            return Written::NoLongerWaiting;
        };
        let is_the_same_copy = match &waiting.bytes {
            WaitingBytes::InMemory(payload) => Arc::ptr_eq(payload, &written.payload),
            WaitingBytes::OnDisk(_) => false,
        };
        if !is_the_same_copy {
            return Written::NoLongerWaiting;
        }
        waiting.bytes = WaitingBytes::OnDisk(spilled);
        let written_bytes = written.payload.len();
        book.delivered_bytes = book.delivered_bytes.saturating_sub(written_bytes);
        book.disk_bytes = book.disk_bytes.saturating_add(written_bytes);
        Written::StillWaiting
    }

    /// `waiting`, taken from the block at `height`, with its bytes; `None` when they do not read
    /// back: the block is then wanted again, and nothing more goes to that disk.
    pub(super) fn with_its_bytes(
        &self,
        height: u32,
        waiting: WaitingBlock,
    ) -> Option<DeliveredBlock> {
        let payload = match waiting.bytes {
            WaitingBytes::InMemory(payload) => Arc::unwrap_or_clone(payload),
            WaitingBytes::OnDisk(spilled) => match self.read_back(spilled) {
                Ok(payload) => payload,
                Err(error) => {
                    crate::log_warning!(
                        "[background validation] {error}: the block at height {height} is asked of the peers again"
                    );
                    self.stop_writing_ahead();
                    self.book()
                        .want_anew(height, waiting.block_hash, waiting.refused_by);
                    return None;
                }
            },
        };
        Some(DeliveredBlock {
            height,
            block_hash: waiting.block_hash,
            payload,
            peer: waiting.peer,
            refused_by: waiting.refused_by,
        })
    }

    /// The bytes at `spilled`, read with the book free: the lender never waits for the disk.
    fn read_back(&self, spilled: SpilledBlock) -> Result<Vec<u8>, SpillError> {
        let spill = self.book().spill.as_ref().map(|held| held.spill.clone());
        match spill {
            Some(spill) => spill.read(spilled),
            None => Err(SpillError {
                path: std::path::PathBuf::new(),
                operation: "reading a block after the end of its download",
                kind: std::io::ErrorKind::NotFound,
            }),
        }
    }
}

/// The thread that writes the blocks ahead, and the spill it writes to: both last as long as one
/// download of the borrower.
#[derive(Debug)]
pub(crate) struct AheadWriter {
    loan: LentBlocks,
    spill: SharedSpill,
    /// `None` when the system gave no thread: the blocks then stay in memory.
    thread: Option<JoinHandle<()>>,
}

impl AheadWriter {
    /// Starts to write to `spill` the blocks of `loan` past its budget of memory.
    pub(crate) fn start(loan: &LentBlocks, spill: BlockSpill) -> AheadWriter {
        let spill = SharedSpill::new(spill);
        loan.start_writing_ahead(spill.clone());
        let written_loan = loan.clone();
        let written_spill = spill.clone();
        let started = thread::Builder::new()
            .name(WRITER_THREAD_NAME.to_owned())
            .spawn(move || write_blocks_ahead(&written_loan, &written_spill));
        let thread = match started {
            Ok(thread) => Some(thread),
            Err(error) => {
                crate::log_warning!(
                    "[background validation] no thread to write the blocks received ahead: {error}; they stay in memory, and fewer are asked for at once"
                );
                loan.stop_writing_ahead();
                None
            }
        };
        AheadWriter {
            loan: loan.clone(),
            spill,
            thread,
        }
    }

    /// From now on, it writes only the blocks that find no room in memory beside those in flight.
    pub(crate) fn fill_the_memory(&self) {
        self.loan.fill_the_memory();
    }

    /// The spill it writes to.
    pub(crate) fn spill(&self) -> &SharedSpill {
        &self.spill
    }
}

impl Drop for AheadWriter {
    fn drop(&mut self) {
        self.loan.stop_writing_ahead();
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            crate::log_warning!(
                "[background validation] the thread that writes the blocks received ahead panicked"
            );
        }
        self.loan.end_spill();
    }
}

/// Writes the blocks of `loan` past the budget to `spill`, until told to stop or the disk refuses
/// one.
fn write_blocks_ahead(loan: &LentBlocks, spill: &SharedSpill) {
    while let Some(next) = loan.next_to_write() {
        if let Err(error) = write_one(loan, spill, &next) {
            crate::log_warning!(
                "[background validation] {error}: the blocks received ahead stay in memory, and fewer are asked for at once"
            );
            loan.stop_writing_ahead();
        }
    }
}

fn write_one(
    loan: &LentBlocks,
    spill: &SharedSpill,
    next: &BlockToWrite,
) -> Result<(), SpillError> {
    let spilled = spill.write(&next.payload)?;
    match loan.note_written(next, spilled) {
        Written::StillWaiting => Ok(()),
        Written::NoLongerWaiting => spill.forget(spilled),
    }
}

#[cfg(test)]
mod slow_peers;
#[cfg(test)]
mod tests;
