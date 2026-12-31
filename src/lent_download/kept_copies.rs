//! The blocks an earlier run kept, waiting for their turn in the history's download: in memory up
//! to the spill's budget, in the spill past it.

use std::collections::BTreeMap;

use crate::block_spill::{SpillError, SpilledBlock};
use crate::lent_blocks::ahead::SharedSpill;

/// Where a kept block's bytes are.
#[derive(Debug)]
enum KeptCopy {
    InMemory(Vec<u8>),
    OnDisk(SpilledBlock),
}

/// The kept blocks, by height.
#[derive(Debug, Default)]
pub(super) struct KeptCopies {
    copies: BTreeMap<u32, KeptCopy>,
    /// The bytes of those in memory.
    memory_bytes: usize,
    /// Where those past its budget of memory go; `None`: all stay in memory.
    spill: Option<SharedSpill>,
}

impl KeptCopies {
    /// No block yet; those past the budget of `spill` will go there.
    pub(super) fn spilling_to(spill: SharedSpill) -> KeptCopies {
        KeptCopies {
            spill: Some(spill),
            ..KeptCopies::default()
        }
    }

    /// The bytes of the blocks in memory.
    pub(super) fn memory_bytes(&self) -> usize {
        self.memory_bytes
    }

    pub(super) fn contains(&self, height: u32) -> bool {
        self.copies.contains_key(&height)
    }

    /// The height of the lowest block.
    pub(super) fn lowest_height(&self) -> Option<u32> {
        self.copies.keys().next().copied()
    }

    /// Adds the block at `height`.
    ///
    /// # Errors
    ///
    /// [`SpillError`]: it had to go to the disk, which refused it.
    pub(super) fn add(&mut self, height: u32, payload: Vec<u8>) -> Result<(), SpillError> {
        let memory_with_it = self.memory_bytes.saturating_add(payload.len());
        let full_spill = self
            .spill
            .as_ref()
            .filter(|spill| memory_with_it > spill.memory_budget_bytes());
        let copy = if let Some(spill) = full_spill {
            KeptCopy::OnDisk(spill.write(&payload)?)
        } else {
            self.memory_bytes = memory_with_it;
            KeptCopy::InMemory(payload)
        };
        self.copies.insert(height, copy);
        Ok(())
    }

    /// Takes the bytes of the block at `height`; `None` when there is none, or they do not read
    /// back.
    pub(super) fn take(&mut self, height: u32) -> Option<Vec<u8>> {
        match self.copies.remove(&height)? {
            KeptCopy::InMemory(payload) => {
                self.memory_bytes = self.memory_bytes.saturating_sub(payload.len());
                Some(payload)
            }
            KeptCopy::OnDisk(spilled) => self.read_back(height, spilled),
        }
    }

    fn read_back(&self, height: u32, spilled: SpilledBlock) -> Option<Vec<u8>> {
        match self.spill.as_ref()?.read(spilled) {
            Ok(payload) => Some(payload),
            Err(error) => {
                crate::log_warning!(
                    "[background validation] {error}: the block at height {height}, kept from the last run, is asked of the peers again"
                );
                None
            }
        }
    }
}
