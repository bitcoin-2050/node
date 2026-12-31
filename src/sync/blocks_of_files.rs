//! The blocks of the files that the operator gives (`-loadblock`). A pass reads where they are those that it connects. It stores at once the others, which come
//! after a hole or are on another branch: the files may be gone at the next start.

use std::sync::Arc;

use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry};
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::chain::ChainTip;

use super::{Session, SyncError, ValidatedBlocks, ValidatorSlot, tip_at};
use crate::block_rules::{ReceiptRefusal, contextual_facts_along};
use crate::chain::ChainName;
use crate::header_rules::network_parameters_of;
use crate::receipt_check::{CopyRefusal, ExpectedBlock, ReceivedCopy, check_copy_on_receipt};
use crate::state::UtxoState;
use crate::storage::NodeStorage;
use crate::storage::block_index::{BlockIndex, BlockIndexEntry};
use crate::storage::imported_blocks::{ImportedBlocks, ImportedPlace};

/// A block of the files that the node does not hold, and whose header it knows.
#[derive(Debug, Clone, Copy)]
struct BlockToStore {
    height: u32,
    block_hash: BlockHash,
    place: ImportedPlace,
    /// The node has had it, and pruned it.
    was_held: bool,
}

/// The headers that lead to a block, read back in the index from its parent.
struct AncestryInIndex<'index> {
    index: &'index BlockIndex,
    parent: BlockIndexEntry,
}

impl HeaderAncestry for AncestryInIndex<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let mut entry = self.parent;
        while entry.height > height.value() {
            entry = self.index.entry(&entry.header.previous_block_hash)?;
        }
        (entry.height == height.value()).then(|| AncestorHeader::from_header(&entry.header))
    }
}

impl Session<'_> {
    /// Validates the blocks of `header_chain` from `first_height` to `tip`; the blocks of the files that this does not connect are in the storage after it.
    pub(super) fn validate_with_the_files<Set: UtxoState>(
        &mut self,
        slot: &mut ValidatorSlot<'_, Set>,
        header_chain: &HeaderChain,
        first_height: u32,
        tip: ChainTip,
    ) -> Result<ValidatedBlocks, SyncError> {
        if self.imported_blocks.is_empty() {
            return self.validate_in_segments(slot, header_chain, first_height, tip);
        }
        let start = tip_at(header_chain, first_height.saturating_sub(1))?;
        let last_held = self.end_of_own_blocks(start, header_chain).unwrap_or(start);
        let connected = first_height..=last_held.height.min(tip.height);
        self.store_blocks_of_files(|block| {
            !connected.contains(&block.height)
                || header_chain.hash_at(block.height) != Some(block.block_hash)
        })?;
        let validated = self.validate_in_segments(slot, header_chain, first_height, tip)?;
        if validated.tip.height < *connected.end() {
            // One of them does not read, or breaks a rule: those after it come after a hole too.
            let not_reached = validated.tip.height.saturating_add(1)..=*connected.end();
            self.store_blocks_of_files(|block| not_reached.contains(&block.height))?;
        }
        Ok(validated)
    }

    /// Stores the blocks of the files, in a pass that connects none: it ends where it began, at `last_validated_height`.
    ///
    /// # Errors
    ///
    /// Those of [`Session::validate_with_the_files`] for the files.
    pub(super) fn store_the_files_and_stay_at(
        &mut self,
        header_chain: &HeaderChain,
        last_validated_height: u32,
    ) -> Result<ValidatedBlocks, SyncError> {
        self.store_blocks_of_files(|_block| true)?;
        tip_at(header_chain, last_validated_height).map(ValidatedBlocks::up_to)
    }

    /// Stores the blocks of the files that `is_wanted` says, among those whose header the node knows and that it does not hold.
    ///
    /// # Errors
    ///
    /// [`SyncError::StopRequested`]: the node stops before the last one. [`SyncError::Storage`]: the disk refuses one.
    fn store_blocks_of_files(
        &mut self,
        is_wanted: impl Fn(&BlockToStore) -> bool,
    ) -> Result<(), SyncError> {
        let imported = Arc::clone(&self.imported_blocks);
        let not_held = |storage: &NodeStorage| blocks_not_held(&imported, storage.index());
        let mut blocks = self.storage.as_ref().map_or_default(not_held);
        blocks.retain(is_wanted);
        if blocks.is_empty() {
            return Ok(());
        }
        crate::log_info!(
            "Storing {} blocks of the files that nothing connects yet...",
            blocks.len()
        );
        let mut stored_count = 0_usize;
        for block in &blocks {
            if self.is_node_stopping() {
                return Err(self.stop_with_everything_written());
            }
            if block.was_held && !self.has_room_for_old_blocks() {
                continue;
            }
            if self.store_block_of_a_file(&imported, block)? {
                stored_count = stored_count.saturating_add(1);
            }
        }
        if let Some(storage) = self.storage.as_mut() {
            storage.flush().map_err(SyncError::Storage)?;
        }
        crate::log_info!("Stored {stored_count} of them.");
        Ok(())
    }

    /// Whether a block that the node has pruned may come back. One that prunes by itself would take it away again once its files are over their target.
    fn has_room_for_old_blocks(&self) -> bool {
        let Some(target) = self.options.prune else {
            return true;
        };
        let usage_bytes = self.storage.as_ref().map(NodeStorage::current_usage_bytes);
        usage_bytes.is_none_or(|usage_bytes| usage_bytes < target.bytes())
    }

    fn is_node_stopping(&self) -> bool {
        self.publication.as_ref().is_some_and(|publication| {
            publication.requests.is_stop_asked() || publication.chain.is_shutting_down()
        })
    }

    /// Whether `block`, read and checked as the copy of a peer, is stored: one that is damaged is told, and left out.
    fn store_block_of_a_file(
        &mut self,
        imported: &ImportedBlocks,
        block: &BlockToStore,
    ) -> Result<bool, SyncError> {
        let chain = self.request.chain;
        let Some(storage) = self.storage.as_mut() else {
            return Ok(false);
        };
        let block_bytes = imported.read(block.place).map_err(SyncError::Storage)?;
        match checked_copy(block_bytes, block, chain, storage) {
            Ok(copy) => {
                let transactions = &copy.decoded.block().transactions;
                let transaction_count = u32::try_from(transactions.len()).unwrap_or(u32::MAX);
                storage
                    .store_block(&block.block_hash, &copy.bytes, transaction_count)
                    .map_err(SyncError::Storage)?;
                Ok(true)
            }
            Err(refusal) => {
                crate::log_warning!(
                    "Block {} at height {} of the files is left out: {refusal}",
                    block.block_hash,
                    block.height
                );
                Ok(false)
            }
        }
    }
}

/// The blocks of the files whose header is in `index`, and that are not in the storage, the lowest first.
fn blocks_not_held(imported: &ImportedBlocks, index: &BlockIndex) -> Vec<BlockToStore> {
    let mut blocks = Vec::new();
    for (block_hash, place) in imported.places() {
        let Some(entry) = index.entry(&block_hash) else {
            continue;
        };
        if entry.block_position.is_none() {
            blocks.push(BlockToStore {
                height: entry.height,
                block_hash,
                place,
                was_held: entry.transaction_count > 0,
            });
        }
    }
    blocks.sort_unstable_by_key(|block| (block.height, block.block_hash));
    blocks
}

fn checked_copy(
    block_bytes: Vec<u8>,
    block: &BlockToStore,
    chain: ChainName,
    storage: &NodeStorage,
) -> Result<ReceivedCopy, CopyRefusal> {
    let unknown_parent = ReceiptRefusal::UnknownParent {
        height: block.height,
    };
    let index = storage.index();
    let parent = index
        .entry(&block.block_hash)
        .and_then(|entry| index.entry(&entry.header.previous_block_hash))
        .ok_or(CopyRefusal::RuleBroken(unknown_parent))?;
    let ancestry = AncestryInIndex { index, parent };
    let network = network_parameters_of(chain);
    let facts = contextual_facts_along(&ancestry, network, block.height)
        .map_err(CopyRefusal::RuleBroken)?;
    let expected = ExpectedBlock {
        chain,
        height: block.height,
        block_hash: block.block_hash,
        contextual: Some(facts),
    };
    check_copy_on_receipt(block_bytes, &expected)
}
