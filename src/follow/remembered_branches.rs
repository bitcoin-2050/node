//! The branches that the block index remembers from the starts before: a block given or announced
//! once, off the active chain, is still known.

use bitcoin2050_primitives::BlockHash;

use super::{Follower, NO_PEER};
use crate::chain_work::ChainWork;
use crate::header_tree::{TreeHeader, TreeStatus};
use crate::state::UtxoState;
use crate::storage::block_index::{BlockIndexEntry, BlockValidity};

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Puts the branches of the block index back in the tree, each block after its parent.
    ///
    /// A block that failed in an earlier start, and that the operator did not refuse, stays out of
    /// the tree: a peer that gives it again has it judged again, since the fault may have been the
    /// machine's. It is only shown.
    pub(super) fn remember_branches(&mut self) {
        let Some(storage) = self.session.storage.as_ref() else {
            return;
        };
        let known = storage
            .index()
            .entries_of_shared_heights(self.active.tip_height());
        for entry in known {
            let block_hash = entry.block_hash();
            if self.active.height_of(&block_hash).is_none() {
                self.remember(block_hash, &entry);
            }
        }
    }

    fn remember(&mut self, block_hash: BlockHash, known: &BlockIndexEntry) {
        let parent_hash = known.header.previous_block_hash;
        let failed_parent = self.false_blocks.before_this_start(&parent_hash);
        let parent_work = failed_parent.map(|parent| parent.chain_work).or_else(|| {
            let (_, chain_work) = self.height_and_work_of(&parent_hash)?;
            Some(chain_work)
        });
        // An index cut short by a crash may hold a block without its parent: nothing leads to it.
        let Some(parent_work) = parent_work else {
            return;
        };
        let is_refused = self.session.invalid_blocks.contains(&block_hash)
            || self
                .tree
                .get(&parent_hash)
                .is_some_and(|parent| parent.status == TreeStatus::Invalid);
        let has_failed = failed_parent.is_some() || known.validity == BlockValidity::Failed;
        let status = if is_refused || has_failed {
            TreeStatus::Invalid
        } else {
            TreeStatus::Valid
        };
        let entry = TreeHeader {
            header: known.header,
            height: known.height,
            chain_work: parent_work.saturating_add(ChainWork::of_bits(known.header.bits)),
            status,
            announced_by: None,
        };
        if status == TreeStatus::Invalid {
            self.chain_alarms
                .best_refused
                .note(block_hash, entry.chain_work);
        }
        if known.block_position.is_some() {
            self.connectable.note_beside_the_chain(block_hash);
        }
        if has_failed && !is_refused {
            self.false_blocks.note_before_this_start(block_hash, entry);
            return;
        }
        match held_as(known) {
            HeldAs::Header => {
                // Nothing leads any more to those that come after one without a place.
                self.tree.insert(entry).ok();
            }
            HeldAs::BlockPruned => self.tree.insert_proven(entry),
            HeldAs::Block => {
                self.tree.insert_past_the_bound(entry);
                if status == TreeStatus::Valid {
                    self.note_stored_side_block(block_hash, NO_PEER);
                }
            }
        }
    }
}

/// What the node has of a block off its chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldAs {
    /// Its header alone, which cost its sender nothing: only so many are kept.
    Header,
    /// Its header, and the word that it was connected once. A node that starts far behind where it was has as many of them as its chain is long, and has to
    /// connect them all again: whoever follows the chain asks whether its last block is one of them.
    BlockPruned,
    /// The whole block.
    Block,
}

fn held_as(known: &BlockIndexEntry) -> HeldAs {
    if known.block_position.is_some() {
        HeldAs::Block
    } else if known.validity == BlockValidity::Scripts {
        HeldAs::BlockPruned
    } else {
        HeldAs::Header
    }
}

#[cfg(test)]
mod tests {
    use super::{HeldAs, held_as};
    use crate::storage::block_index::{BlockIndexEntry, BlockPosition, BlockValidity};
    use crate::test_blocks::genesis_header;

    const SOMEWHERE: BlockPosition = BlockPosition {
        file_number: 0,
        data_offset_bytes: 8,
    };

    fn known(validity: BlockValidity, block_position: Option<BlockPosition>) -> BlockIndexEntry {
        BlockIndexEntry {
            height: 0,
            header: genesis_header(),
            validity,
            transaction_count: 1,
            block_position,
            undo_position: None,
        }
    }

    /// Bounded like the headers that anybody sends, those after the first sixteen thousand would be forgotten, and what a wallet read of them with them.
    #[test]
    fn breaking_a_block_connected_once_and_pruned_since_is_no_header_alone() {
        assert_eq!(
            held_as(&known(BlockValidity::Scripts, None)),
            HeldAs::BlockPruned
        );
    }

    #[test]
    fn neutral_a_header_whose_block_was_never_connected_counts_among_the_others() {
        for validity in [
            BlockValidity::Header,
            BlockValidity::Transactions,
            BlockValidity::Failed,
        ] {
            assert_eq!(
                held_as(&known(validity, None)),
                HeldAs::Header,
                "{validity:?}"
            );
        }
    }

    #[test]
    fn passing_a_block_that_the_files_hold_is_one_whatever_was_checked_of_it() {
        for validity in [BlockValidity::Header, BlockValidity::Scripts] {
            let held = known(validity, Some(SOMEWHERE));
            assert_eq!(held_as(&held), HeldAs::Block, "{validity:?}");
        }
    }
}
