//! A pruned node writes its state once its files leave no more room for the blocks that come. No block goes before the state
//! after it is on the disk, and the other writes come too far apart for a small target.

use std::sync::Arc;

use super::{PruneRule, SyncPublication};
use crate::blocks_to_store::BlocksToStore;
use crate::storage::NodeStorage;
use crate::storage::prune::FilesTold;

/// The batches stored between the call for a write and the end of its pruning: the one being written then, and the one being validated.
const BATCHES_MEANWHILE: u64 = 2;

/// When the files of an active chain are to be pruned, whatever the pace of its writes.
pub(crate) struct RoomForBlocks<'session> {
    files: Arc<FilesTold>,
    rule: PruneRule<'session>,
    publication: Option<&'session SyncPublication>,
    most_bytes_meanwhile: u64,
    /// The top of the file that the last call was made for: it is still there while the state is written.
    asked_for_height: Option<u32>,
}

impl<'session> RoomForBlocks<'session> {
    /// `None` for a chain whose files nobody prunes on the way: it has no target, or keeps nothing of its blocks. An archive in `storage` chooses by itself
    /// what stays of them.
    pub(super) fn under(
        rule: PruneRule<'session>,
        publication: Option<&'session SyncPublication>,
        storage: Option<&NodeStorage>,
    ) -> Option<RoomForBlocks<'session>> {
        let has_a_target = rule.target.is_some_and(|target| !target.is_manual());
        let is_an_archive = storage.is_some_and(|storage| storage.archive_ledger().is_some());
        if !has_a_target || is_an_archive || rule.stored != BlocksToStore::Every {
            return None;
        }
        let batch_bytes = u64::try_from(rule.batch_bytes).unwrap_or(u64::MAX);
        Some(RoomForBlocks {
            files: Arc::default(),
            rule,
            publication,
            most_bytes_meanwhile: batch_bytes.saturating_mul(BATCHES_MEANWHILE),
            asked_for_height: None,
        })
    }

    /// Where the thread that writes the files tells what they take.
    pub(super) fn files(&self) -> Arc<FilesTold> {
        Arc::clone(&self.files)
    }

    /// Whether the state is to be written after the block at `tip_height`: the files are about to pass their target, and one may go. Asked once for
    /// each file.
    pub(crate) fn is_gone_at(&mut self, tip_height: u32) -> bool {
        let Some(target) = self.rule.target else {
            return false;
        };
        let usage_soon = self
            .files
            .usage_bytes()
            .saturating_add(self.most_bytes_meanwhile);
        if usage_soon <= self.rule.own_target_bytes(target) {
            return false;
        }
        // What an index or a wallet has not read stays, whatever it takes.
        let prune_lock = self
            .publication
            .and_then(|publication| publication.chain.prune_lock());
        let first_file_height = self.files.first_file_height();
        let may_go = self
            .rule
            .bounds_at(tip_height, prune_lock)
            .is_some_and(|bounds| first_file_height <= bounds.last_prunable_height);
        if !may_go || self.asked_for_height == Some(first_file_height) {
            return false;
        }
        self.asked_for_height = Some(first_file_height);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::RoomForBlocks;
    use crate::arguments::PruneTarget;
    use crate::blocks_to_store::BlocksToStore;
    use crate::storage::prune::{FilesTold, MIN_BLOCKS_TO_KEEP};
    use crate::sync::PruneRule;

    const TARGET_BYTES: u64 = 1_000_000;
    const BATCH_BYTES: usize = 100_000;
    /// What the files take when two more batches fill the target.
    const NEARLY_FULL_BYTES: u64 = 800_001;
    const PRUNE_AFTER_HEIGHT: u32 = 1_000;
    const FIRST_FILE_HEIGHT: u32 = 2_000;
    const HEIGHT_WHERE_IT_GOES: u32 = FIRST_FILE_HEIGHT + MIN_BLOCKS_TO_KEEP;

    fn rule(target: Option<PruneTarget>, stored: BlocksToStore) -> PruneRule<'static> {
        PruneRule {
            target,
            after_height: PRUNE_AFTER_HEIGHT,
            stored,
            batch_bytes: BATCH_BYTES,
            share: None,
        }
    }

    fn room_under(rule: PruneRule<'static>) -> Option<RoomForBlocks<'static>> {
        RoomForBlocks::under(rule, None, None)
    }

    /// The room of a chain whose files take `usage_bytes`, the first one ending at `first_file_height`.
    fn room_of(usage_bytes: u64, first_file_height: u32) -> RoomForBlocks<'static> {
        let target = Some(PruneTarget::of_bytes(TARGET_BYTES));
        let mut room = room_under(rule(target, BlocksToStore::Every)).unwrap();
        room.files = FilesTold::taking(usage_bytes, first_file_height).into();
        room
    }

    #[test]
    fn passing_the_state_is_called_for_once_a_file_may_go() {
        let mut room = room_of(NEARLY_FULL_BYTES, FIRST_FILE_HEIGHT);

        assert!(!room.is_gone_at(HEIGHT_WHERE_IT_GOES - 1));
        assert!(room.is_gone_at(HEIGHT_WHERE_IT_GOES));
    }

    /// The state is written beside the validation: the next batch finds the file still there.
    #[test]
    fn breaking_one_file_does_not_call_for_two_writes() {
        let mut room = room_of(NEARLY_FULL_BYTES, FIRST_FILE_HEIGHT);
        assert!(room.is_gone_at(HEIGHT_WHERE_IT_GOES));

        assert!(!room.is_gone_at(HEIGHT_WHERE_IT_GOES + 1));

        room.files = FilesTold::taking(NEARLY_FULL_BYTES, FIRST_FILE_HEIGHT + 1).into();
        assert!(room.is_gone_at(HEIGHT_WHERE_IT_GOES + 1));
    }

    #[test]
    fn neutral_files_well_under_their_target_call_for_nothing() {
        let mut room = room_of(NEARLY_FULL_BYTES - 1, FIRST_FILE_HEIGHT);

        assert!(!room.is_gone_at(HEIGHT_WHERE_IT_GOES));
    }

    /// Under this height nothing is pruned, whatever the files take.
    #[test]
    fn inverse_the_first_blocks_of_a_chain_call_for_nothing() {
        let mut room = room_of(2 * TARGET_BYTES, 10);

        assert!(!room.is_gone_at(PRUNE_AFTER_HEIGHT));
        assert!(room.is_gone_at(PRUNE_AFTER_HEIGHT + 1));
    }

    /// Without a target, or for a history that keeps none of its blocks, nobody looks after the room.
    #[test]
    fn derived_a_chain_that_nobody_prunes_on_the_way_has_no_room_to_look_after() {
        let history = BlocksToStore::StillRead {
            before_each_write: 6,
            every_from_height: 5_000,
        };
        let target = Some(PruneTarget::of_bytes(TARGET_BYTES));

        assert!(room_under(rule(None, BlocksToStore::Every)).is_none());
        assert!(room_under(rule(Some(PruneTarget::manual()), BlocksToStore::Every)).is_none());
        assert!(room_under(rule(target, history)).is_none());
    }
}
