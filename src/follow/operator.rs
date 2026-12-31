//! What the operator asks of the chain itself: to refuse a block, to take it back, to prefer one of
//! two chains of as much work, and to look at a header given by hand.

use std::collections::HashSet;

use bitcoin2050_primitives::{BlockHash, BlockHeader};

use super::connectable_blocks::BranchFault;
use super::interfaces::{INVALID_PARENT_REASON, header_reason};
use super::{FollowError, Follower, LeftBlocks, NO_PEER};
use crate::chain_work::ChainWork;
use crate::chainstate_share::ChainstatesPhase;
use crate::coins_cache::WriteCause;
use crate::genesis::GENESIS_HEIGHT;
use crate::header_tree::{Branch, TreeHeader, TreeStatus};
use crate::last_blocks_check::{CheckMeans, LastBlocks, LastBlocksCheck, reach_of_the_check};
use crate::services::requests::{ChainCommand, ChainOrder, ChainRefusal, answer_caller};
use crate::snapshot_chainstates::{read_snapshot_marker, read_state_base};
use crate::state::UtxoState;
use crate::storage::block_index::BlockValidity;
use crate::sync::SyncError;

/// The reason for a header that is known, and refused.
const KNOWN_INVALID_REASON: &str = "duplicate-invalid";

/// An order obeyed or refused: answered once the best chain is active again.
pub(super) struct ObeyedOrder {
    command: ChainCommand,
    outcome: Result<(), ChainRefusal>,
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Obeys the orders that wait. The activation of the best chain follows, then
    /// [`Self::answer_chain_commands`].
    pub(super) fn obey_chain_commands(&mut self) -> Result<Vec<ObeyedOrder>, FollowError> {
        let mut obeyed = Vec::new();
        for command in self.take_waiting_chain_commands() {
            let outcome = match command.order {
                ChainOrder::SubmitHeader(header) => self.take_submitted_header(&header),
                ChainOrder::Invalidate(block_hash) => self.invalidate(&block_hash)?,
                ChainOrder::Reconsider(block_hash) => self.reconsider(&block_hash),
                ChainOrder::Prefer(block_hash) => self.prefer(&block_hash),
            };
            obeyed.push(ObeyedOrder { command, outcome });
        }
        Ok(obeyed)
    }

    /// Answers the orders obeyed: whoever gave them may ask for the chain at once.
    pub(super) fn answer_chain_commands(&mut self, obeyed: Vec<ObeyedOrder>) {
        if obeyed.is_empty() {
            return;
        }
        self.settle_blocks_taken_back();
        self.refresh_warnings();
        self.publish_off_chain();
        for ObeyedOrder { command, outcome } in obeyed {
            answer_caller(&command.reply, outcome);
        }
    }

    /// Checks again the last blocks, as the start does; whether all of them were looked at and
    /// hold. Why not is in the log.
    pub(super) fn verify_chain(&self, check: LastBlocksCheck) -> bool {
        match self.why_the_last_blocks_are_not_sure(check) {
            None => {
                crate::log_info!(
                    "Verification: No coin database inconsistencies in the last blocks"
                );
                true
            }
            Some(reason) => {
                crate::log_error!("Verification error: {reason}");
                false
            }
        }
    }

    fn why_the_last_blocks_are_not_sure(&self, check: LastBlocksCheck) -> Option<String> {
        let nothing_to_read = || Some("no chain to check".to_owned());
        let (Some(tip), Some(validator)) = (self.active.tip_as_chain_tip(), &self.validator) else {
            return nothing_to_read();
        };
        let (Some(storage), Some(persistence)) = (&self.session.storage, self.session.persistence)
        else {
            return nothing_to_read();
        };
        let state_base = match read_state_base(persistence) {
            Ok(state_base) => state_base,
            Err(error) => return Some(error.to_string()),
        };
        let history = self.session.served.history().blocks();
        let last_blocks = LastBlocks {
            chain: self.session.request.chain,
            tip,
            set: validator.set(),
            storage,
            history: history.as_deref(),
            state_base,
        };
        let coins_cache = self.session.options.coins_cache;
        let means = CheckMeans {
            memory_bytes: usize::try_from(coins_cache.bytes()).unwrap_or(usize::MAX),
            verifier: self.verifier,
            assembly: self.session.options.assembly,
        };
        match reach_of_the_check(&last_blocks, check, &means) {
            Ok(reach) => reach.left_out(),
            Err(corrupted) => Some(corrupted.to_string()),
        }
    }

    fn take_submitted_header(&mut self, header: &BlockHeader) -> Result<(), ChainRefusal> {
        let parent_hash = header.previous_block_hash;
        if !self.is_in_the_index(&parent_hash) {
            return Err(ChainRefusal::UnknownParent { parent_hash });
        }
        let block_hash = header.block_hash();
        let is_known_invalid = self.session.invalid_blocks.contains(&block_hash)
            || self
                .tree
                .get(&block_hash)
                .is_some_and(|known| known.status == TreeStatus::Invalid);
        if is_known_invalid {
            return Err(ChainRefusal::Header {
                reason: KNOWN_INVALID_REASON.to_owned(),
            });
        }
        if self.follows_a_false_block(&parent_hash) {
            return Err(ChainRefusal::Header {
                reason: INVALID_PARENT_REASON.to_owned(),
            });
        }
        let before = self.tree_moment();
        self.accept_header_from(None, header)
            .map_err(|error| ChainRefusal::Header {
                reason: header_reason(&error),
            })?;
        self.publish_added_header(&block_hash, before);
        Ok(())
    }

    /// Refuses the block `block_hash` and all that follows it, now and after each start. The state is
    /// written without them first: a power cut leaves a node that never saw the order, or one that
    /// obeys it.
    fn invalidate(
        &mut self,
        block_hash: &BlockHash,
    ) -> Result<Result<(), ChainRefusal>, FollowError> {
        if !self.is_in_the_index(block_hash) {
            return Ok(Err(ChainRefusal::UnknownBlock));
        }
        if let Some(height) = self.active.height_of(block_hash) {
            if height == GENESIS_HEIGHT {
                // Every chain starts there: there is nothing to go back to.
                return Ok(Ok(()));
            }
            if let Some(missing) = self.first_block_not_to_be_undone(height) {
                return Ok(Err(missing));
            }
            self.disconnect_down_to(height.saturating_sub(1), LeftBlocks::Refused)?;
            // Before another chain takes their place: the mempool keeps what the next block after
            // these would take.
            self.bring_back_payments_of_left_blocks()?;
            self.tell_tip_taken_back();
            self.write_state(WriteCause::Checkpoint)?;
            if let Some(tip) = self.active.tip() {
                self.session.pool.note_tip_time(tip.header.time);
            }
        }
        if let Err(refusal) = self.refuse(block_hash) {
            return Ok(Err(refusal));
        }
        crate::log_warning!(
            "block {block_hash} is refused by the operator, with all that follows it"
        );
        Ok(Ok(()))
    }

    /// Refuses `block_hash` and all that follows it, now and after the next start. The header of a block beside the chain may
    /// not be on the disk yet: it goes there first, or a power cut would leave an order on a block that the next start does not
    /// know.
    fn refuse(&mut self, block_hash: &BlockHash) -> Result<(), ChainRefusal> {
        self.session
            .flush_storage()
            .map_err(|error| ChainRefusal::NotKept(error.to_string()))?;
        self.session
            .invalidated_blocks
            .add(*block_hash)
            .map_err(|error| ChainRefusal::NotKept(error.to_string()))?;
        self.mark_invalid(block_hash);
        if let Some(storage) = self.session.storage.as_mut() {
            storage.note_refused(block_hash);
        }
        Ok(())
    }

    /// The first block from the tip down to `last_height` that the files cannot take back out of the
    /// coins: it was pruned, or came before the snapshot that the node started from.
    fn first_block_not_to_be_undone(&self, last_height: u32) -> Option<ChainRefusal> {
        let height = self.highest_block_not_kept(last_height)?;
        Some(ChainRefusal::NotOnTheDisk { height })
    }

    /// The height of that block.
    fn highest_block_not_kept(&self, last_height: u32) -> Option<u32> {
        let storage = self.session.storage.as_ref()?;
        let mut heights = (last_height..=self.active.tip_height()).rev();
        heights.find(|height| {
            let block_hash = self.active.hash_at(*height);
            block_hash.is_some_and(|block_hash| !storage.can_disconnect(&block_hash))
        })
    }

    /// Whether the chain can go back to where `branch`, a better one, leaves it. Asked before any block is taken back.
    ///
    /// While the history under a snapshot is not validated, nothing says that a branch which leaves under it is valid up to
    /// there: it is left aside until then ([`Follower::take_up_what_was_left_under_the_snapshot`]).
    ///
    /// # Errors
    ///
    /// [`FollowError::OutOfReach`], and a snapshot marker that does not read.
    pub(super) fn goes_back_to_the_fork_of(
        &mut self,
        branch: &Branch,
    ) -> Result<bool, FollowError> {
        let fork_height = branch.fork_height;
        let Some(height_not_kept) = self.highest_block_not_kept(fork_height.saturating_add(1))
        else {
            return Ok(true);
        };
        if !self.is_under_an_unvalidated_snapshot(fork_height)? {
            return Err(FollowError::OutOfReach {
                fork_height,
                height_not_kept,
            });
        }
        crate::log_warning!(
            "[snapshot] a branch of more work leaves the chain at height {fork_height}, under the snapshot, whose history is not validated yet: it is left aside"
        );
        let block_hashes: Vec<BlockHash> = branch.blocks.iter().map(|(hash, _)| *hash).collect();
        self.connectable
            .give_up(&block_hashes, BranchFault::UnderTheSnapshot);
        Ok(false)
    }

    /// Whether the chain of most work that the node knows is one of those left aside under the snapshot.
    pub(super) fn is_a_better_branch_left_aside(&self) -> bool {
        if !self.connectable.leaves_some_under_the_snapshot() {
            return false;
        }
        let best_header = self.tree.most_work_above(self.active.tip_work());
        let best_branch = best_header.and_then(|best| self.tree.branch_to(&best, &self.active));
        best_branch.is_some_and(|branch| {
            let mut block_hashes = branch.blocks.iter().map(|(block_hash, _)| block_hash);
            block_hashes.any(|block_hash| self.connectable.is_left_under_the_snapshot(block_hash))
        })
    }

    /// The branches left aside under the snapshot are candidates again once the history there is validated.
    pub(super) fn take_up_what_was_left_under_the_snapshot(&mut self) {
        if self.connectable.leaves_some_under_the_snapshot()
            && self.is_history_validated_since_the_start()
        {
            self.connectable
                .take_up_those_under_the_snapshot(&self.tree, &self.active);
        }
    }

    /// Whether the history under the snapshot was validated since the node started: its marker stays until the next start.
    fn is_history_validated_since_the_start(&self) -> bool {
        let share = self.session.chainstate_share.as_ref();
        share.is_some_and(|share| share.phase() == ChainstatesPhase::SingleChainstate)
    }

    fn is_under_an_unvalidated_snapshot(&self, height: u32) -> Result<bool, FollowError> {
        if self.is_history_validated_since_the_start() {
            return Ok(false);
        }
        let Some(persistence) = self.session.persistence else {
            return Ok(false);
        };
        let base_block_hash = read_snapshot_marker(persistence)
            .map_err(|error| FollowError::Sync(SyncError::Chainstates(error)))?;
        let base_height = base_block_hash.and_then(|hash| self.active.height_of(&hash));
        Ok(base_height.is_some_and(|base_height| height < base_height))
    }

    /// Holds nothing any more against the block `block_hash`, those before it and those after it: the
    /// best chain among them is judged again. Another chain that leaves theirs stays refused.
    ///
    /// The bytes of a block that broke a rule were not kept, and are asked of the peers again: where blocks cost no work, anybody
    /// would fill the disk with them.
    fn reconsider(&mut self, block_hash: &BlockHash) -> Result<(), ChainRefusal> {
        if !self.is_in_the_index(block_hash) {
            return self.take_back_the_order_on_an_unknown_block(block_hash);
        }
        let ancestors = self.ancestors_off_the_active_chain(block_hash);
        let other_chains = self.other_chains_refused(&ancestors, block_hash);
        let mut family = ancestors;
        family.extend(self.with_descendants(block_hash));
        // Before the block that they were refused with is taken back: a stop in between forgets none of them.
        for first_block in &other_chains {
            self.refuse(first_block)?;
        }
        self.session
            .invalidated_blocks
            .remove(&family)
            .map_err(|error| ChainRefusal::NotKept(error.to_string()))?;
        self.chain_alarms.best_refused.forget(&family);
        for member in &family {
            self.session.invalid_blocks.remove(member);
            self.false_blocks.note_taken_back(member);
            if let Some(storage) = self.session.storage.as_mut() {
                storage.note_no_longer_refused(member);
            }
            self.put_back_in_tree(member);
        }
        Ok(())
    }

    /// Forgets the order that refuses `block_hash`, a block whose header was lost while its order was kept. Nothing of it is judged
    /// again: the node takes it as any other when it comes.
    fn take_back_the_order_on_an_unknown_block(
        &mut self,
        block_hash: &BlockHash,
    ) -> Result<(), ChainRefusal> {
        if !self.session.invalidated_blocks.contains(block_hash) {
            return Err(ChainRefusal::UnknownBlock);
        }
        self.session
            .invalidated_blocks
            .remove(&[*block_hash])
            .map_err(|error| ChainRefusal::NotKept(error.to_string()))?;
        self.session.invalid_blocks.remove(block_hash);
        Ok(())
    }

    /// The first block of each chain that was refused with one of `ancestors`, the blocks before `block_hash`, and that does not lead
    /// to `block_hash`. One that broke a rule itself is known as such already.
    fn other_chains_refused(
        &self,
        ancestors: &[BlockHash],
        block_hash: &BlockHash,
    ) -> Vec<BlockHash> {
        let Some(first_refused) = ancestors.iter().find(|ancestor| self.is_refused(ancestor))
        else {
            return Vec::new();
        };
        let leading_there: HashSet<&BlockHash> = ancestors.iter().chain([block_hash]).collect();
        let mut first_blocks = self.with_descendants(first_refused);
        first_blocks.retain(|follower| {
            let leaves_the_ancestors = self.header_of(follower).is_some_and(|header| {
                header.previous_block_hash != *block_hash
                    && leading_there.contains(&header.previous_block_hash)
            });
            leaves_the_ancestors && !leading_there.contains(follower) && !self.has_failed(follower)
        });
        first_blocks
    }

    /// Of the blocks taken back by the orders just obeyed, those that would be connected, were their
    /// bytes at hand, are still held for false until they are judged again.
    fn settle_blocks_taken_back(&mut self) {
        let mut false_blocks = std::mem::take(&mut self.false_blocks);
        false_blocks.settle(|block_hash| {
            self.height_and_work_of(block_hash)
                .is_some_and(|(_, chain_work)| {
                    self.connectable
                        .is_before_the_tip(block_hash, chain_work, &self.active)
                })
        });
        self.false_blocks = false_blocks;
    }

    /// Whether a block after `parent_hash`, given by hand, is refused for that block or for one before
    /// it, which broke a rule when it was judged last.
    pub(super) fn follows_a_false_block(&self, parent_hash: &BlockHash) -> bool {
        if self.false_blocks.is_empty() {
            return false;
        }
        let ancestors = self.ancestors_off_the_active_chain(parent_hash);
        let mut parent_and_before = ancestors.iter().chain([parent_hash]);
        parent_and_before.any(|block_hash| self.false_blocks.contains(block_hash))
    }

    /// Whether `block_hash` is refused, by itself or with a block before it.
    fn is_refused(&self, block_hash: &BlockHash) -> bool {
        self.is_refused_in_the_tree(block_hash) || self.has_failed(block_hash)
    }

    pub(super) fn is_refused_in_the_tree(&self, block_hash: &BlockHash) -> bool {
        self.tree
            .get(block_hash)
            .is_some_and(|entry| entry.status == TreeStatus::Invalid)
    }

    /// Whether `block_hash`, a block given again, stays refused without a new verdict: with one that comes before it, or by itself. One that broke a
    /// rule before the last start and whose data is gone is judged again: the fault may have been the machine's.
    pub(super) fn stays_refused(&self, block_hash: &BlockHash) -> bool {
        if self.header_of(block_hash).is_none() {
            return false;
        }
        let ancestors = self.ancestors_off_the_active_chain(block_hash);
        if ancestors.iter().any(|ancestor| self.is_refused(ancestor)) {
            return true;
        }
        let is_kept_as_failed = self.has_failed(block_hash) && self.has_data(block_hash);
        is_kept_as_failed || self.is_refused_in_the_tree(block_hash)
    }

    /// Whether the files hold something against `block_hash` itself.
    fn has_failed(&self, block_hash: &BlockHash) -> bool {
        let storage = self.session.storage.as_ref();
        let known = storage.and_then(|storage| storage.index().entry(block_hash));
        known.is_some_and(|known| known.validity == BlockValidity::Failed)
    }

    fn prefer(&mut self, block_hash: &BlockHash) -> Result<(), ChainRefusal> {
        if !self.is_in_the_index(block_hash) {
            return Err(ChainRefusal::UnknownBlock);
        }
        let ancestors = self.ancestors_off_the_active_chain(block_hash);
        // Only `reconsiderblock` takes back what was refused.
        let follows_a_refused_one = ancestors.iter().any(|ancestor| self.is_refused(ancestor));
        if !follows_a_refused_one && self.tree.get(block_hash).is_none() {
            for ancestor in &ancestors {
                self.put_back_in_tree(ancestor);
            }
            self.put_back_in_tree(block_hash);
        }
        // A block that comes later takes its place in the order they come, whatever was asked before.
        let is_there = self.active.height_of(block_hash).is_some()
            || self.connectable.is_whole(block_hash)
            || self.is_kept_though_refused(&ancestors, block_hash);
        let work = self.height_and_work_of(block_hash).map(|(_, work)| work);
        if is_there && work.is_some_and(|work| work >= self.active.tip_work()) {
            self.connectable.prefer(*block_hash);
        }
        Ok(())
    }

    /// Whether `block_hash` is refused, by itself or with one of `ancestors`, the blocks before it, and the files hold
    /// them all: it is a candidate again as soon as the refusal is taken back.
    fn is_kept_though_refused(&self, ancestors: &[BlockHash], block_hash: &BlockHash) -> bool {
        let branch = || ancestors.iter().chain([block_hash]);
        branch().any(|member| self.is_refused(member))
            && branch().all(|member| self.has_data(member))
    }

    /// Whether the node knows the header of `block_hash`, on any chain, from this start or another.
    fn is_in_the_index(&self, block_hash: &BlockHash) -> bool {
        self.is_known(block_hash) || self.header_of(block_hash).is_some()
    }

    fn header_of(&self, block_hash: &BlockHash) -> Option<BlockHeader> {
        if let Some(entry) = self.tree.get(block_hash) {
            return Some(entry.header);
        }
        let storage = self.session.storage.as_ref()?;
        Some(storage.index().entry(block_hash)?.header)
    }

    /// The blocks before `block_hash` up to the active chain, each after its parent.
    fn ancestors_off_the_active_chain(&self, block_hash: &BlockHash) -> Vec<BlockHash> {
        let mut ancestors = Vec::new();
        let mut current = self.header_of(block_hash);
        while let Some(header) = current {
            let parent_hash = header.previous_block_hash;
            if self.active.height_of(&parent_hash).is_some() {
                break;
            }
            current = self.header_of(&parent_hash);
            if current.is_some() {
                ancestors.push(parent_hash);
            }
        }
        ancestors.reverse();
        ancestors
    }

    /// `block_hash` and the blocks known after it, each after its parent: those of the tree, and
    /// those that only the files remember since the last start.
    fn with_descendants(&self, block_hash: &BlockHash) -> Vec<BlockHash> {
        let mut found = self.tree.with_descendants(block_hash);
        let Some(storage) = self.session.storage.as_ref() else {
            return found;
        };
        let in_the_tree: HashSet<BlockHash> = found.iter().copied().collect();
        let stored = storage.index().with_descendants(block_hash);
        found.extend(stored.iter().filter(|hash| !in_the_tree.contains(hash)));
        found
    }

    /// The header of `block_hash`, whose parent is in its place, may lead to a better chain again.
    fn put_back_in_tree(&mut self, block_hash: &BlockHash) {
        if self.active.height_of(block_hash).is_some() {
            return;
        }
        if self.tree.get(block_hash).is_some() {
            self.tree.mark_valid(block_hash);
        } else if let Some(entry) = self.entry_from_the_files(block_hash) {
            self.tree.insert_past_the_bound(entry);
        }
        if self.has_data(block_hash) {
            self.note_stored_side_block(*block_hash, NO_PEER);
        }
    }

    fn entry_from_the_files(&self, block_hash: &BlockHash) -> Option<TreeHeader> {
        let stored = self.session.storage.as_ref()?.index().entry(block_hash)?;
        let (_, parent_work) = self.height_and_work_of(&stored.header.previous_block_hash)?;
        let status = match stored.validity {
            BlockValidity::Failed => TreeStatus::Invalid,
            BlockValidity::Header | BlockValidity::Transactions | BlockValidity::Scripts => {
                TreeStatus::Valid
            }
        };
        Some(TreeHeader {
            header: stored.header,
            height: stored.height,
            chain_work: parent_work.saturating_add(ChainWork::of_bits(stored.header.bits)),
            status,
            announced_by: None,
        })
    }
}
