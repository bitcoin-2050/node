//! A node that starts again in front of a better chain than its own: it stays on its own until the blocks of the other are there, or goes back at
//! once and says that it downloads.

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_validation::chain::ChainTip;

use crate::chain_work::{ChainWork, work_between};
use crate::going_on_alone::FAR_BEHIND_BLOCKS;
use crate::handshake::PeerHandshake;
use crate::sync::{GENESIS_HEIGHT, Session, StoredHeaders, fork_below};

impl Session<'_> {
    /// The chain that holds `state_tip`, the last block of the state, when `better_chain` leaves it under that block and the follower
    /// is to go over: its headers say that it has more work, not that anybody gives its blocks, nor that they hold.
    ///
    /// `None` when the state is to go back at once: its own chain is refused, or without the work asked, or what is needed to
    /// take its blocks back is no longer there, which only a start can do without; or the better chain has more missing blocks than the
    /// follower takes well.
    pub(super) fn chain_left_later(
        &self,
        state_tip: ChainTip,
        better_chain: &HeaderChain,
    ) -> Option<HeaderChain> {
        self.chain_end()?;
        let storage = self.storage.as_ref()?;
        let fork = fork_below(state_tip, better_chain, storage)?;
        let missing_blocks = better_chain.tip_height().saturating_sub(fork.height);
        if fork == state_tip || missing_blocks > FAR_BEHIND_BLOCKS {
            return None;
        }
        if !storage.holds_blocks_down_to(state_tip, fork)
            || self.refuses_one_down_to(state_tip, fork)
        {
            return None;
        }
        let mut own_chain = self.new_header_chain();
        if self.take_stored_headers(&mut own_chain, state_tip) == StoredHeaders::Left {
            return None;
        }
        let own_work = work_between(&own_chain, GENESIS_HEIGHT, state_tip.height);
        if own_work < self.minimum_chain_work()
            || !self.has_stored_last_blocks_under(state_tip, &own_chain)
        {
            return None;
        }
        crate::log_info!(
            "headers: a chain of more work, up to height {}, leaves the one of this node after height {}: the node stays at height {} until it has its blocks",
            better_chain.tip_height(),
            fork.height,
            state_tip.height
        );
        Some(own_chain)
    }

    /// What the headers end with when no peer gave any: `held`, the chain that the node has, and no peer. A node goes no further with a block that its operator
    /// refuses because it is alone: it goes back under it.
    pub(super) fn alone_with(&self, held: HeaderChain) -> (HeaderChain, Option<PeerHandshake>) {
        let refused_heights = self
            .invalidated_blocks
            .iter()
            .filter_map(|block_hash| held.height_of(block_hash));
        let last_accepted_height = refused_heights
            .min()
            .and_then(|lowest| lowest.checked_sub(1));
        let accepted = last_accepted_height.and_then(|height| held.up_to(height));
        if let Some(accepted) = &accepted {
            crate::log_info!(
                "headers: the block at height {} of the chain of this node is refused by order: the node goes back under it",
                accepted.tip_height().saturating_add(1)
            );
        }
        let header_chain = accepted.unwrap_or(held);
        crate::log_info!(
            "headers: nobody to ask for the chain: the node starts at height {} on its own",
            header_chain.tip_height()
        );
        (header_chain, None)
    }

    /// Has the node say that it is in its initial download until it stands on as much work as the chain that ends at `left`, which it
    /// leaves for `better_chain` after `fork`, before the blocks of that one are there. A chain refused is not one to come back to.
    pub(super) fn tell_of_a_chain_left(
        &mut self,
        left: ChainTip,
        fork: ChainTip,
        better_chain: &HeaderChain,
    ) {
        if self.refuses_one_down_to(left, fork) {
            return;
        }
        let work_to_the_fork = work_between(better_chain, GENESIS_HEIGHT, fork.height);
        let work_left = work_to_the_fork.saturating_add(self.work_from_down_to(left, fork));
        self.initial_download = self.initial_download.started_again_under(work_left);
        if let Some(publication) = self.publication.as_ref() {
            publication.chain.catch_up_again(work_left);
        }
        crate::log_info!(
            "headers: a chain of more work, up to height {}, leaves the one of this node after height {}: the node goes back there from height {}, and downloads its blocks",
            better_chain.tip_height(),
            fork.height,
            left.height
        );
    }

    /// The work of the blocks from `tip` down to the one after `ancestor`.
    fn work_from_down_to(&self, tip: ChainTip, ancestor: ChainTip) -> ChainWork {
        let mut work = ChainWork::ZERO;
        for block in self.blocks_from_down_to(tip, ancestor) {
            let entry = self
                .storage
                .as_ref()
                .and_then(|storage| storage.index().entry(&block.block_hash));
            if let Some(entry) = entry {
                work = work.saturating_add(ChainWork::of_bits(entry.header.bits));
            }
        }
        work
    }

    /// Whether a block from `tip` down to the one after `ancestor` is refused, by a rule or by order.
    pub(super) fn refuses_one_down_to(&self, tip: ChainTip, ancestor: ChainTip) -> bool {
        self.blocks_from_down_to(tip, ancestor).iter().any(|block| {
            let is_known_invalid = self
                .storage
                .as_ref()
                .is_some_and(|storage| storage.is_known_invalid(&block.block_hash));
            is_known_invalid || self.invalid_blocks.contains(&block.block_hash)
        })
    }

    /// The blocks from `tip` down to the one after `ancestor`, as far as the block index knows them.
    fn blocks_from_down_to(&self, tip: ChainTip, ancestor: ChainTip) -> Vec<ChainTip> {
        let mut blocks = Vec::new();
        let mut current = Some(tip);
        while let Some(block) = current.filter(|block| block.height > ancestor.height) {
            blocks.push(block);
            current = self
                .storage
                .as_ref()
                .and_then(|storage| storage.parent_of(block));
        }
        blocks
    }
}
