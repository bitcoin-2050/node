//! A whole block that a peer pushes, and that nobody spoke of before, its header included: a miner's node may send its blocks so.
//!
//! The transactions are looked at before the header is kept. Anybody makes a mutated copy of a block at no cost, and what the node
//! would remember of it, a header whose block it does not have, is all that such a copy can leave behind.

use bitcoin2050_primitives::BlockHeader;

use crate::peer_pool::PeerId;
use crate::receipt_check::{
    CopiedBlock, ExpectedBlock, check_copy_in_its_place, check_copy_on_receipt,
};
use crate::state::UtxoState;

use super::{Delivery, Follower, receipt_fault_of};

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// The block of `header`, when the node knows its parent and nothing of the block itself.
    pub(super) fn block_never_heard_of(&self, header: &BlockHeader) -> Option<CopiedBlock> {
        let block_hash = header.block_hash();
        if self.is_known(&block_hash) {
            return None;
        }
        let (parent_height, _parent_work) = self.height_and_work_of(&header.previous_block_hash)?;
        Some(CopiedBlock {
            chain: self.session.request.chain,
            height: parent_height.saturating_add(1),
            block_hash,
        })
    }

    /// Takes `payload`, a copy of `block` that `peer` pushes: a mutated one costs its sender the connection and leaves nothing here.
    pub(super) fn take_block_never_heard_of(
        &mut self,
        peer: PeerId,
        header: &BlockHeader,
        payload: Vec<u8>,
        block: CopiedBlock,
    ) {
        let before_its_place_is_known = ExpectedBlock {
            chain: block.chain,
            height: block.height,
            block_hash: block.block_hash,
            contextual: None,
        };
        let copy = match check_copy_on_receipt(payload, &before_its_place_is_known) {
            Ok(copy) => copy,
            Err(refusal) => {
                self.refuse_on_receipt(peer, receipt_fault_of(refusal), Delivery::Whole);
                return;
            }
        };
        let Some(block_hash) = self.taken_block_hash(peer, header, Delivery::Whole) else {
            return;
        };
        let Some(entry) = self.tree.get(&block_hash).copied() else {
            return;
        };
        self.note_peer_has(peer, block_hash);
        let checked = self
            .expected_block(&block_hash, &entry)
            .and_then(|expected| {
                check_copy_in_its_place(copy, &expected).map_err(receipt_fault_of)
            });
        self.hold_checked_copy(peer, block_hash, checked, Delivery::Whole);
    }
}
