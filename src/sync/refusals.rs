//! A block of the peers that breaks a rule, met by the initial sync: the blocks before it are kept, the peer that sent
//! it is left, and the sync goes on from there with the others.

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_validation::chain::{ChainError, ChainTip, InvalidBlock};

use crate::block_rules::ReceiptRefusal;
use crate::misbehaviour::{BlockVerdict, DropCause, verdict_of};
use crate::recent_history::push_recent;
use crate::state::{Checkpoint, UtxoState};
use crate::sync::{
    AfterSync, AttemptEnd, BlockRefusedOnReceipt, EarlyEndedPass, RefusedBlock, Session, SyncError,
    SyncTarget, SyncedChain, ValidatedBlocks,
};

/// The block that a pass stopped before, by what refused it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PassRefusal {
    /// The validation.
    Validated(InvalidBlock),
    /// A contextual rule, checked on receipt.
    OnReceipt(ReceiptRefusal),
}

impl PassRefusal {
    /// The refusal that `error` tells of.
    ///
    /// # Errors
    ///
    /// `error` itself when no block is to blame: a fault of the node, or of all its peers, ends the sync.
    pub(super) fn told_by(error: SyncError) -> Result<PassRefusal, SyncError> {
        match error {
            SyncError::Validation(ChainError::InvalidBlock(refused)) => {
                Ok(PassRefusal::Validated(refused))
            }
            SyncError::RefusedOnReceipt(refusal) if refusal.invalid_block_hash().is_some() => {
                Ok(PassRefusal::OnReceipt(refusal))
            }
            other => Err(other),
        }
    }
}

impl Session<'_> {
    /// What stopped a pass that `validated` these blocks: who sent the refused one is left, if any was. A history that ends there waits for its readers.
    ///
    /// # Errors
    ///
    /// Those of [`Session::leave_for`] and of [`Session::let_the_history_go_once_read`].
    pub(super) fn end_of_attempt(
        &mut self,
        validated: ValidatedBlocks,
    ) -> Result<AttemptEnd, SyncError> {
        let Some(refusal) = validated.refusal else {
            self.let_the_history_go_once_read(validated.tip)?;
            return Ok(AttemptEnd::WhereThePeersDo);
        };
        self.leave_for(refusal)?;
        Ok(AttemptEnd::BeforeARefusedBlock)
    }

    /// Leaves the peer that sent the refused block, and marks the block invalid when it is.
    ///
    /// # Errors
    ///
    /// The refusal, on the way to a named tip: no other chain leads there.
    fn leave_for(&mut self, refusal: PassRefusal) -> Result<(), SyncError> {
        match refusal {
            PassRefusal::Validated(refused) => self.leave_refused_block(refused),
            PassRefusal::OnReceipt(refusal) => self.leave_block_refused_on_receipt(refusal),
        }
    }

    /// Leaves the peer that sent a refused block, and marks the block invalid when the block itself
    /// is, not only its copy.
    fn leave_refused_block(&mut self, refused: InvalidBlock) -> Result<(), SyncError> {
        let verdict = verdict_of(&refused);
        let sender = self.pool.block_sender(&refused.block_hash);
        let cause = match verdict {
            BlockVerdict::Invalid | BlockVerdict::RefusedUnmarked => {
                DropCause::InvalidBlock(refused.clone())
            }
            BlockVerdict::MutatedCopy => DropCause::MutatedBlock(refused.clone()),
        };
        if let Some(address) = sender {
            self.pool.drop_address(address, cause);
        }
        push_recent(
            &mut self.refused_blocks,
            RefusedBlock {
                block: refused.clone(),
                verdict,
                sender,
            },
        );
        let ends_the_sync = match (verdict, self.request.target) {
            (BlockVerdict::Invalid | BlockVerdict::RefusedUnmarked, SyncTarget::Tip(_)) => true,
            (BlockVerdict::Invalid, SyncTarget::BestChain) => {
                self.mark_invalid(&refused.block_hash);
                false
            }
            (BlockVerdict::RefusedUnmarked, SyncTarget::BestChain)
            | (BlockVerdict::MutatedCopy, _) => false,
        };
        if ends_the_sync {
            return Err(SyncError::Validation(ChainError::InvalidBlock(refused)));
        }
        Ok(())
    }

    /// Marks a block refused on receipt invalid, with its descendants, unless the rule marks none,
    /// and leaves the peer that sent it.
    fn leave_block_refused_on_receipt(&mut self, refusal: ReceiptRefusal) -> Result<(), SyncError> {
        let goes_to_a_named_tip = matches!(self.request.target, SyncTarget::Tip(_));
        let refused_hash = refusal
            .invalid_block_hash()
            .filter(|_hash| !goes_to_a_named_tip);
        let Some(block_hash) = refused_hash else {
            return Err(SyncError::RefusedOnReceipt(refusal));
        };
        if let Some(marked_hash) = refusal.marked_block_hash() {
            self.mark_invalid(&marked_hash);
        }
        let sender = self.pool.block_sender(&block_hash);
        if let Some(address) = sender {
            self.pool
                .drop_address(address, DropCause::BlockRuleBroken(refusal.clone()));
        }
        push_recent(
            &mut self.refused_on_receipt,
            BlockRefusedOnReceipt { refusal, sender },
        );
        Ok(())
    }

    /// Whether another pass follows the one that stopped at `tip`, before a refused block of `header_chain`, rather than
    /// the follower: with nobody left to ask, a node at a tip that holds serves it, and takes the peers that come.
    pub(super) fn goes_on_after_a_refusal(
        &mut self,
        tip: ChainTip,
        header_chain: &HeaderChain,
    ) -> bool {
        // A sync that ends at its tip has no follower to leave the rest to.
        if self.after_sync == AfterSync::ShutDown {
            return true;
        }
        let ended = EarlyEndedPass {
            // The block is refused or its sender gone: the next pass meets another.
            has_progressed: true,
            ..self.pass_ended_at(tip, header_chain)
        };
        ended.needs_another()
    }

    /// What `synced`, a pass that another follows, leaves it. Without a disk it is nothing: no undo data takes the state
    /// back when the next chain left this one below its tip, and the sync starts again.
    pub(super) fn left_for_the_next_pass<Set: UtxoState>(
        &mut self,
        synced: SyncedChain<Set>,
    ) -> Option<Checkpoint<Set>> {
        self.persistence?;
        self.every_attempt.count(&synced);
        Some(Checkpoint {
            set: synced.set,
            tip: synced.tip,
        })
    }
}
