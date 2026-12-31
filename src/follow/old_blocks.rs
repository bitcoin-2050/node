//! The follower as the one who asks the peers for the blocks the node deleted
//! ([`crate::old_blocks`]).

use std::thread;

use bitcoin2050_p2p::message::{InventoryEntry, InventoryList, NetworkMessage};
use bitcoin2050_primitives::BlockHash;

use super::Follower;
use crate::block_download::{DownloadError, header_hash_of};
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::old_blocks::SharedOldBlocks;
use crate::old_blocks::fetches::{
    BlockSource, CheckOutcome, CheckedOldBlock, FetchOldBlock, FetchRefusal, GivenBlock,
    OldBlockGiven,
};
use crate::peer_pool::PeerId;
use crate::receipt_check::{CopyRefusal, ExpectedBlock, check_waiting_copy};
use crate::services::requests::{LocalRequest, OldBlockRequest, answer_caller};
use crate::state::UtxoState;

/// The name of the thread that looks at an old block, as the system shows it.
const CHECK_THREAD_NAME: &str = "b2050-old-block";

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Somebody wants an old block, or one that came was looked at.
    pub(super) fn take_old_block_request(&mut self, request: OldBlockRequest) {
        match request {
            OldBlockRequest::Wanted(wanted) => self.take_old_block_wanted(wanted),
            OldBlockRequest::Checked(checked) => self.take_old_block_verdict(checked),
        }
    }

    fn take_old_block_wanted(&mut self, wanted: FetchOldBlock) {
        let FetchOldBlock {
            block_hash,
            height,
            source,
            reply,
        } = wanted;
        match source {
            BlockSource::AnyPeer => {
                self.old_blocks
                    .want(block_hash, height, reply, Instant::now());
            }
            BlockSource::Peer(peer_number) => {
                let asked = self.ask_named_peer(block_hash, height, peer_number);
                answer_caller(&reply, asked);
            }
        }
    }

    /// Asks the peer the operator named for `block_hash`. A block of the active chain is an old
    /// one; any other goes where the blocks of the branches go.
    fn ask_named_peer(
        &mut self,
        block_hash: BlockHash,
        height: u32,
        peer_number: u64,
    ) -> Result<(), FetchRefusal> {
        let connected = self.session.pool.peer_summaries();
        let named = connected
            .iter()
            .find(|summary| summary.peer.number() == peer_number);
        let peer = named.ok_or(FetchRefusal::UnknownPeer)?.peer;
        if !self.session.pool.witness_peers().contains(&peer) {
            return Err(FetchRefusal::PeerWithoutWitnesses);
        }
        let entry = InventoryEntry::witness_block(block_hash);
        if self.active.height_of(&block_hash).is_none() {
            self.send_getdata(peer, block_hash, entry);
            return Ok(());
        }
        if !self.send_getdata_message(peer, vec![entry]) {
            return Err(FetchRefusal::UnknownPeer);
        }
        self.old_blocks
            .note_named(block_hash, height, peer, Instant::now());
        Ok(())
    }

    /// Asks the peers for the old blocks wanted, those that have their turn, and leaves a peer named
    /// by the operator that never answered.
    pub(super) fn ask_for_old_blocks(&mut self) {
        if self.old_blocks.is_idle() {
            return;
        }
        let now = Instant::now();
        let peers = self.session.pool.history_peers();
        for request in self.old_blocks.next_requests(&peers, now) {
            crate::log_debug!(
                LogCategory::Net,
                "old block {} asked of peer={}",
                request.block_hash,
                request.peer.number()
            );
            let entry = InventoryEntry::witness_block(request.block_hash);
            let Ok(message) = InventoryList::new(vec![entry]) else {
                continue;
            };
            let was_sent = self
                .session
                .pool
                .send(request.peer, NetworkMessage::GetData(message));
            if !was_sent {
                self.old_blocks.forget_peer(request.peer);
            }
        }
        for late in self.old_blocks.take_late_named_peers(now) {
            self.forget_requests_of(late.peer);
            let timeout = DownloadError::Timeout {
                height: late.height,
                block_hash: late.block_hash,
            };
            self.session
                .pool
                .drop_peer(late.peer, DropCause::Download(timeout));
        }
    }

    /// The bytes of a block back, unless `peer` was asked for it for the history or as an old block.
    pub(super) fn keep_for_the_tip(&mut self, peer: PeerId, payload: Vec<u8>) -> Option<Vec<u8>> {
        let not_lent = self.keep_unless_lent(peer, payload)?;
        self.keep_unless_old(peer, not_lent)
    }

    /// Takes `payload`, sent by `peer`, when it answers a request for an old block; the bytes back
    /// otherwise, for the follower.
    fn keep_unless_old(&mut self, peer: PeerId, payload: Vec<u8>) -> Option<Vec<u8>> {
        if self.old_blocks.is_idle() {
            return Some(payload);
        }
        let Some(block_hash) = header_hash_of(&payload) else {
            return Some(payload);
        };
        match self.old_blocks.take_given(peer, &block_hash) {
            GivenBlock::NotAsked => Some(payload),
            GivenBlock::OneMoreCopy => None,
            GivenBlock::ToCheck(given) => {
                self.session.pool.note_block_given(peer);
                self.check_old_block(peer, given, payload);
                None
            }
        }
    }

    /// Looks at the copy `payload` on a thread of its own: a new block at the tip does not wait for
    /// an old one.
    fn check_old_block(&mut self, peer: PeerId, given: OldBlockGiven, payload: Vec<u8>) {
        let OldBlockGiven { block_hash, height } = given;
        let Some(attached) = self.interfaces.as_ref() else {
            return;
        };
        let requests = attached.requests().clone();
        let store = attached.published_chain().old_blocks();
        let expected = ExpectedBlock {
            chain: self.session.request.chain,
            height,
            block_hash,
            // The node validated this block already: what remains is whether the copy is that block.
            contextual: None,
        };
        let started = thread::Builder::new()
            .name(CHECK_THREAD_NAME.to_owned())
            .spawn(move || {
                let checked = CheckedOldBlock {
                    peer,
                    block_hash,
                    outcome: outcome_of(payload, &expected, store.as_ref()),
                };
                // A follower that stopped meanwhile has nobody left to answer.
                let verdict = LocalRequest::OldBlock(OldBlockRequest::Checked(checked));
                requests.send(verdict).ok();
            });
        if let Err(refusal) = started {
            let checked = CheckedOldBlock {
                peer,
                block_hash,
                outcome: CheckOutcome::NotKept(refusal.to_string()),
            };
            self.old_blocks.note_checked(&checked, Instant::now());
        }
    }

    /// Takes the verdict on a copy: its sender is left when it is not the block.
    fn take_old_block_verdict(&mut self, checked: CheckedOldBlock) {
        self.old_blocks.note_checked(&checked, Instant::now());
        let CheckOutcome::Refused(refusal) = checked.outcome else {
            return;
        };
        self.forget_requests_of(checked.peer);
        self.session
            .pool
            .drop_peer(checked.peer, drop_cause_of(refusal));
    }
}

/// What comes of a copy of `expected`: checked, transactions and witnesses, then kept.
fn outcome_of(
    payload: Vec<u8>,
    expected: &ExpectedBlock,
    store: Option<&SharedOldBlocks>,
) -> CheckOutcome {
    let copy = match check_waiting_copy(payload, expected) {
        Ok(copy) => copy,
        Err(refusal) => return CheckOutcome::Refused(refusal),
    };
    let Some(store) = store else {
        return CheckOutcome::NotKept("this node keeps no old block".to_owned());
    };
    match store.keep(&expected.block_hash, &copy.bytes) {
        Ok(()) => CheckOutcome::Kept,
        Err(error) => CheckOutcome::NotKept(error.to_string()),
    }
}

fn drop_cause_of(refusal: CopyRefusal) -> DropCause {
    match refusal {
        CopyRefusal::NotTheBlock(download_error) => DropCause::Download(download_error),
        CopyRefusal::Mutated(mutated) => DropCause::MutatedBlock(mutated),
        CopyRefusal::Unmarked(refused) => DropCause::InvalidBlock(refused),
        CopyRefusal::RuleBroken(broken) => DropCause::BlockRuleBroken(broken),
    }
}
