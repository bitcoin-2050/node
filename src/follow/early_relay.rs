//! `NewPoWValidBlock` in the follower.

use std::sync::mpsc::Receiver;
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::BlockError;
use bitcoin2050_validation::chain::InvalidBlock;
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, ReceiptChecks, check_decoded_block};

use super::connectable_blocks::Arrival;
use super::{BlockSourcePeer, Follower, ReceivedBlock};
use crate::clock::Instant;
use crate::compact_relay::{
    COMPACT_BLOCK_COMMAND, bip152_message, compact_block_of_identified, random_compact_nonce,
};
use crate::fast_announce::{AcceptedBlockFacts, PeerPushFacts, is_pushed_to, relay_precondition};
use crate::handshake::NODE_PROTOCOL_VERSION;
use crate::logging::LogCategory;
use crate::misbehaviour::{BlockVerdict, verdict_of};
use crate::most_recent_block::MostRecentBlock;
use crate::peer_pool::{PeerAnnouncements, PeerId};
use crate::ready_peers::{FirstPush, FirstWord};
use crate::state::UtxoState;
use crate::tip_timeline::TipStage;

/// How long the writers of a block pushed before its connection are given to run, before the
/// connection takes the processors.
const EARLY_PUSH_WRITE_WAIT: Duration = Duration::from_millis(50);

/// Waits until the writer of each push of `writes` is at work, at most [`EARLY_PUSH_WRITE_WAIT`] in
/// all. A peer gone, or behind with what was sent to it before, is not waited for, nor how long any
/// peer takes to read.
pub(super) fn await_writes(writes: &[Receiver<()>]) {
    let deadline = Instant::now() + EARLY_PUSH_WRITE_WAIT;
    for written in writes {
        let remaining = deadline.saturating_duration_since(Instant::now());
        // A writer gone, or past the bound, is not waited for: the connection goes on.
        let _outcome = written.recv_timeout(remaining);
    }
}

/// What the checks that need no UTXO set say of a block held.
enum HeldBlockVerdict {
    /// It passes them.
    Passed,
    /// It breaks a rule: it is invalid wherever it stands.
    RuleBroken {
        /// Who sent it, and how.
        source: BlockSourcePeer,
        /// The rule, with the reason.
        invalid: Box<InvalidBlock>,
    },
    /// The block is no longer held.
    NotHeld,
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Holds a block that passed its checks on receipt until its connection.
    pub(super) fn hold_received_block(&mut self, block_hash: BlockHash, received: ReceivedBlock) {
        let sender = received.sender;
        self.memory_looks.note_received(received.memory_bytes);
        self.received.insert(block_hash, received);
        self.prepare_template_ahead(&block_hash);
        self.relay_held_block(block_hash, sender);
        if !self.received.contains_key(&block_hash) {
            // Refused: it broke a rule.
            return;
        }
        self.blocks_to_store.push(block_hash);
        self.connectable
            .note_at_hand(block_hash, Arrival::Now, &self.tree, &self.active);
        // After the relay: the copy of the block the worker takes would hold the push back.
        self.prepare_record_ahead(&block_hash);
    }

    /// What follows the hold of `block_hash`, sent by `sender`, once it passes the rest of the
    /// checks that need no UTXO set.
    fn relay_held_block(&mut self, block_hash: BlockHash, sender: Option<PeerId>) {
        let Some(height) = self.tree.get(&block_hash).map(|entry| entry.height) else {
            return;
        };
        match self.check_rules_without_utxo_set(&block_hash, height) {
            HeldBlockVerdict::Passed => {}
            HeldBlockVerdict::NotHeld => return,
            HeldBlockVerdict::RuleBroken { source, invalid } => {
                let verdict = verdict_of(&invalid);
                self.refuse_invalid_block(&block_hash, source, *invalid, verdict);
                return;
            }
        }
        self.note_stage(block_hash, height, TipStage::ChecksPassed, format_args!(""));
        if let Some(peer) = sender {
            self.session.pool.record_novel_block(peer);
        }
        self.relay_before_connection(&block_hash, height);
    }

    /// The call of `NewPoWValidBlock` for the block held as `block_hash`, at `height`, which passed
    /// the checks that need no UTXO set: its conditions, then the push.
    fn relay_before_connection(&mut self, block_hash: &BlockHash, height: u32) {
        if relay_precondition(self.accepted_block_facts(block_hash)).is_err() {
            return;
        }
        let segwit_height = self.session.request.chain.parameters().segwit_height();
        let is_segwit_active = height >= segwit_height.value();
        if self.fast_announcer.admit(height, is_segwit_active).is_err() {
            return;
        }
        if self.was_another_pushed(block_hash) {
            return;
        }
        let Some(payload) = self.keep_as_most_recent(block_hash) else {
            return;
        };
        let pushed_count = self.push_compact_block(block_hash, height, &payload);
        self.note_stage(
            *block_hash,
            height,
            TipStage::RelayedEarly,
            format_args!(" to {pushed_count} peers"),
        );
    }

    /// Whether a thread of the interfaces pushed a block at this height already ([`crate::solution_relay`]): this very one, or
    /// another. If not, none will from now on.
    fn was_another_pushed(&self, block_hash: &BlockHash) -> bool {
        let Some(attached) = self.interfaces.as_ref() else {
            return false;
        };
        let Some(entry) = self.tree.get(block_hash) else {
            return false;
        };
        let parent = entry.header.previous_block_hash;
        let ready_peers = attached.published_chain().ready_peers();
        match ready_peers.claim(&parent, block_hash) {
            FirstPush::AlreadyMade => true,
            FirstPush::ToPeers(_) | FirstPush::NotReady => false,
        }
    }

    /// What decides an early relay: the initial download, and whether the block's parent is the
    /// active tip.
    fn accepted_block_facts(&mut self, block_hash: &BlockHash) -> AcceptedBlockFacts {
        let parent_hash = self
            .tree
            .get(block_hash)
            .map(|entry| entry.header.previous_block_hash);
        let Some(tip) = self.active.tip() else {
            return AcceptedBlockFacts {
                has_left_initial_download: false,
                extends_active_tip: false,
            };
        };
        let has_left_initial_download = self
            .session
            .has_left_initial_download(tip.header.time, tip.chain_work);
        AcceptedBlockFacts {
            has_left_initial_download,
            extends_active_tip: parent_hash == Some(tip.block_hash),
        }
    }

    /// The checks of the block held, by itself and in its place.
    fn check_rules_without_utxo_set(
        &mut self,
        block_hash: &BlockHash,
        height: u32,
    ) -> HeldBlockVerdict {
        let place = BlockPlace {
            network: self.session.request.chain.rule_chain(),
            height,
            header_check: HeaderCheck::ProofOfWork,
        };
        let Some(held) = self.received.get_mut(block_hash) else {
            return HeldBlockVerdict::NotHeld;
        };
        let verdict = check_decoded_block(
            place,
            ReceiptChecks::MerkleRootAndWitnessCommitment,
            &held.copy.decoded,
            held.copy.bytes.len(),
        );
        match verdict {
            Ok(checked_rules) => {
                held.checked_rules = Some(checked_rules);
                HeldBlockVerdict::Passed
            }
            Err(check_error) => {
                let error = BlockError::Check(check_error);
                let invalid = InvalidBlock {
                    height,
                    block_hash: *block_hash,
                    error,
                };
                if verdict_of(&invalid) == BlockVerdict::MutatedCopy {
                    // Its checks on receipt found the copy whole: never expected here, and no
                    // reason to call the block itself invalid.
                    return HeldBlockVerdict::NotHeld;
                }
                let source = BlockSourcePeer {
                    sender: held.sender,
                    delivery: held.delivery,
                };
                HeldBlockVerdict::RuleBroken {
                    source,
                    invalid: Box::new(invalid),
                }
            }
        }
    }

    /// Replaces the most recent block with the block held as `block_hash`, under a fresh nonce, and
    /// returns its `cmpctblock` payload.
    fn keep_as_most_recent(&self, block_hash: &BlockHash) -> Option<Vec<u8>> {
        let held = self.received.get(block_hash)?;
        let nonce = random_compact_nonce()?;
        let compact = compact_block_of_identified(&held.copy.decoded, nonce)?;
        let kept = match MostRecentBlock::new(held.copy.bytes.clone(), &held.copy.decoded, compact)
        {
            Ok(kept) => kept,
            Err(refusal) => {
                crate::log_warning!("block {block_hash} not kept in memory: {refusal}");
                return None;
            }
        };
        let payload = kept.compact_payload().to_vec();
        self.session.served.most_recent_block().replace(kept);
        Some(payload)
    }

    /// `NewPoWValidBlock`'s loop over the peers.
    fn push_compact_block(&mut self, block_hash: &BlockHash, height: u32, payload: &[u8]) -> usize {
        let mut pushed_count: usize = 0;
        let mut writes = Vec::new();
        for peer in self.session.pool.all_connected_peers() {
            let Some(facts) = self.push_facts(peer, block_hash, height) else {
                continue;
            };
            if !is_pushed_to(&facts) {
                continue;
            }
            crate::log_debug!(
                LogCategory::Net,
                "PeerManager::NewPoWValidBlock sending header-and-ids {block_hash} to peer={}",
                peer.number()
            );
            let Ok(message) = bip152_message(COMPACT_BLOCK_COMMAND, payload.to_vec()) else {
                break;
            };
            if let Some(written) = self.session.pool.send_awaiting_write(peer, message) {
                self.session.pool.record_header_sent(peer, *block_hash);
                pushed_count = pushed_count.saturating_add(1);
                writes.push(written);
            }
        }
        await_writes(&writes);
        self.count_early_pushes(pushed_count);
        pushed_count
    }

    /// Counts `pushed_count` compact blocks pushed before connection among the announcements and
    /// the compact blocks sent.
    pub(super) fn count_early_pushes(&mut self, pushed_count: usize) {
        let session = &mut self.session;
        session.announcement_count = session.announcement_count.saturating_add(pushed_count);
        session.compact_blocks_sent = session.compact_blocks_sent.saturating_add(pushed_count);
        self.compact_blocks_pushed_early = self
            .compact_blocks_pushed_early
            .saturating_add(pushed_count);
    }

    /// Counts `header_count` headers of a block found here, sent before its connection, among the announcements.
    pub(super) fn count_early_headers(&mut self, header_count: usize) {
        let session = &mut self.session;
        session.announcement_count = session.announcement_count.saturating_add(header_count);
    }

    /// What `NewPoWValidBlock` reads of `peer` for the block `block_hash` at `height`, whose parent
    /// is the active tip.
    fn push_facts(
        &self,
        peer: PeerId,
        block_hash: &BlockHash,
        height: u32,
    ) -> Option<PeerPushFacts> {
        let handshake = self.session.pool.handshake_of(peer)?;
        let compact = self.session.pool.compact_state_of(peer)?;
        let announcements = self.session.pool.announcements_of(peer)?;
        let parent_height = height.checked_sub(1)?;
        let parent_hash = self.active.hash_at(parent_height)?;
        Some(PeerPushFacts {
            peer_version: handshake.their_version.protocol_version,
            our_version: NODE_PROTOCOL_VERSION,
            wants_high_bandwidth: compact.wants_high_bandwidth,
            has_block: self.peer_has_block(&announcements, block_hash, height),
            has_parent: self.peer_has_block(&announcements, &parent_hash, parent_height),
        })
    }

    /// How `peer` is told of a block found here on the tip; `None` for one that lacks the tip, or takes neither short forms nor
    /// headers.
    pub(super) fn first_word_of_the_next_block(&self, peer: PeerId) -> Option<FirstWord> {
        // No peer has a block that is still to come.
        let to_come = BlockHash::default();
        let next_height = self.active.tip_height().saturating_add(1);
        let facts = self.push_facts(peer, &to_come, next_height)?;
        if is_pushed_to(&facts) {
            return Some(FirstWord::ShortBlock);
        }
        let announcements = self.session.pool.announcements_of(peer)?;
        let takes_a_header = announcements.prefers_headers && !facts.wants_high_bandwidth;
        (takes_a_header && facts.has_parent).then_some(FirstWord::Header)
    }

    /// Whether `block_hash`, at `height`, is the best block the peer announced or the last header
    /// we sent it, or an ancestor of either.
    fn peer_has_block(
        &self,
        announcements: &PeerAnnouncements,
        block_hash: &BlockHash,
        height: u32,
    ) -> bool {
        let known_blocks = [
            announcements.last_announced_block,
            announcements.last_header_sent,
        ];
        known_blocks
            .into_iter()
            .flatten()
            .any(|known| self.tree.ancestor_at(&known, height, &self.active) == Some(*block_hash))
    }

    /// A block refused after it was pushed early: the peers whose last header from us is that block
    /// keep its parent instead, which is what they still have of our chain.
    pub(super) fn forget_headers_sent_of_refused(&mut self, block_hash: &BlockHash) {
        let Some(parent_hash) = self
            .tree
            .get(block_hash)
            .map(|entry| entry.header.previous_block_hash)
        else {
            return;
        };
        for peer in self.session.pool.all_connected_peers() {
            let last_sent = self
                .session
                .pool
                .announcements_of(peer)
                .and_then(|announcements| announcements.last_header_sent);
            if last_sent == Some(*block_hash) {
                self.session.pool.record_header_sent(peer, parent_hash);
            }
        }
    }
}
