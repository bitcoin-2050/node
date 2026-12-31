//! What the follower knows of the blocks that the interfaces announce before it has them ([`crate::solution_relay`]), and whom
//! they are to tell of the next one.

use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use super::Follower;
use super::early_relay::await_writes;
use crate::clock::Instant;
use crate::fast_announce::relay_precondition;
use crate::mempool::service::SharedMempool;
use crate::peer_pool::{PeerEvent, PeerId};
use crate::ready_peers::ReadyPeer;
use crate::solution_relay::{AnnouncedBlock, announce_those_that_waited};
use crate::state::UtxoState;
use crate::tip_timeline::TipStage;

/// How often the peers to push the next block to are looked at again while the tip stays and none says anything new: one that
/// left or changed otherwise is seen this late.
const READY_PEERS_REST: Duration = Duration::from_millis(250);

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// What the follower would have noted if it had pushed the block itself: it has the block now, and so many peers do too.
    pub(super) fn note_announced(&mut self, announced: &AnnouncedBlock) {
        self.note_who_was_told(announced);
        await_writes(&announced.writes);
    }

    fn note_who_was_told(&mut self, announced: &AnnouncedBlock) {
        for peer in announced.peers.iter().chain(&announced.told_by_header) {
            self.session
                .pool
                .record_header_sent(*peer, announced.block_hash);
        }
        self.count_early_pushes(announced.peers.len());
        self.count_early_headers(announced.told_by_header.len());
        self.note_stage(
            announced.block_hash,
            announced.height,
            TipStage::RelayedEarly,
            format_args!(
                " to {} peers, its header to {} more",
                announced.peers.len(),
                announced.told_by_header.len()
            ),
        );
    }

    /// Tells the peers of the blocks found here on `tip`, which has just become the tip, before it does anything else for it.
    /// `mempool` is given once `tip` has left it.
    pub(super) fn tell_of_those_that_waited(
        &mut self,
        tip: &BlockHash,
        mempool: Option<&SharedMempool>,
    ) {
        let Some(attached) = self.interfaces.as_ref() else {
            return;
        };
        let chain = attached.published_chain();
        // Their writers are not waited for: the miners wait for the template on the tip.
        for announced in announce_those_that_waited(chain, tip, mempool) {
            self.note_who_was_told(&announced);
        }
    }

    /// A peer that says what it has, or how it wants its blocks, may be told of the next one otherwise from now on: it is looked
    /// at again in this very turn, alone. The others are looked at every [`READY_PEERS_REST`]: all of them at each word of each
    /// took half a millisecond with a hundred peers, a hundred times for each block.
    pub(super) fn note_who_waits_for_the_next_block(&mut self, event: &PeerEvent) {
        let (PeerEvent::Headers { peer, .. }
        | PeerEvent::BlocksAnnounced { peer, .. }
        | PeerEvent::CompactBlock { peer, .. }
        | PeerEvent::CompactBlocksOffered { peer, .. }) = event
        else {
            return;
        };
        self.peers_to_look_at.insert(*peer);
    }

    /// Keeps ready who is told of the block that comes after the tip, and how many peers there are, for the interfaces.
    pub(super) fn prepare_next_push(&mut self) {
        let Some(tip) = self.active.tip() else {
            return;
        };
        let tip_hash = tip.block_hash;
        let now = Instant::now();
        let is_rest_over = self
            .ready_peers_for
            .is_none_or(|(prepared_tip, prepared_at)| {
                prepared_tip != tip_hash || now >= prepared_at + READY_PEERS_REST
            });
        let peers_to_look_at = std::mem::take(&mut self.peers_to_look_at);
        if !is_rest_over && peers_to_look_at.is_empty() {
            return;
        }
        if is_rest_over {
            self.ready_peers_for = Some((tip_hash, now));
            self.make_every_peer_ready();
            return;
        }
        let Some(attached) = self.interfaces.as_ref() else {
            return;
        };
        let ready_peers = attached.published_chain().ready_peers();
        for peer in peers_to_look_at {
            ready_peers.prepare_one(&tip_hash, peer, self.ready_peer(peer));
        }
    }

    /// Makes ready, for the block that comes after the tip, every peer that has the tip.
    pub(super) fn make_every_peer_ready(&mut self) {
        let Some(tip) = self.active.tip() else {
            return;
        };
        let facts = crate::fast_announce::AcceptedBlockFacts {
            has_left_initial_download: self
                .session
                .has_left_initial_download(tip.header.time, tip.chain_work),
            extends_active_tip: true,
        };
        let Some(attached) = self.interfaces.as_ref() else {
            return;
        };
        let chain = attached.published_chain();
        let connected_peers = self.session.pool.all_connected_peers();
        chain.publish_peer_count(connected_peers.len());
        let next_height = self.active.tip_height().saturating_add(1);
        let segwit_height = self.session.request.chain.parameters().segwit_height();
        if relay_precondition(facts).is_err() || next_height < segwit_height.value() {
            return;
        }
        let ready = connected_peers
            .into_iter()
            .filter_map(|peer| self.ready_peer(peer))
            .collect();
        chain.ready_peers().prepare(tip.block_hash, ready);
    }

    /// How `peer` is told of the block that comes after the tip; `None` when it is told once that block is connected.
    fn ready_peer(&self, peer: PeerId) -> Option<ReadyPeer> {
        let first_word = self.first_word_of_the_next_block(peer)?;
        let messages = self.session.pool.send_queue_of(peer)?;
        Some(ReadyPeer {
            peer,
            first_word,
            messages,
        })
    }
}
