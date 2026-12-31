//! The peers for blocks alone, kept from one run of the node to the next ([`crate::anchors_file`]).

use bitcoin2050_p2p::message::ServiceFlags;

use super::{CandidateOrder, ConnectionKind, PeerPool, RunningPeer, seconds_now};
use crate::address::GossipedAddress;
use crate::anchors_file::MAX_ANCHORS;
use crate::logging::LogCategory;
use crate::peer_endpoint::PeerEndpoint;

impl PeerPool {
    /// Whether the node picks its peers, none of them named by the operator (`-connect`).
    #[must_use]
    pub fn picks_its_peers(&self) -> bool {
        self.candidate_order == CandidateOrder::Random
    }

    /// The peers for blocks alone that the next start calls first, those connected before those only called; `None` when the
    /// operator names the peers.
    #[must_use]
    pub fn anchors_to_keep(&self) -> Option<Vec<GossipedAddress>> {
        if !self.picks_its_peers() {
            return None;
        }
        let of_blocks_alone = self
            .peers
            .values()
            .filter(|running| running.kind == ConnectionKind::BlockRelayOnly);
        let mut running: Vec<_> = of_blocks_alone.collect();
        running.sort_by_key(|peer| !peer.is_connected);
        running.truncate(MAX_ANCHORS);
        let time_seconds = seconds_now();
        let anchors = running.into_iter().map(|peer| GossipedAddress {
            time_seconds,
            services: self.services_to_keep(peer),
            address: peer.address.network_address(),
            port: peer.address.port(),
        });
        Some(anchors.collect())
    }

    /// What `peer` offers: in its own words, or as the address book heard while its handshake is not over. A next start calls no
    /// anchor that offers nothing, so a stop at that moment would lose it.
    fn services_to_keep(&self, peer: &RunningPeer) -> ServiceFlags {
        match &peer.handshake {
            Some(handshake) => handshake.their_version.services,
            None => self.known_services_of(peer.address, peer.kind),
        }
    }

    /// `anchors` are called before any other address, for blocks alone.
    pub fn call_first(&mut self, anchors: Vec<GossipedAddress>) {
        self.anchors = anchors;
    }

    /// Calls the anchors, as long as a place for blocks alone is free. Each is tried once: one that does not answer leaves its
    /// place to an address drawn.
    pub(super) fn call_anchors(&mut self) {
        let kind = ConnectionKind::BlockRelayOnly;
        while self.held_count_of(kind) < self.target_count_of(kind) {
            let Some(anchor) = self.anchors.pop() else {
                return;
            };
            let Some(address) = self.callable_anchor(&anchor) else {
                continue;
            };
            crate::log_debug!(
                LogCategory::Net,
                "Trying to make an anchor connection to {address}"
            );
            self.spawn_peer(address, kind);
        }
    }

    /// Where `anchor` is, when the node would call it had it drawn it.
    fn callable_anchor(&self, anchor: &GossipedAddress) -> Option<PeerEndpoint> {
        let address = PeerEndpoint::of_gossip(anchor)?;
        let is_group_free = address.network().has_addresses_made_from_keys()
            || !self
                .used_net_groups()
                .contains(&self.book.group_of(address.host()));
        let is_the_node_itself = address
            .connected_address()
            .is_some_and(|own| self.local_addresses.contains(own));
        let is_wanted = self.reachable.contains(address.network())
            && self.blocks_needed().are_served_by(anchor.services)
            && !is_the_node_itself;
        (is_group_free && is_wanted).then_some(address)
    }
}
