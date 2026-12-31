//! The outbound connections past the pool's count, one at a time, in the place the node leaves for
//! them.

use std::time::Duration;

use super::{
    AskedBy, CandidateOrder, ConnectionKind, DEFAULT_OUTBOUND_PEERS, PeerId, PeerPool, RunningPeer,
};
use crate::address_book::random_below;
use crate::address_relay::draw_exponential;
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::peer::TransportChoice;
use crate::peer_endpoint::{PeerEndpoint, PeerNetwork};

/// Whether one more full-relay peer is tried.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExtraFullRelay {
    /// The tip may be stale: another peer may know of a newer one.
    Wanted,
    /// The pool's count is enough.
    #[default]
    NotWanted,
}

/// Whether the peers that the operator wants past the usual count are called (`-outboundpeers`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum MorePeers {
    /// Not before the node is at its tip and has its history: the first synchronisation is as it is without them.
    #[default]
    NotYet,
    Called,
}

/// When one more block-relay-only peer is tried.
#[derive(Debug, Clone, Copy)]
struct BlockRelayRounds {
    average_interval: Duration,
    next_at: Instant,
}

/// A connection asked for by its kind, on regtest only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedConnection {
    /// `outbound-full-relay`.
    FullRelay,
    BlockRelayOnly,
    Feeler,
    /// `addr-fetch`.
    AddressFetch,
}

/// Every place for the kind of connection asked for is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtCapacity;

/// What the pool tries past its count.
#[derive(Debug, Default)]
pub(super) struct ExtraPeers {
    full_relay: ExtraFullRelay,
    more_peers: MorePeers,
    /// `None` until the node caught up with its peers.
    block_relay: Option<BlockRelayRounds>,
    /// When a peer of a network without any is looked for; `None` before the first look.
    next_network_round_at: Option<Instant>,
}

/// The average time between two looks for a peer of a network without any.
const NETWORK_ROUND_INTERVAL: Duration = Duration::from_mins(5);

/// A connection to open: its kind, and the network its peer must be on, if it is for that network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WantedConnection {
    pub(super) kind: ConnectionKind,
    pub(super) network: Option<PeerNetwork>,
}

/// A connected peer the node chose itself, as the follower weighs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutomaticPeer {
    pub peer: PeerId,
    /// When its connection opened.
    pub connected_at: Instant,
    /// When it last sent a block new to the node, in seconds since 1970, 0 before.
    pub last_block_seconds: u64,
    /// When it last announced a block of more work than the tip, in seconds since 1970, 0 before.
    pub last_announcement_seconds: u64,
    /// Whether no other full-relay or manual peer is on its network.
    pub is_alone_on_its_network: bool,
}

impl PeerPool {
    /// Whether one more full-relay peer is tried from now on.
    pub fn try_extra_full_relay_peer(&mut self, wanted: ExtraFullRelay) {
        self.extra_peers.full_relay = wanted;
    }

    /// The peers that the operator wants past the usual count are called from now on, and kept; nothing changes the second time.
    pub fn call_more_peers(&mut self) {
        let more_count = self.network.limits.outbound_full_relay_past_the_usual();
        if self.extra_peers.more_peers == MorePeers::Called || more_count == 0 {
            return;
        }
        self.extra_peers.more_peers = MorePeers::Called;
        crate::log_info!("The node is at the tip: {more_count} more outbound peers are called");
    }

    /// One more block-relay-only peer is tried from now on, about every `average_interval`; nothing
    /// changes the second time.
    pub fn start_extra_block_relay_peers(&mut self, average_interval: Duration, now: Instant) {
        self.extra_peers
            .block_relay
            .get_or_insert_with(|| BlockRelayRounds {
                average_interval,
                next_at: now + draw_exponential(average_interval),
            });
    }

    /// Opens a connection of `requested`'s kind to `address`, as the pool would by itself.
    ///
    /// # Errors
    ///
    /// [`AtCapacity`] when every place of the kind is taken.
    pub fn open_requested_connection(
        &mut self,
        address: impl Into<PeerEndpoint>,
        requested: RequestedConnection,
        transport: TransportChoice,
    ) -> Result<(), AtCapacity> {
        self.call_on_request(address.into(), requested, transport)
            .map(|_called| ())
    }

    /// [`PeerPool::open_requested_connection`], and the peer called, unless the connection is one that the node closes by itself.
    pub(crate) fn call_on_request(
        &mut self,
        address: PeerEndpoint,
        requested: RequestedConnection,
        transport: TransportChoice,
    ) -> Result<Option<PeerId>, AtCapacity> {
        if self.is_network_off {
            // As a node whose operator cut it from the others: nothing is dialled, and nothing said.
            return Ok(None);
        }
        let kind = match requested {
            RequestedConnection::FullRelay => ConnectionKind::OutboundFullRelay,
            RequestedConnection::BlockRelayOnly => ConnectionKind::BlockRelayOnly,
            RequestedConnection::Feeler => {
                self.open_feeler_to(address, transport);
                return Ok(None);
            }
            RequestedConnection::AddressFetch => {
                let asked = self.ask_for_addresses(address.into(), transport);
                return asked.map(|_asked| None).map_err(|_no_thread| AtCapacity);
            }
        };
        if self.held_count_of(kind) >= self.target_count_of(kind) {
            return Err(AtCapacity);
        }
        // The operator gives the address, whatever the kind of the peer.
        let dialer = self.dialer.for_a_named_peer();
        Ok(Some(
            self.spawn_peer_through(&dialer, address, kind, transport),
        ))
    }

    /// Has `tell` called once the connection to the peer `called` is open or will not be; now, when nobody was called.
    pub(crate) fn tell_once_open(
        &self,
        called: Option<PeerId>,
        tell: impl FnOnce() + Send + 'static,
    ) {
        match called.and_then(|peer| self.peers.get(&peer)) {
            Some(running) => running.traffic.tell_once_open(tell),
            None => tell(),
        }
    }

    /// The kind of the connection to open past the pool's count, if one is due: none while another
    /// such, or a feeler, holds the one place they share, nor when the total has no such place.
    pub(super) fn take_extra_outbound_kind(&mut self, now: Instant) -> Option<ConnectionKind> {
        let is_place_taken = self.feelers.in_progress.is_some()
            || self.count_past_the_target(ConnectionKind::OutboundFullRelay) > 0
            || self.count_past_the_target(ConnectionKind::BlockRelayOnly) > 0;
        if self.candidate_order != CandidateOrder::Random
            || is_place_taken
            || !self.has_room_for_one_more_call()
        {
            return None;
        }
        if self.extra_peers.full_relay == ExtraFullRelay::Wanted {
            return Some(ConnectionKind::OutboundFullRelay);
        }
        let rounds = self.extra_peers.block_relay.as_mut()?;
        if now <= rounds.next_at {
            return None;
        }
        rounds.next_at = now + draw_exponential(rounds.average_interval);
        Some(ConnectionKind::BlockRelayOnly)
    }

    /// The next connection to open, if one is missing or due.
    pub(super) fn next_connection(&mut self, now: Instant) -> Option<WantedConnection> {
        let missing = self
            .next_outbound_kind()
            .or_else(|| self.take_extra_outbound_kind(now));
        if let Some(kind) = missing {
            return Some(WantedConnection {
                kind,
                network: None,
            });
        }
        let network = self.take_network_without_a_peer(now)?;
        Some(WantedConnection {
            kind: ConnectionKind::OutboundFullRelay,
            network: Some(network),
        })
    }

    /// A network the node reaches and has no peer on, though its book knows some, when a look is
    /// due: cut off from one network, the node still hears from the others. The peer comes past the
    /// count, and the one that leaves is never alone on its network.
    fn take_network_without_a_peer(&mut self, now: Instant) -> Option<PeerNetwork> {
        let next_round_at = *self
            .extra_peers
            .next_network_round_at
            .get_or_insert_with(|| now + draw_exponential(NETWORK_ROUND_INTERVAL));
        if now <= next_round_at || !self.has_room_for_a_network_peer() {
            return None;
        }
        let mut lacking = Vec::new();
        for network in PeerNetwork::ALL {
            if !self.has_kept_peer_on(network) && self.book.may_draw_from(network) {
                lacking.push(network);
            }
        }
        let network = *lacking.get(random_below(lacking.len().max(1)))?;
        self.schedule_next_network_round_at(now + draw_exponential(NETWORK_ROUND_INTERVAL));
        crate::log_debug!(
            LogCategory::Net,
            "making a connection for the network {}, on which there is no peer",
            network.name()
        );
        Some(network)
    }

    /// Whether the count of full-relay peers is reached, no more: an operator who keeps fewer than usual
    /// has none to spare, and one connection at a time goes past the count, within the total.
    fn has_room_for_a_network_peer(&self) -> bool {
        let target_count = self.full_relay_target();
        let held_count = self.held_count_of(ConnectionKind::OutboundFullRelay);
        self.candidate_order == CandidateOrder::Random
            && target_count >= DEFAULT_OUTBOUND_PEERS.get()
            && held_count == target_count
            && self.feelers.in_progress.is_none()
            && self.count_past_the_target(ConnectionKind::BlockRelayOnly) == 0
            && self.has_room_for_one_more_call()
    }

    /// Whether a full-relay or manual peer, connected or connecting, is on `network`.
    fn has_kept_peer_on(&self, network: PeerNetwork) -> bool {
        self.peers.values().any(|running| {
            let is_kept_kind = matches!(
                running.kind,
                ConnectionKind::OutboundFullRelay | ConnectionKind::Manual
            );
            is_kept_kind && running.address.network() == network
        })
    }

    /// Brings the next look for a peer of a network without any to `next_round_at`.
    pub fn schedule_next_network_round_at(&mut self, next_round_at: Instant) {
        self.extra_peers.next_network_round_at = Some(next_round_at);
    }

    /// How many connections of `kind`, those being opened included, the pool holds past the count
    /// it keeps of them.
    fn count_past_the_target(&self, kind: ConnectionKind) -> usize {
        self.held_count_of(kind)
            .saturating_sub(self.target_count_of(kind))
    }

    /// The connections of `kind`, those being opened included: not those that a command, or a name, asked for beside the count.
    pub(super) fn held_count_of(&self, kind: ConnectionKind) -> usize {
        let is_counted =
            |running: &&RunningPeer| running.kind == kind && running.asked_by == AskedBy::ThePool;
        self.peers.values().filter(is_counted).count()
    }

    /// The full-relay connections the pool keeps: every peer that the operator names, or of those the node picks what
    /// `-maxconnections` leaves, and those of `-outboundpeers` once they are called.
    fn full_relay_target(&self) -> usize {
        let usual_count = self.options.outbound_peers.get();
        if self.candidate_order == CandidateOrder::OperatorFirst {
            return usual_count;
        }
        let limits = &self.network.limits;
        let count_of = |connections: u32| usize::try_from(connections).unwrap_or(usize::MAX);
        let kept_count = usual_count.min(count_of(limits.outbound_full_relay()));
        match self.extra_peers.more_peers {
            MorePeers::NotYet => kept_count,
            MorePeers::Called => {
                kept_count.saturating_add(count_of(limits.outbound_full_relay_past_the_usual()))
            }
        }
    }

    /// The connections of `kind` the pool keeps.
    pub(super) fn target_count_of(&self, kind: ConnectionKind) -> usize {
        match kind {
            ConnectionKind::OutboundFullRelay | ConnectionKind::Manual => self.full_relay_target(),
            ConnectionKind::BlockRelayOnly => {
                usize::try_from(self.network.limits.block_relay_only()).unwrap_or(usize::MAX)
            }
            ConnectionKind::Inbound => {
                usize::try_from(self.network.limits.inbound()).unwrap_or(usize::MAX)
            }
        }
    }

    /// The connected peers of `kind` when there is one too many of them, for the follower to choose
    /// the one that leaves; empty otherwise.
    #[must_use]
    pub fn peers_past_the_target(&self, kind: ConnectionKind) -> Vec<AutomaticPeer> {
        let connected = self.automatic_peers(kind);
        if connected.len() <= self.target_count_of(kind) {
            return Vec::new();
        }
        connected
    }

    /// The connected peers of `kind`, in the order of their connection attempts.
    #[must_use]
    pub fn automatic_peers(&self, kind: ConnectionKind) -> Vec<AutomaticPeer> {
        let mut found = Vec::new();
        for (peer, running) in &self.peers {
            if !running.is_connected || running.kind != kind {
                continue;
            }
            found.push(AutomaticPeer {
                peer: *peer,
                connected_at: running.facts.connected_at,
                last_block_seconds: running.facts.last_block_time_seconds,
                last_announcement_seconds: running.last_block_announcement_seconds,
                is_alone_on_its_network: self.is_alone_on_its_network(running),
            });
        }
        found
    }

    fn is_alone_on_its_network(&self, weighed: &RunningPeer) -> bool {
        let is_counted = |running: &&RunningPeer| {
            let is_kept_kind = matches!(
                running.kind,
                ConnectionKind::OutboundFullRelay | ConnectionKind::Manual
            );
            running.is_connected
                && is_kept_kind
                && running.address.network() == weighed.address.network()
        };
        self.peers.values().filter(is_counted).count() <= 1
    }
}

#[cfg(test)]
#[path = "known_extra_peers_tests.rs"]
mod known_extra_peers_tests;
