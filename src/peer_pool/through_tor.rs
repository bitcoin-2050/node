//! The peers that come through Tor: where the node listens for them, the onion service that leads
//! them there, and what none of them is told.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::mpsc::{self, Receiver};

use bitcoin2050_p2p::message::ServiceFlags;

use super::{GossipedAddress, PeerPool, RunningPeer, gossiped_own_address, seconds_now};
use crate::address_relay::{WantedAddresses, pick_addresses};
use crate::as_map::AsMap;
use crate::dialer::{Proxy, StreamIsolation};
use crate::listener::{ListenError, Listener};
use crate::local_address::LocalScore;
use crate::logging::LogCategory;
use crate::peer_directions::NodeHost;
use crate::peer_endpoint::{OnionEndpoint, PeerEndpoint, PeerHost, PeerNetwork, UNKNOWN_ENDPOINT};
use crate::services::requests::{LocalAddressInfo, NetworkReach};
use crate::tor::{OnionServiceSettings, ServiceTarget, TorController, TorNews};

/// The most hosts remembered as those Tor calls from: one, unless the operator runs several.
const MOST_TOR_HOSTS: usize = 64;

/// How a peer and the node reach each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arrival {
    /// On the network of its address.
    OnItsOwnNetwork,
    /// It came to the address the node keeps for its onion service: the address it shows is Tor's.
    ThroughTor,
}

/// What the pool keeps of the peers that come through Tor.
#[derive(Debug, Default)]
pub(super) struct ThroughTor {
    /// The sockets kept for them.
    listener: Option<Listener>,
    /// The thread that keeps the service, and what it tells.
    service: Option<(TorController, Receiver<TorNews>)>,
    /// The onion service Tor made for the node, while it lasts.
    made_by_tor: Option<OnionEndpoint>,
    /// Those the operator made and named.
    named_by_the_operator: Vec<OnionEndpoint>,
    /// Whether the onion services are dialled once Tor says the way.
    is_way_wanted: bool,
    /// Whether Tor is asked for that way, which it may say at any time.
    is_way_asked: bool,
    /// The hosts Tor calls from: every peer behind them has the same address.
    hosts: HashSet<PeerHost>,
}

impl ThroughTor {
    /// The onion service that leads to the node, if one does.
    pub(super) fn own_service(&self) -> Option<OnionEndpoint> {
        let named = self.named_by_the_operator.first().copied();
        self.made_by_tor.or(named)
    }

    /// Whether every peer behind `host` came through Tor: leaving one must not close the door to
    /// the others.
    pub(super) fn is_shared_host(&self, host: &PeerHost) -> bool {
        self.hosts.contains(host)
    }
}

impl PeerPool {
    /// Listens on `binds` for the peers that come through Tor alone; the addresses bound, a port
    /// of 0 given replaced by the one chosen.
    ///
    /// # Errors
    ///
    /// [`ListenError`] for an address that cannot be bound.
    pub fn listen_for_onions(
        &mut self,
        binds: &[SocketAddr],
    ) -> Result<Vec<SocketAddr>, ListenError> {
        if binds.is_empty() {
            return Ok(Vec::new());
        }
        let listener = Listener::bind(binds, &self.events_sender)?;
        let bound = listener.local_addresses().to_vec();
        for address in &bound {
            crate::log_info!("Bound to {address}");
        }
        crate::log_info!("listening on {bound:?} for the peers that come through Tor");
        self.through_tor.listener = Some(listener);
        Ok(bound)
    }

    /// The onion services the operator made for the node, by Tor's own configuration.
    pub fn name_own_onions(&mut self, onions: Vec<OnionEndpoint>) {
        self.through_tor.named_by_the_operator = onions;
        self.note_own_onion();
    }

    /// Whether the onion services are dialled once Tor says the way.
    pub fn want_onions(&mut self, is_wanted: bool) {
        self.through_tor.is_way_wanted = is_wanted;
    }

    /// Whether Tor is to say the way to the onion services: the pool knows it before it asks
    /// anybody for addresses.
    pub fn await_the_way_from_tor(&mut self, is_asked: bool) {
        self.through_tor.is_way_asked = is_asked;
    }

    /// Asks Tor for an onion service that leads to `target`, and keeps it for as long as the pool
    /// lives. Without a thread for it, the node goes on without the service.
    pub fn keep_onion_service(&mut self, settings: OnionServiceSettings, target: ServiceTarget) {
        let (teller, news) = mpsc::channel();
        match TorController::start(settings, target, teller) {
            Ok(controller) => self.through_tor.service = Some((controller, news)),
            Err(error) => {
                self.through_tor.is_way_asked = false;
                crate::log_warning!("tor: no thread for the onion service: {error}");
            }
        }
    }

    /// Takes what Tor's control port told since the last look.
    pub(super) fn take_tor_news(&mut self) {
        while let Some(news) = self.next_tor_news() {
            self.take_one_news(news);
        }
    }

    fn take_one_news(&mut self, news: TorNews) {
        match news {
            TorNews::ProxyFound(address) => self.take_the_way_to_onions(address),
            TorNews::ServicePublished(service) => {
                self.through_tor.made_by_tor = Some(service);
                self.note_own_onion();
            }
            TorNews::ServiceGone => {
                self.through_tor.made_by_tor = None;
                self.note_own_onion();
            }
        }
    }

    fn next_tor_news(&self) -> Option<TorNews> {
        let (_controller, news) = self.through_tor.service.as_ref()?;
        news.try_recv().ok()
    }

    /// Reaches the onion services through Tor's own proxy, each connection on a circuit of its
    /// own, and picks peers among them when the operator did not leave them out.
    fn take_the_way_to_onions(&mut self, address: SocketAddr) {
        let proxy = Proxy {
            address: address.into(),
            isolation: StreamIsolation::PerConnection,
        };
        self.dialer.route(PeerNetwork::Onion, Some(proxy));
        crate::log_debug!(
            LogCategory::Tor,
            "onion services are dialled through {address}"
        );
        if self.through_tor.is_way_wanted {
            self.reach(self.reachable.with(PeerNetwork::Onion));
        }
        self.look_at_added_nodes_now();
    }

    /// Whether `host` is an onion service whose way Tor has yet to say: asked now, it would be
    /// asked for nothing.
    pub(super) fn awaits_the_way_to(&self, host: &NodeHost) -> bool {
        let is_onion = matches!(host, NodeHost::Endpoint(PeerEndpoint::Onion(_)));
        let has_a_way = self.dialer.proxy_of(PeerNetwork::Onion).is_some();
        is_onion && !has_a_way && self.through_tor.is_way_asked
    }

    /// The book never gives the node its own service to dial.
    fn note_own_onion(&mut self) {
        let own_service = self.through_tor.own_service();
        let host = own_service.map(|service| PeerHost::Onion(service.address));
        self.book.keep_from_dialling(host);
    }

    /// Whether a connection accepted at `local_address` came through Tor.
    pub(super) fn is_kept_for_tor(&self, local_address: SocketAddr) -> bool {
        let listener = self.through_tor.listener.as_ref();
        listener.is_some_and(|listener| listener.local_addresses().contains(&local_address))
    }

    /// Notes the host a peer that came through Tor calls from.
    pub(super) fn note_tor_host(&mut self, host: PeerHost) {
        if self.through_tor.hosts.len() < MOST_TOR_HOSTS {
            self.through_tor.hosts.insert(host);
        }
    }

    /// The address the node's `version` tells an inbound peer it is seen at: none when it came
    /// through Tor, or from the node's own proxy, whose address it must not learn.
    pub(super) fn address_told_to_inbound(
        &self,
        peer_address: SocketAddr,
        came_through_tor: bool,
    ) -> PeerEndpoint {
        if came_through_tor || self.dialer.is_a_proxy(peer_address.ip()) {
            return UNKNOWN_ENDPOINT;
        }
        self.as_read_here(peer_address.into())
    }

    /// How the node stands towards each network, and the addresses it knows as its own.
    #[must_use]
    pub fn network_reach(&self) -> NetworkReach {
        let mut local_addresses = Vec::new();
        for (address, score) in self.local_addresses.with_scores() {
            local_addresses.push(LocalAddressInfo {
                endpoint: self.as_read_here(address.into()),
                score,
            });
        }
        if let Some(service) = self.service_to_tell() {
            local_addresses.push(LocalAddressInfo {
                endpoint: PeerEndpoint::Onion(service),
                score: LocalScore::Manual.points(),
            });
        }
        if let Some(endpoint) = self.through_i2p.own_endpoint() {
            local_addresses.push(LocalAddressInfo {
                endpoint,
                score: LocalScore::Manual.points(),
            });
        }
        NetworkReach {
            is_active: self.is_network_active(),
            reachable: self.reachable,
            dialer: self.dialer,
            map_version: self.book.map().map(AsMap::version_text),
            local_addresses,
        }
    }

    /// The addresses wanted among those the book knows and would tell, in a random order.
    #[must_use]
    pub fn node_addresses(&self, wanted: WantedAddresses) -> Vec<GossipedAddress> {
        let known = self.book.records_to_remember();
        let share_count = wanted.most.unwrap_or(known.len());
        pick_addresses(known, share_count, u64::from(seconds_now()), |gossiped| {
            PeerEndpoint::of_gossip(gossiped).is_some_and(|endpoint| {
                wanted.is_on_its_network(&endpoint) && !self.book.is_shunned(endpoint.host())
            })
        })
    }

    /// The onion service that the peers of Tor are told: the one that the operator names, whatever the networks that the node calls; one that Tor made for
    /// it, as long as it is on that network.
    fn service_to_tell(&self) -> Option<OnionEndpoint> {
        if self.reachable.contains(PeerNetwork::Onion) {
            return self.through_tor.own_service();
        }
        self.through_tor.named_by_the_operator.first().copied()
    }

    /// The node's own onion service as gossip, for the peers of Tor alone: told to another, it would
    /// tie the service to the node's address.
    pub(super) fn own_onion_as_gossip(
        &self,
        services: ServiceFlags,
        now_seconds: u32,
    ) -> Option<GossipedAddress> {
        let service = self.service_to_tell()?;
        let endpoint = PeerEndpoint::Onion(service);
        Some(gossiped_own_address(endpoint, services, now_seconds))
    }
}

#[cfg(test)]
#[path = "through_tor_tests.rs"]
mod tests;

impl RunningPeer {
    /// The network the peer is reached on, or came through.
    pub(super) fn connected_network(&self) -> PeerNetwork {
        match self.arrival {
            Arrival::OnItsOwnNetwork => self.address.network(),
            Arrival::ThroughTor => PeerNetwork::Onion,
        }
    }
}
