//! The node's own addresses, and the one it gives each peer.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::address_book::random_below;
use crate::peer_endpoint::{PeerHost, PeerNetwork, ReachableNetworks};
use crate::port_mapping::Routers;

/// The scores of a local address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocalScore {
    /// An interface's address.
    Interface = 1,
    /// An address the node binds.
    Bound = 2,
    /// An address outside, which a router leads to the node.
    Mapped = 3,
    /// `-externalip`.
    Manual = 4,
}

impl LocalScore {
    pub(crate) const fn points(self) -> u32 {
        match self {
            LocalScore::Interface => 1,
            LocalScore::Bound => 2,
            LocalScore::Mapped => 3,
            LocalScore::Manual => 4,
        }
    }
}

/// `-discover`, as the table reads it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LocalDiscovery {
    /// Bound addresses and the peers' votes count.
    Enabled,
    /// Only manual addresses count.
    #[default]
    Disabled,
}

/// What became of an address offered to the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalAdmission {
    /// Kept, or its score raised.
    Kept,
    /// Of no use to a peer elsewhere: never one of ours.
    NotRoutable,
    /// Of a network the node keeps out of.
    OutOfReach,
    /// Below a manual score with discovery off.
    DiscoveryOff,
}

/// One address of ours: its score and the port it listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocalEntry {
    score: u32,
    port: u16,
}

/// The node's own addresses, keyed by host.
#[derive(Debug, Clone, Default)]
pub struct LocalAddresses {
    entries: BTreeMap<IpAddr, LocalEntry>,
    discovery: LocalDiscovery,
    /// The networks the node is on for its peers: an address of another is neither kept nor told,
    /// even when the operator gives it.
    reachable: ReachableNetworks,
}

/// What the node knows of a peer when it chooses the address to give it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerView {
    /// The peer's address.
    pub peer_address: SocketAddr,
    /// The address the peer says it reached us at.
    pub seen_as: Option<SocketAddr>,
    /// Whether the peer connected to us.
    pub direction: PeerDirection,
}

/// Who opened a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerDirection {
    /// The peer.
    Inbound,
    /// The node.
    Outbound,
}

/// Whether the node tells its peers its own address (`--advertise-address`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AddressAdvertisement {
    /// Never: the operator does not want the node to be found.
    #[default]
    Off,
    /// Once out of the initial download, while listening, to every peer taking part in address
    /// relay, about once a day.
    Ordinary,
}

/// Whether the router is asked to open the listening port (`-natpmp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PortMapping {
    #[default]
    Off,
    /// The address it opens is one of the node's own; whether the peers are told is
    /// [`AddressAdvertisement`]'s alone to say.
    AskedOf(Routers),
}

/// How the node learns and gives its own address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalAddressPolicy {
    /// The listening port.
    pub listen_port: u16,
    /// `-discover`.
    pub discovery: LocalDiscovery,
    /// Whether the node's own address is advertised.
    pub advertisement: AddressAdvertisement,
    pub port_mapping: PortMapping,
    /// The operator's `--externalip` addresses.
    pub external: Vec<SocketAddr>,
}

impl LocalAddressPolicy {
    /// The table of the node's own addresses this policy starts from, for a node on `networks`: the operator's, kept even
    /// with discovery off.
    #[must_use]
    pub fn starting_table(&self, networks: ReachableNetworks) -> LocalAddresses {
        let mut table = LocalAddresses::new(self.discovery).kept_to(networks);
        for address in &self.external {
            // An unroutable `--externalip` is not kept.
            let _admission = table.add(*address, LocalScore::Manual);
        }
        table
    }
}

/// How well one address reaches another, the worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reachability {
    Unreachable,
    Default,
    Teredo,
    Ipv6Weak,
    Ipv4,
    Ipv6Strong,
    /// From CJDNS to CJDNS.
    Private,
}

/// The network of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtendedNetwork {
    Unroutable,
    Ipv4,
    Ipv6,
    Teredo,
    Cjdns,
}

impl LocalAddresses {
    /// An empty table, with `discovery`.
    #[must_use]
    pub fn new(discovery: LocalDiscovery) -> LocalAddresses {
        LocalAddresses {
            entries: BTreeMap::new(),
            discovery,
            reachable: ReachableNetworks::default(),
        }
    }

    /// The same table, for a node that keeps to `networks`; the addresses of the others are
    /// forgotten.
    #[must_use]
    pub fn kept_to(self, networks: ReachableNetworks) -> LocalAddresses {
        let mut table = LocalAddresses {
            reachable: networks,
            ..self
        };
        table
            .entries
            .retain(|address, _| networks.contains(host_for(networks, *address).network()));
        table
    }

    fn is_out_of_reach(&self, address: IpAddr) -> bool {
        let host = host_for(self.reachable, address);
        !self.reachable.contains(host.network())
    }

    /// Whether a peer elsewhere reaches `address`.
    fn is_routable_here(&self, address: IpAddr) -> bool {
        host_for(self.reachable, address).is_routable()
    }

    /// `address` kept with `score`, or its score raised by one when it is offered again at least as
    /// high.
    pub fn add(&mut self, address: SocketAddr, score: LocalScore) -> LocalAdmission {
        if !self.is_routable_here(address.ip()) {
            return LocalAdmission::NotRoutable;
        }
        if self.is_out_of_reach(address.ip()) {
            return LocalAdmission::OutOfReach;
        }
        if self.discovery == LocalDiscovery::Disabled && score < LocalScore::Manual {
            return LocalAdmission::DiscoveryOff;
        }
        let points = score.points();
        match self.entries.get_mut(&address.ip()) {
            None => {
                let entry = LocalEntry {
                    score: points,
                    port: address.port(),
                };
                self.entries.insert(address.ip(), entry);
            }
            Some(entry) if points >= entry.score => {
                entry.score = points.saturating_add(1);
                entry.port = address.port();
            }
            Some(_) => {}
        }
        LocalAdmission::Kept
    }

    /// A vote for `address` when it is known; whether it was.
    pub fn seen(&mut self, address: SocketAddr) -> bool {
        let Some(entry) = self.entries.get_mut(&address.ip()) else {
            return false;
        };
        entry.score = entry.score.saturating_add(1);
        true
    }

    /// Whether `address` is one of ours.
    #[must_use]
    pub fn contains(&self, address: SocketAddr) -> bool {
        self.entries.contains_key(&address.ip())
    }

    /// Every address of the table, each with its score.
    pub fn with_scores(&self) -> impl Iterator<Item = (SocketAddr, u32)> {
        self.entries
            .iter()
            .map(|(address, entry)| (SocketAddr::new(*address, entry.port), entry.score))
    }

    /// The score of `address`, zero when unknown.
    #[must_use]
    pub fn score_of(&self, address: SocketAddr) -> u32 {
        self.entries
            .get(&address.ip())
            .map_or(0, |entry| entry.score)
    }

    /// The best address for a peer at `peer_address`, by reachability from it, then by score.
    #[must_use]
    pub fn best_for(&self, peer_address: SocketAddr) -> Option<SocketAddr> {
        let mut best: Option<(Reachability, u32, SocketAddr)> = None;
        for (host, entry) in &self.entries {
            let reachability = reachability_from(
                host_for(self.reachable, *host),
                host_for(self.reachable, peer_address.ip()),
            );
            let is_better = best.is_none_or(|(best_reachability, best_score, _)| {
                (reachability, entry.score) > (best_reachability, best_score)
            });
            if is_better {
                best = Some((
                    reachability,
                    entry.score,
                    SocketAddr::new(*host, entry.port),
                ));
            }
        }
        best.map(|(_, _, address)| address)
    }

    /// The address to give a peer, with `listen_port` when it has none; `None` when nothing
    /// routable is known.
    #[must_use]
    pub fn address_for_peer(&self, view: PeerView, listen_port: u16) -> Option<SocketAddr> {
        let unspecified = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), listen_port);
        let mut chosen = self.best_for(view.peer_address).unwrap_or(unspecified);
        if let Some(seen_as) = self.usable_view_of(view)
            && self.prefers_view_over(chosen)
        {
            chosen = match view.direction {
                PeerDirection::Inbound => seen_as,
                PeerDirection::Outbound => SocketAddr::new(seen_as.ip(), chosen.port()),
            };
        }
        self.is_routable_here(chosen.ip()).then_some(chosen)
    }

    /// The peer's view of us, when discovery is on and both the peer and its view are routable.
    fn usable_view_of(&self, view: PeerView) -> Option<SocketAddr> {
        if self.discovery == LocalDiscovery::Disabled
            || !self.is_routable_here(view.peer_address.ip())
        {
            return None;
        }
        let seen_as = view.seen_as?;
        let is_of_use = self.is_routable_here(seen_as.ip()) && !self.is_out_of_reach(seen_as.ip());
        is_of_use.then_some(seen_as)
    }

    /// Whether the peer's view replaces `chosen`: always when `chosen` is unroutable; otherwise one
    /// time in two, one in eight past a manual score.
    fn prefers_view_over(&self, chosen: SocketAddr) -> bool {
        if !self.is_routable_here(chosen.ip()) {
            return true;
        }
        let odds = if self.score_of(chosen) > LocalScore::Manual.points() {
            CHANCE_PAST_MANUAL_SCORE
        } else {
            CHANCE_OTHERWISE
        };
        random_below(odds) == 0
    }
}

/// One in eight: `randbits(3) == 0` past a manual score.
const CHANCE_PAST_MANUAL_SCORE: usize = 8;
/// One in two: `randbits(1) == 0`.
const CHANCE_OTHERWISE: usize = 2;

/// `address` as a node on `networks` reads it: on CJDNS when it is of that range and the node is there.
fn host_for(networks: ReachableNetworks, address: IpAddr) -> PeerHost {
    let host = PeerHost::Internet(address);
    if networks.contains(PeerNetwork::Cjdns) {
        host.read_with_cjdns()
    } else {
        host
    }
}

/// How well a peer at `peer_host` reaches our `host`.
fn reachability_from(host: impl Into<PeerHost>, peer_host: impl Into<PeerHost>) -> Reachability {
    let host = host.into();
    let our_network = extended_network_of(host);
    if our_network == ExtendedNetwork::Unroutable {
        return Reachability::Unreachable;
    }
    let is_tunnel = is_tunnelled(host);
    match (extended_network_of(peer_host.into()), our_network) {
        (ExtendedNetwork::Cjdns, ExtendedNetwork::Cjdns) => Reachability::Private,
        (ExtendedNetwork::Cjdns, _)
        | (_, ExtendedNetwork::Cjdns | ExtendedNetwork::Unroutable)
        | (ExtendedNetwork::Ipv4, ExtendedNetwork::Ipv6 | ExtendedNetwork::Teredo) => {
            Reachability::Default
        }
        (
            ExtendedNetwork::Ipv4
            | ExtendedNetwork::Ipv6
            | ExtendedNetwork::Teredo
            | ExtendedNetwork::Unroutable,
            ExtendedNetwork::Ipv4,
        ) => Reachability::Ipv4,
        (ExtendedNetwork::Ipv6, ExtendedNetwork::Ipv6) if !is_tunnel => Reachability::Ipv6Strong,
        (
            ExtendedNetwork::Ipv6 | ExtendedNetwork::Teredo | ExtendedNetwork::Unroutable,
            ExtendedNetwork::Ipv6,
        ) => Reachability::Ipv6Weak,
        (
            ExtendedNetwork::Ipv6 | ExtendedNetwork::Teredo | ExtendedNetwork::Unroutable,
            ExtendedNetwork::Teredo,
        ) => Reachability::Teredo,
    }
}

/// Unroutable, CJDNS, Teredo (RFC4380, `2001::/32`), IPv4 or IPv6. An IPv4 address mapped into IPv6 is
/// unroutable for the node ([`PeerHost::is_routable`]).
fn extended_network_of(host: PeerHost) -> ExtendedNetwork {
    if !host.is_routable() {
        return ExtendedNetwork::Unroutable;
    }
    let ipv6_address = match host {
        PeerHost::Internet(IpAddr::V6(ipv6_address)) => ipv6_address,
        PeerHost::Internet(IpAddr::V4(_)) => return ExtendedNetwork::Ipv4,
        PeerHost::Cjdns(_) => return ExtendedNetwork::Cjdns,
        // Its address is told apart: it is not in the table.
        PeerHost::Onion(_) | PeerHost::I2p(_) => return ExtendedNetwork::Unroutable,
    };
    let [first_segment, second_segment, ..] = ipv6_address.segments();
    if first_segment == TEREDO_FIRST_SEGMENT && second_segment == 0 {
        return ExtendedNetwork::Teredo;
    }
    ExtendedNetwork::Ipv6
}

/// Teredo's prefix, `2001::/32` (RFC4380).
const TEREDO_FIRST_SEGMENT: u16 = 0x2001;
/// 6to4's prefix, `2002::/16` (RFC3964).
const SIX_TO_FOUR_FIRST_SEGMENT: u16 = 0x2002;
/// The well-known prefix of IPv4-embedded IPv6, `64:ff9b::/96` (RFC6052).
const RFC6052_PREFIX: [u16; 6] = [0x64, 0xff9b, 0, 0, 0, 0];
/// The prefix of IPv4-translated addresses, `::ffff:0:0:0/96` (RFC6145).
const RFC6145_PREFIX: [u16; 6] = [0, 0, 0, 0, 0xffff, 0];

/// 6to4, RFC6052 or RFC6145, which the node prefers less than native IPv6.
fn is_tunnelled(host: PeerHost) -> bool {
    let PeerHost::Internet(IpAddr::V6(ipv6_address)) = host else {
        return false;
    };
    let segments = ipv6_address.segments();
    let [first_segment, ..] = segments;
    let prefix = segments.get(..RFC6052_PREFIX.len());
    first_segment == SIX_TO_FOUR_FIRST_SEGMENT
        || prefix == Some(&RFC6052_PREFIX[..])
        || prefix == Some(&RFC6145_PREFIX[..])
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::{
        LocalAddresses, LocalAdmission, LocalDiscovery, LocalScore, PeerDirection, PeerView,
        Reachability, reachability_from,
    };
    use crate::peer_endpoint::{PeerNetwork, ReachableNetworks};

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn view(peer: &str, seen_as: Option<&str>, direction: PeerDirection) -> PeerView {
        PeerView {
            peer_address: address(peer),
            seen_as: seen_as.map(address),
            direction,
        }
    }

    #[test]
    fn passing_an_external_address_is_given_to_every_peer() {
        let mut local = LocalAddresses::new(LocalDiscovery::Disabled);
        local.add(address("203.0.114.7:8333"), LocalScore::Manual);

        let given = local.address_for_peer(
            view(
                "8.8.8.8:8333",
                Some("9.9.9.9:8333"),
                PeerDirection::Outbound,
            ),
            8_333,
        );

        assert_eq!(given, Some(address("203.0.114.7:8333")));
    }

    #[test]
    fn breaking_nothing_routable_is_ever_kept_or_given() {
        let mut local = LocalAddresses::new(LocalDiscovery::Enabled);

        assert_eq!(
            local.add(address("192.168.1.2:8333"), LocalScore::Manual),
            LocalAdmission::NotRoutable
        );
        assert_eq!(
            local.add(address("127.0.0.1:8333"), LocalScore::Bound),
            LocalAdmission::NotRoutable
        );
        let given = local.address_for_peer(
            view(
                "8.8.8.8:8333",
                Some("10.0.0.1:8333"),
                PeerDirection::Inbound,
            ),
            8_333,
        );
        assert_eq!(given, None);
    }

    /// Discovery off: neither a bound address nor the peer's view counts; a manual one still does.
    #[test]
    fn neutral_discovery_off_keeps_only_manual_addresses_and_ignores_the_peers_view() {
        let mut local = LocalAddresses::new(LocalDiscovery::Disabled);

        assert_eq!(
            local.add(address("203.0.114.7:8333"), LocalScore::Bound),
            LocalAdmission::DiscoveryOff
        );
        let given = local.address_for_peer(
            view("8.8.8.8:8333", Some("9.9.9.9:8333"), PeerDirection::Inbound),
            8_333,
        );
        assert_eq!(given, None);
    }

    /// A node kept to Tor tells nobody its address of the Internet: not the one it binds, not the
    /// one its peers see, not even the one the operator gives.
    #[test]
    fn breaking_an_address_of_a_network_left_out_is_neither_kept_nor_told() {
        let mut given_before = LocalAddresses::new(LocalDiscovery::Enabled);
        given_before.add(address("203.0.114.7:8333"), LocalScore::Manual);
        let only_tor = ReachableNetworks::none().with(PeerNetwork::Onion);
        let mut local = given_before.kept_to(only_tor);

        assert!(!local.contains(address("203.0.114.7:8333")));
        for score in [LocalScore::Bound, LocalScore::Manual] {
            assert_eq!(
                local.add(address("203.0.114.7:8333"), score),
                LocalAdmission::OutOfReach
            );
        }
        let told = local.address_for_peer(
            view("8.8.8.8:8333", Some("9.9.9.9:8333"), PeerDirection::Inbound),
            8_333,
        );
        assert_eq!(told, None);
    }

    /// The peer's view replaces an unknown address: whole for an inbound peer, its host only for an
    /// outbound one, whose port the peer cannot see.
    const OUR_CJDNS: &str = "[fc32:17ea::1]:8333";

    fn on_cjdns() -> LocalAddresses {
        let networks = ReachableNetworks::default().with(PeerNetwork::Cjdns);
        let mut local = LocalAddresses::new(LocalDiscovery::Disabled).kept_to(networks);
        for own in [OUR_CJDNS, "203.0.114.7:8333"] {
            let kept = local.add(address(own), LocalScore::Manual);
            assert_eq!(kept, LocalAdmission::Kept);
        }
        local
    }

    /// Each peer is told where the node is on its own network.
    #[test]
    fn passing_a_peer_on_cjdns_is_told_the_address_of_the_node_there() {
        let local = on_cjdns();
        let given = |peer| local.address_for_peer(view(peer, None, PeerDirection::Outbound), 1);

        assert_eq!(given("[fc68:7026::2]:8333"), Some(address(OUR_CJDNS)));
        assert_eq!(given("8.8.8.8:8333"), Some(address("203.0.114.7:8333")));
    }

    #[test]
    fn neutral_an_address_of_that_range_is_nobodys_without_cjdns() {
        let mut local = LocalAddresses::new(LocalDiscovery::Enabled);

        let refused = local.add(address(OUR_CJDNS), LocalScore::Manual);

        assert_eq!(refused, LocalAdmission::NotRoutable);
    }

    #[test]
    fn inverse_inbound_and_outbound_peers_lend_their_view_differently() {
        let local = LocalAddresses::new(LocalDiscovery::Enabled);

        let inbound = local.address_for_peer(
            view(
                "8.8.8.8:51000",
                Some("9.9.9.9:8333"),
                PeerDirection::Inbound,
            ),
            8_333,
        );
        let outbound = local.address_for_peer(
            view(
                "8.8.8.8:8333",
                Some("9.9.9.9:41234"),
                PeerDirection::Outbound,
            ),
            8_333,
        );

        assert_eq!(inbound, Some(address("9.9.9.9:8333")));
        assert_eq!(outbound, Some(address("9.9.9.9:8333")));
    }

    /// The bookkeeping: a second offer at least as high adds one, a vote adds one, the best address
    /// goes by reachability before score.
    #[test]
    fn derived_scores_and_reachability_follow_the_rules() {
        let mut local = LocalAddresses::new(LocalDiscovery::Enabled);
        local.add(address("203.0.114.7:8333"), LocalScore::Bound);
        local.add(address("203.0.114.7:8333"), LocalScore::Bound);
        assert_eq!(local.score_of(address("203.0.114.7:1")), 3);
        assert!(local.seen(address("203.0.114.7:9999")));
        assert!(!local.seen(address("203.0.114.8:8333")));
        assert_eq!(local.score_of(address("203.0.114.7:8333")), 4);
        local.add(address("[2a01:4f8::1]:8333"), LocalScore::Manual);

        assert_eq!(
            local.best_for(address("[2a01:4f9::2]:8333")),
            Some(address("[2a01:4f8::1]:8333"))
        );
        assert_eq!(
            local.best_for(address("8.8.8.8:8333")),
            Some(address("203.0.114.7:8333"))
        );
        let ipv4 = address("8.8.8.8:1").ip();
        let six_to_four = address("[2002:808:808::1]:1").ip();
        assert_eq!(reachability_from(ipv4, six_to_four), Reachability::Ipv4);
        assert_eq!(
            reachability_from(six_to_four, six_to_four),
            Reachability::Ipv6Weak
        );
        assert!(local.contains(address("203.0.114.7:1")));
    }
}
