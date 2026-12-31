//! Which addresses each peer has been told, how many it may send us, and when we tell it our own.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::address::{AddressEncoding, AddressMessage, GossipedAddress, NetworkAddress};
use crate::address_book::{is_routable, random_below};
use crate::clock::Instant;
use crate::peer_endpoint::{PeerEndpoint, ReachableNetworks};
use crate::peer_pool::PeerId;
use crate::rolling_bloom::RollingBloomFilter;
use crate::siphash::{SipHashKey, siphash_2_4};

/// The most addresses one message carries and one peer waits for.
pub const MAX_ADDRESSES_TO_SEND: usize = 1_000;
/// The share of the book one `getaddr` answer holds at most, in percent.
pub const MAX_PERCENT_ADDRESSES_TO_SEND: usize = 23;
/// The average time between two address messages to a peer.
pub const AVERAGE_ADDRESS_BROADCAST_INTERVAL: Duration = Duration::from_secs(30);
/// How long a relay destination stays the same for an address.
const ROTATE_RELAY_DESTINATION_SECONDS: u64 = 24 * 60 * 60;
/// The addresses remembered as known to a peer: the size.
const KNOWN_ADDRESSES_PER_PEER: u32 = 5_000;
/// The false positive rate.
const KNOWN_ADDRESSES_FALSE_POSITIVE_RATE: f64 = 0.001;
/// How young an address must be to be relayed on.
const RELAYED_ADDRESS_MAX_AGE_SECONDS: u64 = 10 * 60;
/// The most destinations of a relayed address.
const RELAY_DESTINATIONS: usize = 2;
/// How long a `getaddr` answer is kept at least: the 21 hours.
const ANSWER_CACHE_LIFETIME: Duration = Duration::from_hours(21);
/// The random spread added to it: the 6 hours.
const ANSWER_CACHE_SPREAD_SECONDS: usize = 6 * 60 * 60;
/// An address not seen for this long is not shared.
const ADDRESS_HORIZON_SECONDS: u64 = 30 * 24 * 60 * 60;
/// How far in the future an address may be dated and still be shared.
const ADDRESS_FUTURE_TOLERANCE_SECONDS: u64 = 10 * 60;
/// A hundred percent.
const WHOLE_PERCENT: usize = 100;

/// One peer's side of address relay.
#[derive(Debug, Clone)]
pub struct PeerAddressRelay {
    is_enabled: bool,
    wants_addrv2: bool,
    has_answered_getaddr: bool,
    known: KnownAddresses,
    to_send: Vec<GossipedAddress>,
    next_send_at: Option<Instant>,
}

/// How a peer starts with address relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayStart {
    /// From its handshake: an outbound full-relay or manual peer.
    Enabled,
    /// On its first address message: an inbound peer.
    OnFirstAddressMessage,
    /// Never: a block-relay-only peer.
    Never,
}

/// What to do with a peer's `getaddr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetAddrDecision {
    /// Answer it: the first from an inbound peer.
    Answer,
    /// Ignore it: from an outbound peer.
    IgnoredFromOutbound,
    /// Ignore it: this inbound peer was answered already.
    IgnoredRepeated,
}

impl PeerAddressRelay {
    /// A peer's address relay, starting as `start` says; addresses go to it as `addrv2` when
    /// `wants_addrv2`.
    #[must_use]
    pub fn new(start: RelayStart, wants_addrv2: bool) -> PeerAddressRelay {
        PeerAddressRelay {
            is_enabled: start == RelayStart::Enabled,
            wants_addrv2,
            has_answered_getaddr: false,
            known: KnownAddresses::default(),
            to_send: Vec::new(),
            next_send_at: None,
        }
    }

    /// Whether the peer takes part in address relay now.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.is_enabled
    }

    /// The peer sent an address message: an inbound peer starts taking part, a block-relay-only one
    /// never does; what it sent is known to it.
    pub fn take_gossip_from_peer(&mut self, start: RelayStart, addresses: &[GossipedAddress]) {
        if start == RelayStart::Never {
            return;
        }
        self.is_enabled = true;
        for gossiped in addresses {
            self.known.insert(gossiped);
        }
    }

    /// The peer sent `getaddr`: the decision, and its bookkeeping (module documentation).
    pub fn take_getaddr(&mut self, start: RelayStart) -> GetAddrDecision {
        if start != RelayStart::OnFirstAddressMessage {
            return GetAddrDecision::IgnoredFromOutbound;
        }
        self.is_enabled = true;
        if self.has_answered_getaddr {
            return GetAddrDecision::IgnoredRepeated;
        }
        self.has_answered_getaddr = true;
        self.to_send.clear();
        GetAddrDecision::Answer
    }

    /// Queues `address` unless the peer knows it or cannot read it; past [`MAX_ADDRESSES_TO_SEND`],
    /// it replaces one at random.
    pub fn push(&mut self, address: GossipedAddress) {
        if !self.is_enabled || self.known.contains(&address) || !self.can_read(&address) {
            return;
        }
        if self.to_send.len() < MAX_ADDRESSES_TO_SEND {
            self.to_send.push(address);
            return;
        }
        let replaced = random_below(self.to_send.len());
        if let Some(slot) = self.to_send.get_mut(replaced) {
            *slot = address;
        }
    }

    /// Forgets what the peer knows.
    pub fn forget_known(&mut self) {
        self.known.reset();
    }

    /// The node's first self-announcement to the peer, alone in its own message, so that a rate
    /// limit with few starting tokens does not drop it; `None` when the peer cannot read the
    /// address.
    #[must_use]
    pub fn self_announcement(&self, address: GossipedAddress) -> Option<AddressMessage> {
        if !self.can_read(&address) {
            return None;
        }
        let encoding = if self.wants_addrv2 {
            AddressEncoding::AddrV2
        } else {
            AddressEncoding::Addr
        };
        AddressMessage::new(encoding, vec![address]).ok()
    }

    /// Whether the peer can read `address`: `addr` carries IPv4 and IPv6 only.
    #[must_use]
    pub fn can_read(&self, address: &GossipedAddress) -> bool {
        if self.wants_addrv2 {
            return true;
        }
        match address.address {
            NetworkAddress::Ipv4(_) | NetworkAddress::Ipv6(_) => true,
            NetworkAddress::Other { .. } => false,
        }
    }

    /// The trickle: once due, the addresses waiting that the peer does not know yet, in one
    /// message, and the next time drawn; `None` when not due or nothing is left to send.
    pub fn take_due_message(
        &mut self,
        now: Instant,
        interval_draw: impl FnOnce() -> Duration,
    ) -> Option<AddressMessage> {
        if !self.is_enabled {
            return None;
        }
        if self.next_send_at.is_some_and(|due_at| now <= due_at) {
            return None;
        }
        self.next_send_at = Some(now + interval_draw());
        let waiting = std::mem::take(&mut self.to_send);
        let mut fresh = Vec::with_capacity(waiting.len());
        for address in waiting {
            if self.known.insert(&address) {
                fresh.push(address);
            }
        }
        if fresh.is_empty() {
            return None;
        }
        let encoding = if self.wants_addrv2 {
            AddressEncoding::AddrV2
        } else {
            AddressEncoding::Addr
        };
        AddressMessage::new(encoding, fresh).ok()
    }
}

/// The addresses a peer is known to have: the rolling Bloom filter (module documentation).
#[derive(Debug, Clone)]
struct KnownAddresses {
    filter: RollingBloomFilter,
}

impl Default for KnownAddresses {
    fn default() -> KnownAddresses {
        KnownAddresses {
            filter: RollingBloomFilter::new(
                KNOWN_ADDRESSES_PER_PEER,
                KNOWN_ADDRESSES_FALSE_POSITIVE_RATE,
            ),
        }
    }
}

impl KnownAddresses {
    fn contains(&self, address: &GossipedAddress) -> bool {
        self.filter.contains(&key_of(address))
    }

    /// Adds `address`; `true` when the filter did not hold it.
    fn insert(&mut self, address: &GossipedAddress) -> bool {
        let key = key_of(address);
        if self.filter.contains(&key) {
            return false;
        }
        self.filter.insert(&key);
        true
    }

    /// Forgets every address, under a new tweak.
    fn reset(&mut self) {
        self.filter.reset();
    }
}

/// An address as the node keys it.
fn key_of(address: &GossipedAddress) -> Vec<u8> {
    let mut key = match &address.address {
        NetworkAddress::Ipv4(ipv4_address) => ipv4_address.to_ipv6_mapped().octets().to_vec(),
        NetworkAddress::Ipv6(ipv6_address) => ipv6_address.octets().to_vec(),
        NetworkAddress::Other { address_bytes, .. } => address_bytes.clone(),
    };
    key.extend_from_slice(&address.port.to_be_bytes());
    key
}

/// An address to relay on, and whether the node reaches its network.
#[derive(Debug, Clone, Copy)]
pub struct RelayedAddress<'gossiped> {
    pub gossiped: &'gossiped GossipedAddress,
    pub is_reachable: bool,
}

impl<'gossiped> From<&'gossiped GossipedAddress> for RelayedAddress<'gossiped> {
    /// For a node on the networks reached without any option.
    fn from(gossiped: &'gossiped GossipedAddress) -> RelayedAddress<'gossiped> {
        RelayedAddress::for_node_on(ReachableNetworks::default(), gossiped)
    }
}

impl<'gossiped> RelayedAddress<'gossiped> {
    /// For a node that reaches `networks`.
    #[must_use]
    pub fn for_node_on(
        networks: ReachableNetworks,
        gossiped: &'gossiped GossipedAddress,
    ) -> RelayedAddress<'gossiped> {
        let endpoint = PeerEndpoint::of_gossip(gossiped);
        RelayedAddress {
            gossiped,
            is_reachable: endpoint.is_some_and(|endpoint| networks.contains(endpoint.network())),
        }
    }
}

/// Whom to tell of `address`, sent by `originator`, among `candidates` (each with whether it can
/// read the address): two peers for one the node reaches, one or two for another.
#[must_use]
pub fn relay_destinations<'gossiped>(
    address: impl Into<RelayedAddress<'gossiped>>,
    originator: PeerId,
    candidates: &[(PeerId, bool)],
    relay_key: SipHashKey,
    now_seconds: u64,
) -> Vec<PeerId> {
    let address = address.into();
    let address_hash = hash_of_address(address.gossiped, relay_key);
    let window = now_seconds.saturating_add(address_hash) / ROTATE_RELAY_DESTINATION_SECONDS;
    let window_key = SipHashKey {
        first_half: relay_key.first_half ^ address_hash,
        second_half: relay_key.second_half ^ window,
    };
    let destination_count = if address.is_reachable || siphash_2_4(window_key, &[]) & 1 == 1 {
        RELAY_DESTINATIONS
    } else {
        1
    };
    let mut ranked: Vec<(u64, PeerId)> = Vec::new();
    for (peer, can_read) in candidates {
        if *peer == originator || !*can_read {
            continue;
        }
        let peer_hash = siphash_2_4(window_key, &peer.number().to_le_bytes());
        ranked.push((peer_hash, *peer));
    }
    ranked.sort_by_key(|(peer_hash, _)| std::cmp::Reverse(*peer_hash));
    ranked
        .into_iter()
        .take(destination_count)
        .map(|(_, peer)| peer)
        .collect()
}

/// Whether the node relays `address` on: young, routable (module documentation).
#[must_use]
pub fn is_relayable(address: &GossipedAddress, now_seconds: u64) -> bool {
    let is_young = u64::from(address.time_seconds)
        > now_seconds.saturating_sub(RELAYED_ADDRESS_MAX_AGE_SECONDS);
    let ip_address = match &address.address {
        NetworkAddress::Ipv4(ipv4_address) => IpAddr::V4(*ipv4_address),
        NetworkAddress::Ipv6(ipv6_address) => IpAddr::V6(*ipv6_address),
        NetworkAddress::Other { .. } => return is_young,
    };
    is_young && is_routable(ip_address)
}

/// The keyed hash of an address and its port.
fn hash_of_address(address: &GossipedAddress, relay_key: SipHashKey) -> u64 {
    let mut bytes = Vec::new();
    match &address.address {
        NetworkAddress::Ipv4(ipv4_address) => bytes.extend_from_slice(&ipv4_address.octets()),
        NetworkAddress::Ipv6(ipv6_address) => bytes.extend_from_slice(&ipv6_address.octets()),
        NetworkAddress::Other {
            network_id,
            address_bytes,
        } => {
            bytes.push(*network_id);
            bytes.extend_from_slice(address_bytes);
        }
    }
    bytes.extend_from_slice(&address.port.to_le_bytes());
    siphash_2_4(relay_key, &bytes)
}

/// What a `getaddr` answer is cached under: the requesting peer's network and the local address it
/// connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AnswerCacheKey {
    /// Whether the peer came over IPv4 (otherwise IPv6).
    pub is_ipv4: bool,
    /// The node's address it connected to.
    pub local_address: SocketAddr,
}

/// The cache of `getaddr` answers.
#[derive(Debug, Clone, Default)]
pub struct AnswerCache {
    entries: HashMap<AnswerCacheKey, (Vec<GossipedAddress>, Instant)>,
}

impl AnswerCache {
    /// No answer cached.
    #[must_use]
    pub fn new() -> AnswerCache {
        AnswerCache::default()
    }

    /// The answer for `key`: the cached one while it lasts, otherwise a new one taken from
    /// `book_addresses` and kept for 21 to 27 hours.
    pub fn answer_for(
        &mut self,
        key: AnswerCacheKey,
        now: Instant,
        now_seconds: u64,
        book_addresses: impl FnOnce() -> Vec<GossipedAddress>,
    ) -> Vec<GossipedAddress> {
        if let Some((cached, expires_at)) = self.entries.get(&key)
            && *expires_at >= now
        {
            return cached.clone();
        }
        let answer = select_addresses_to_share(book_addresses(), now_seconds);
        let spread_seconds = u64::try_from(random_below(ANSWER_CACHE_SPREAD_SECONDS)).unwrap_or(0);
        let expires_at = now + ANSWER_CACHE_LIFETIME + Duration::from_secs(spread_seconds);
        self.entries.insert(key, (answer.clone(), expires_at));
        answer
    }
}

/// At most 23 % of `known`, and 1,000, picked at random, skipping addresses dated in the future or
/// not seen for 30 days.
#[must_use]
pub fn select_addresses_to_share(
    known: Vec<GossipedAddress>,
    now_seconds: u64,
) -> Vec<GossipedAddress> {
    let share_count = (known.len().saturating_mul(MAX_PERCENT_ADDRESSES_TO_SEND) / WHOLE_PERCENT)
        .min(MAX_ADDRESSES_TO_SEND);
    pick_worth_telling(known, share_count, now_seconds)
}

/// At most `share_count` of `known`, picked at random, skipping addresses dated in the future or not
/// seen for 30 days.
#[must_use]
pub fn pick_worth_telling(
    known: Vec<GossipedAddress>,
    share_count: usize,
    now_seconds: u64,
) -> Vec<GossipedAddress> {
    pick_addresses(known, share_count, now_seconds, |_any| true)
}

/// The addresses a call asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WantedAddresses {
    /// How many at most; `None` for all of them.
    pub most: Option<usize>,
    /// The only network wanted, by the name the answers give it.
    pub network_name: Option<&'static str>,
}

impl WantedAddresses {
    /// Whether `endpoint` is on the network wanted, when there is one.
    #[must_use]
    pub fn is_on_its_network(&self, endpoint: &PeerEndpoint) -> bool {
        self.network_name
            .is_none_or(|name| endpoint.host().shown_network_name() == name)
    }
}

/// Like [`pick_worth_telling`], among those that `is_wanted` accepts. An address is judged when it is
/// drawn: whoever wants one does not wait until the whole book has been looked over.
#[must_use]
pub fn pick_addresses(
    mut known: Vec<GossipedAddress>,
    share_count: usize,
    now_seconds: u64,
    is_wanted: impl Fn(&GossipedAddress) -> bool,
) -> Vec<GossipedAddress> {
    let mut chosen = Vec::with_capacity(share_count.min(known.len()));
    while chosen.len() < share_count && !known.is_empty() {
        let candidate = known.swap_remove(random_below(known.len()));
        if !is_terrible(&candidate, now_seconds) && is_wanted(&candidate) {
            chosen.push(candidate);
        }
    }
    chosen
}

/// Whether an address is not worth telling: dated in the future, or not seen for too long.
fn is_terrible(address: &GossipedAddress, now_seconds: u64) -> bool {
    let seen_seconds = u64::from(address.time_seconds);
    let is_in_future = seen_seconds > now_seconds.saturating_add(ADDRESS_FUTURE_TOLERANCE_SECONDS);
    let is_stale = now_seconds.saturating_sub(seen_seconds) > ADDRESS_HORIZON_SECONDS;
    is_in_future || is_stale
}

/// A draw of the wait before the next address message: exponential, of mean
/// [`AVERAGE_ADDRESS_BROADCAST_INTERVAL`].
#[must_use]
pub fn draw_broadcast_interval() -> Duration {
    draw_exponential(AVERAGE_ADDRESS_BROADCAST_INTERVAL)
}

/// A draw of a wait, exponential of mean `mean`.
#[must_use]
pub fn draw_exponential(mean: Duration) -> Duration {
    // A uniform draw in (0, 1], from 53 random bits, as a double holds them.
    const RANDOM_BITS: u32 = 53;
    let random_value = u64::try_from(random_below(1 << RANDOM_BITS)).unwrap_or(0);
    let numerator = random_value.saturating_add(1);
    #[expect(
        clippy::cast_precision_loss,
        reason = "both values are below 2^53, exact in a double"
    )]
    let uniform = numerator as f64 / (1_u64 << RANDOM_BITS) as f64;
    Duration::from_secs_f64(-uniform.ln() * mean.as_secs_f64())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use bitcoin2050_p2p::message::ServiceFlags;

    use super::{
        AnswerCache, AnswerCacheKey, GetAddrDecision, MAX_ADDRESSES_TO_SEND, PeerAddressRelay,
        RelayStart, RelayedAddress, draw_broadcast_interval, is_relayable, pick_addresses,
        relay_destinations, select_addresses_to_share,
    };
    use crate::address::{AddressEncoding, GossipedAddress, NetworkAddress};
    use crate::clock::Instant;
    use crate::peer_endpoint::{PeerNetwork, ReachableNetworks};
    use crate::peer_pool::PeerId;
    use crate::siphash::SipHashKey;

    const NOW_SECONDS: u64 = 1_800_000_000;

    fn address(last_octet: u8, time_seconds: u64) -> GossipedAddress {
        GossipedAddress {
            time_seconds: u32::try_from(time_seconds).unwrap(),
            services: ServiceFlags::NETWORK,
            address: NetworkAddress::Ipv4(Ipv4Addr::new(8, 8, 4, last_octet)),
            port: 48_333,
        }
    }

    fn onion_address() -> GossipedAddress {
        GossipedAddress {
            time_seconds: u32::try_from(NOW_SECONDS).unwrap(),
            services: ServiceFlags::NETWORK,
            address: NetworkAddress::Other {
                network_id: 4,
                address_bytes: vec![7; 32],
            },
            port: 48_333,
        }
    }

    #[test]
    fn passing_an_inbound_getaddr_is_answered_once() {
        let mut relay = PeerAddressRelay::new(RelayStart::OnFirstAddressMessage, true);

        assert_eq!(
            relay.take_getaddr(RelayStart::OnFirstAddressMessage),
            GetAddrDecision::Answer
        );
        assert!(relay.is_enabled());
        assert_eq!(
            relay.take_getaddr(RelayStart::OnFirstAddressMessage),
            GetAddrDecision::IgnoredRepeated
        );
    }

    #[test]
    fn breaking_a_getaddr_from_an_outbound_peer_is_ignored() {
        let mut relay = PeerAddressRelay::new(RelayStart::Enabled, true);

        assert_eq!(
            relay.take_getaddr(RelayStart::Enabled),
            GetAddrDecision::IgnoredFromOutbound
        );
        let mut block_relay = PeerAddressRelay::new(RelayStart::Never, true);
        block_relay.take_gossip_from_peer(RelayStart::Never, &[address(1, NOW_SECONDS)]);
        assert!(!block_relay.is_enabled());
    }

    /// The trickle sends what the peer does not know, once due, and nothing more until the next
    /// draw; an address it sent itself never goes back to it.
    #[test]
    fn passing_the_trickle_sends_unknown_addresses_once_due() {
        let mut relay = PeerAddressRelay::new(RelayStart::Enabled, false);
        relay.take_gossip_from_peer(RelayStart::Enabled, &[address(1, NOW_SECONDS)]);
        relay.push(address(1, NOW_SECONDS));
        relay.push(address(2, NOW_SECONDS));
        let start = Instant::now();

        let sent = relay
            .take_due_message(start, || Duration::from_secs(30))
            .unwrap();

        assert_eq!(sent.encoding(), AddressEncoding::Addr);
        assert_eq!(sent.addresses(), &[address(2, NOW_SECONDS)]);
        relay.push(address(3, NOW_SECONDS));
        assert!(
            relay
                .take_due_message(start + Duration::from_secs(10), || Duration::ZERO)
                .is_none()
        );
        let later = relay
            .take_due_message(start + Duration::from_secs(31), || Duration::from_secs(30))
            .unwrap();
        assert_eq!(later.addresses(), &[address(3, NOW_SECONDS)]);
    }

    /// An address `addr` cannot carry waits for no peer that did not ask for `addrv2`.
    #[test]
    fn neutral_a_peer_without_addrv2_gets_no_other_network() {
        let mut v1_relay = PeerAddressRelay::new(RelayStart::Enabled, false);
        v1_relay.push(onion_address());
        assert!(
            v1_relay
                .take_due_message(Instant::now(), || Duration::ZERO)
                .is_none()
        );

        let mut v2_relay = PeerAddressRelay::new(RelayStart::Enabled, true);
        v2_relay.push(onion_address());
        let sent = v2_relay
            .take_due_message(Instant::now(), || Duration::ZERO)
            .unwrap();
        assert_eq!(sent.encoding(), AddressEncoding::AddrV2);
    }

    /// The same address goes to the same peers within a window, never back to its sender, and to at
    /// most two.
    #[test]
    fn inverse_the_destinations_skip_the_sender_and_stay_stable() {
        let key = SipHashKey {
            first_half: 11,
            second_half: 22,
        };
        let candidates: Vec<(PeerId, bool)> = (0..8)
            .map(|number| (PeerId::for_tests(number), true))
            .collect();
        let gossiped = address(9, NOW_SECONDS);

        let first = relay_destinations(
            &gossiped,
            PeerId::for_tests(3),
            &candidates,
            key,
            NOW_SECONDS,
        );
        let again = relay_destinations(
            &gossiped,
            PeerId::for_tests(3),
            &candidates,
            key,
            NOW_SECONDS + 60,
        );

        assert_eq!(first.len(), 2);
        assert!(!first.contains(&PeerId::for_tests(3)));
        assert_eq!(first, again);
    }

    /// An onion service goes to two peers once the node reaches Tor; before, to one peer half the
    /// days, and to two the others.
    #[test]
    fn derived_an_onion_service_is_relayed_as_any_other_once_tor_is_reached() {
        let onion = onion_address();
        let key = SipHashKey {
            first_half: 11,
            second_half: 22,
        };
        let candidates: Vec<(PeerId, bool)> = (0..8)
            .map(|number| (PeerId::for_tests(number), true))
            .collect();
        let count_on = |networks, day: u64| {
            let relayed = RelayedAddress::for_node_on(networks, &onion);
            let now_seconds = NOW_SECONDS + day * 24 * 60 * 60;
            relay_destinations(relayed, PeerId::for_tests(9), &candidates, key, now_seconds).len()
        };

        let reached = ReachableNetworks::default().with(PeerNetwork::Onion);
        assert!((0..40).all(|day| count_on(reached, day) == 2));
        let days_with_one = (0..40)
            .filter(|day| count_on(ReachableNetworks::default(), *day) == 1)
            .count();
        assert!((5..35).contains(&days_with_one), "{days_with_one}");
    }

    /// The node relays only young, routable addresses.
    #[test]
    fn derived_only_young_routable_addresses_are_relayed() {
        assert!(is_relayable(&address(1, NOW_SECONDS - 60), NOW_SECONDS));
        assert!(!is_relayable(
            &address(1, NOW_SECONDS - 11 * 60),
            NOW_SECONDS
        ));
        let mut private = address(1, NOW_SECONDS);
        private.address = NetworkAddress::Ipv4(Ipv4Addr::new(192, 168, 1, 1));
        assert!(!is_relayable(&private, NOW_SECONDS));
    }

    /// Whoever wants one address does not have the whole book judged for it, and whoever wants them all does.
    #[test]
    fn derived_as_many_addresses_are_judged_as_are_wanted() {
        let book: Vec<GossipedAddress> = (0..200)
            .map(|octet| address(octet, NOW_SECONDS - 3_600))
            .collect();
        let judged_to_pick = |share_count| {
            let judged_count = std::cell::Cell::new(0_usize);
            let picked = pick_addresses(book.clone(), share_count, NOW_SECONDS, |_any| {
                judged_count.set(judged_count.get() + 1);
                true
            });
            assert_eq!(picked.len(), share_count);
            judged_count.get()
        };

        assert_eq!(judged_to_pick(1), 1);
        assert_eq!(judged_to_pick(200), 200);
    }

    /// An address that is not wanted takes no place among those picked.
    #[test]
    fn breaking_an_unwanted_address_is_never_picked() {
        let book: Vec<GossipedAddress> = (0..100)
            .map(|octet| address(octet, NOW_SECONDS - 3_600))
            .collect();
        let wanted = address(7, NOW_SECONDS - 3_600);

        let picked = pick_addresses(book, 5, NOW_SECONDS, |candidate| *candidate == wanted);

        assert_eq!(picked, vec![wanted]);
    }

    /// An answer holds at most 23 % of the book, never a stale or future address, and is the same
    /// while cached.
    #[test]
    fn derived_an_answer_holds_23_percent_of_fresh_addresses_and_is_cached() {
        let mut book: Vec<GossipedAddress> = (0..100)
            .map(|octet| address(octet, NOW_SECONDS - 3_600))
            .collect();
        book.push(address(200, NOW_SECONDS - 31 * 24 * 3_600));
        book.push(address(201, NOW_SECONDS + 3_600));

        let chosen = select_addresses_to_share(book.clone(), NOW_SECONDS);
        assert!(chosen.len() <= 23);
        assert!(chosen.len() >= 21);
        for picked in &chosen {
            assert_eq!(u64::from(picked.time_seconds), NOW_SECONDS - 3_600);
        }

        let mut cache = AnswerCache::new();
        let key = AnswerCacheKey {
            is_ipv4: true,
            local_address: SocketAddr::from(([127, 0, 0, 1], 18_444)),
        };
        let now = Instant::now();
        let first = cache.answer_for(key, now, NOW_SECONDS, || book.clone());
        let again = cache.answer_for(key, now + Duration::from_secs(3_600), NOW_SECONDS, Vec::new);
        assert_eq!(first, again);
        assert!(MAX_ADDRESSES_TO_SEND >= first.len());
        let mean = (0..200)
            .map(|_| draw_broadcast_interval().as_secs_f64())
            .sum::<f64>()
            / 200.0;
        assert!((10.0..90.0).contains(&mean), "mean {mean}");
    }
}
