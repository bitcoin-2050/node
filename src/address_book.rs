//! The addresses the node may connect to, and the ones it will not connect to again.

pub mod by_hand;
mod candidates;
mod net_group;
mod new_places;
pub mod self_check;
pub mod sources;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bitcoin2050_p2p::message::ServiceFlags;

use self::candidates::{AddressTable, Candidates, DrawNetworks, Tries};
pub use self::net_group::{NetGroup, carried_ipv4, net_group_of};
use self::new_places::{NewPlace, NewPlaces};
use self::sources::AddressSource;
use crate::address::GossipedAddress;
use crate::as_map::{AsMap, NetworkNumber};
use crate::ban_list::BanList;
use crate::clock::{Instant, seconds_now, signed_unix_seconds};
use crate::handshake::REQUIRED_PEER_SERVICES;
use crate::peer_endpoint::{PeerEndpoint, PeerHost, PeerNetwork, ReachableNetworks};
use crate::reached_addresses::ReachedAddresses;
use crate::self_check::CheckPace;
use crate::served_blocks::BlocksNeeded;
use crate::siphash::SipHashKey;

/// The most candidate addresses held at once: the capacity of the table of new addresses, 1,024
/// buckets of 64 entries.
pub const MAX_CANDIDATE_ADDRESSES: usize = 1_024 * 64;

/// The most discouraged addresses remembered: the capacity of the rolling filter of discouraged
/// addresses. Past it, the oldest is forgotten, as the filter rolls.
pub const MAX_DISCOURAGED_ADDRESSES: usize = 50_000;

/// Seconds in a day.
const SECONDS_PER_DAY: u32 = 24 * 60 * 60;
/// The earliest time the node believes of a gossiped address, in seconds since the Unix epoch.
const EARLIEST_BELIEVED_TIME_SECONDS: u32 = 100_000_000;
/// How far in the future the node believes a gossiped time.
const LATEST_BELIEVED_FUTURE_SECONDS: u32 = 10 * 60;
/// The age the node gives a gossiped time it does not believe.
const UNBELIEVED_TIME_AGE_SECONDS: u32 = 5 * SECONDS_PER_DAY;
/// The youngest age the node gives a seed's address.
const SEED_ADDRESS_MIN_AGE_SECONDS: u32 = 3 * SECONDS_PER_DAY;
/// The spread of ages the node gives a seed's address on top of the youngest (`4 * 24h`).
const SEED_ADDRESS_AGE_SPREAD_SECONDS: u32 = 4 * SECONDS_PER_DAY;

/// How much older than claimed the node takes an address a peer tells of, unless it is its own.
const HEARSAY_PENALTY_SECONDS: u32 = 2 * 60 * 60;
/// The age past which the node gives the place of an address to another (30 days).
const HORIZON_SECONDS: u32 = 30 * SECONDS_PER_DAY;
/// How much newer a claimed time must be to replace the one known, for an address seen within a
/// day, and for the others (`1h` and `24h`).
const ONLINE_UPDATE_SECONDS: u32 = 60 * 60;
const OFFLINE_UPDATE_SECONDS: u32 = SECONDS_PER_DAY;
/// How much older the time known must be for the end of a connection to replace it.
const CONNECTED_UPDATE_SECONDS: u32 = 20 * 60;

/// When a stranger's address was last seen, what it offers, and who told of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AddressRecord {
    last_seen_seconds: u32,
    services: ServiceFlags,
    /// `None` when the book does not know.
    source: Option<AddressSource>,
}

/// What became of an address offered to the book.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionOutcome {
    /// Added as a candidate.
    Added,
    /// Already a candidate, or already handed out.
    AlreadyKnown,
    /// Not routable: loopback, private, link-local, documentation, multicast.
    NotRoutable,
    /// Of a network the node does not reach: not kept.
    OtherNetwork,
    /// The node it names does not serve every block with witnesses.
    LacksServices,
    /// The address of a discouraged peer.
    Discouraged,
    /// The book is full.
    BookFull,
    /// The place that its group and its source's give it is held by another address.
    PlaceTaken,
    /// Another port than the chain's default one.
    OtherPort,
}

/// What discouraging a peer's address did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscouragementOutcome {
    /// The address is discouraged: never dialled again in this session.
    Discouraged,
    /// A local address is never discouraged: every local peer shares it. The peer is only
    /// disconnected.
    LocalAddressSpared,
}

/// Whether the addresses of strangers (seeds, peers, the peers file) may be dialled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StrangerDialing {
    /// They become candidates: the node picks its peers itself.
    #[default]
    Dial,
    /// They are only remembered: the operator named the peers.
    Never,
}

/// What the addresses that the seeds give may be.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SeedReach {
    /// Those of the public network alone: a seed is a stranger, which must not send the node to its neighbours.
    #[default]
    PublicOnly,
    /// Those of a private network too: the operator named the seeds, for a chain that may live in one house.
    PrivateToo,
}

/// The addresses of one network in the two tables.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TableSizes {
    /// Heard of and never connected to: the table of new addresses.
    pub new: u64,
    /// Connected to as an outbound peer or a feeler: the table of tried addresses.
    pub tried: u64,
}

impl TableSizes {
    /// The addresses of both tables.
    #[must_use]
    pub fn total(self) -> u64 {
        self.new.saturating_add(self.tried)
    }

    /// The sizes of `self` and `other` together.
    #[must_use]
    pub fn plus(self, other: TableSizes) -> TableSizes {
        TableSizes {
            new: self.new.saturating_add(other.new),
            tried: self.tried.saturating_add(other.tried),
        }
    }
}

/// The book's addresses by network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AddressTableSizes {
    /// The IPv4 addresses.
    pub ipv4: TableSizes,
    /// The IPv6 addresses.
    pub ipv6: TableSizes,
    /// The onion services.
    pub onion: TableSizes,
    pub i2p: TableSizes,
    pub cjdns: TableSizes,
}

impl AddressTableSizes {
    /// Those of `network`.
    #[must_use]
    pub const fn of_network(&self, network: PeerNetwork) -> TableSizes {
        match network {
            PeerNetwork::Ipv4 => self.ipv4,
            PeerNetwork::Ipv6 => self.ipv6,
            PeerNetwork::Onion => self.onion,
            PeerNetwork::I2p => self.i2p,
            PeerNetwork::Cjdns => self.cjdns,
        }
    }
}

/// The candidate addresses, and the discouraged ones.
#[derive(Debug, Default)]
pub struct AddressBook {
    candidates: Candidates,
    /// The places of the strangers' addresses not tried yet.
    new_places: NewPlaces,
    /// Every address ever admitted, handed out or not, so that none is dialled twice.
    known: HashSet<PeerEndpoint>,
    /// The strangers' addresses, in the order they came, for the peers file.
    remembered: Vec<PeerEndpoint>,
    stranger_dialing: StrangerDialing,
    seed_reach: SeedReach,
    discouraged: HashSet<PeerHost>,
    discouraged_order: VecDeque<PeerHost>,
    /// The addresses that the operator banned.
    bans: BanList,
    /// The only port a seed's or a peer's address may have, if set.
    default_port: Option<u16>,
    /// When each remembered stranger's address was last seen, and what it offers.
    records: HashMap<PeerEndpoint, AddressRecord>,
    /// The connections tried to each address.
    tries: HashMap<PeerEndpoint, Tries>,
    /// When a connection last succeeded, to any address: an address fails once at most between two
    /// successes, so that a node without a network blames none.
    last_success: Option<Instant>,
    /// The addresses that completed a handshake as an outbound connection or a feeler: the table of
    /// tried addresses, which a feeler never draws from.
    tried: HashSet<PeerEndpoint>,
    /// The answers of the addresses that the node called, those of the earlier runs among them.
    reached: ReachedAddresses,
    /// The node's own onion service, which it never dials.
    own_onion_service: Option<PeerHost>,
    own_i2p_address: Option<PeerHost>,
    /// The addresses the DNS seeds gave and no connection tried yet, in the order they came.
    untried_seed_addresses: VecDeque<PeerEndpoint>,
    /// Whether the next draw begins with one of them.
    is_seeds_turn: bool,
    /// The networks of the Internet, when the operator gave a map of them.
    map: Option<AsMap>,
    /// How often the book is compared with itself (`-checkaddrman`).
    check_pace: CheckPace,
}

impl AddressBook {
    /// An empty book.
    #[must_use]
    pub fn new() -> AddressBook {
        AddressBook::default()
    }

    /// An empty book that admits seeds' and peers' addresses on `default_port` only.
    #[must_use]
    pub fn with_default_port(default_port: u16) -> AddressBook {
        AddressBook {
            default_port: Some(default_port),
            ..AddressBook::default()
        }
    }

    /// The same book, empty, the places of its addresses drawn under `key` rather than a secret
    /// one: the same at every run, for the tests. A node's key is never known.
    #[must_use]
    pub fn with_place_key(self, key: SipHashKey) -> AddressBook {
        AddressBook {
            new_places: NewPlaces::with_key(key),
            ..self
        }
    }

    /// The same book, whose strangers' addresses are dialled or only remembered.
    #[must_use]
    pub fn with_stranger_dialing(self, stranger_dialing: StrangerDialing) -> AddressBook {
        AddressBook {
            stranger_dialing,
            ..self
        }
    }

    /// The same book, whose seeds give addresses of the public network alone or of a private one too.
    #[must_use]
    pub fn with_seed_reach(self, seed_reach: SeedReach) -> AddressBook {
        AddressBook { seed_reach, ..self }
    }

    /// The same book, empty, its addresses grouped by `map` when there is one.
    #[must_use]
    pub fn with_map(self, map: Option<AsMap>) -> AddressBook {
        AddressBook { map, ..self }
    }

    /// The same book, compared with itself as often as `check_pace` says.
    #[must_use]
    pub fn checked(self, check_pace: CheckPace) -> AddressBook {
        AddressBook { check_pace, ..self }
    }

    /// The map of the networks of the Internet, if the operator gave one.
    #[must_use]
    pub fn map(&self) -> Option<&AsMap> {
        self.map.as_ref()
    }

    /// The network that announces `host`, when the operator gave a map and it knows one.
    #[must_use]
    pub fn announcing_network_of(&self, host: PeerHost) -> Option<NetworkNumber> {
        match host {
            PeerHost::Internet(ip_address) if host.is_routable() => {
                self.map.as_ref()?.network_of(ip_address)
            }
            PeerHost::Internet(_) | PeerHost::Onion(_) | PeerHost::I2p(_) | PeerHost::Cjdns(_) => {
                None
            }
        }
    }

    /// The group of `host`: the network that announces it, or, without a map, its range of addresses.
    #[must_use]
    pub fn group_of(&self, host: PeerHost) -> NetGroup {
        self.announcing_network_of(host)
            .map_or_else(|| host.net_group(), NetGroup::Announced)
    }

    /// The strangers' addresses admitted so far, in order.
    #[must_use]
    pub fn addresses_to_remember(&self) -> &[PeerEndpoint] {
        &self.remembered
    }

    /// Whether `port` may be dialled on a seed's or a peer's word.
    fn is_dialable_port(&self, port: u16) -> bool {
        self.default_port
            .is_none_or(|default_port| default_port == port)
    }

    /// Candidates not handed out yet, those of a network out of reach included.
    #[must_use]
    pub fn candidate_count(&self) -> usize {
        self.candidates.count()
    }

    /// Whether a draw may give a candidate: one of a network the node reaches.
    #[must_use]
    pub fn has_reachable_candidate(&self) -> bool {
        self.candidates.count_among(self.candidates.reachable()) > 0
    }

    /// Never dials `own_onion_service`, the node's own; `None` when it has none any more.
    pub fn keep_from_dialling(&mut self, own_onion_service: Option<PeerHost>) {
        self.own_onion_service = own_onion_service;
    }

    /// Never dials `own_i2p_address`, the node's own; `None` when it has none any more.
    pub fn keep_from_dialling_i2p(&mut self, own_i2p_address: Option<PeerHost>) {
        self.own_i2p_address = own_i2p_address;
    }

    /// Draws and keeps the addresses of `networks` alone from now on; those already kept stay, for
    /// the day their network is reached again. The addresses the operator names are of any network.
    pub fn reach(&mut self, networks: ReachableNetworks) {
        self.candidates.reach(networks);
    }

    /// Whether a draw among the addresses of `network` alone may give one.
    #[must_use]
    pub fn may_draw_from(&self, network: PeerNetwork) -> bool {
        let alone = ReachableNetworks::none().with(network);
        self.candidates.reachable().contains(network) && self.candidates.count_among(alone) > 0
    }

    /// Adds an address the operator named: no routability nor service filter.
    pub fn add_operator_address(&mut self, address: impl Into<PeerEndpoint>) -> AdmissionOutcome {
        let address = address.into();
        self.admit(address, AddressOrigin::Operator)
    }

    /// How long ago `address` was last seen, as the book remembers it: `nTime` of the address.
    #[must_use]
    pub fn last_seen_age_seconds(&self, address: impl Into<PeerEndpoint>) -> Option<u32> {
        let address = address.into();
        let record = self.records.get(&address)?;
        Some(seconds_now().saturating_sub(record.last_seen_seconds))
    }

    /// The services the book was told `address` offers, if it remembers it.
    #[must_use]
    pub fn services_of(&self, address: impl Into<PeerEndpoint>) -> Option<ServiceFlags> {
        let address = address.into();
        Some(self.records.get(&address)?.services)
    }

    /// The strangers' addresses to tell the peers of: those remembered, but the discouraged ones.
    #[must_use]
    pub fn addresses_to_share(&self) -> Vec<GossipedAddress> {
        let mut shared = Vec::with_capacity(self.remembered.len());
        for address in &self.remembered {
            if !self.is_shunned(address.host()) {
                shared.extend(self.gossip_of(address));
            }
        }
        shared
    }

    /// The strangers' addresses admitted so far, in order, each with the time it was last seen and
    /// its services: what the peers file keeps.
    #[must_use]
    pub fn records_to_remember(&self) -> Vec<GossipedAddress> {
        let mut kept = Vec::with_capacity(self.remembered.len());
        for address in &self.remembered {
            kept.extend(self.gossip_of(address));
        }
        kept
    }

    /// `address` as an address message tells of it; `None` for one the book has no record of.
    fn gossip_of(&self, address: &PeerEndpoint) -> Option<GossipedAddress> {
        let record = self.records.get(address)?;
        Some(GossipedAddress {
            time_seconds: record.last_seen_seconds,
            services: record.services,
            address: address.network_address(),
            port: address.port(),
        })
    }

    /// Adds an address a DNS seed answered, for a node of the services the node needs.
    pub fn add_seed_address(&mut self, address: impl Into<PeerEndpoint>) -> AdmissionOutcome {
        let address = address.into();
        if self.seed_reach == SeedReach::PublicOnly && !address.host().is_routable() {
            return AdmissionOutcome::NotRoutable;
        }
        if !self.is_dialable_port(address.port()) {
            return AdmissionOutcome::OtherPort;
        }
        let record = AddressRecord {
            last_seen_seconds: seed_address_time(seconds_now()),
            services: REQUIRED_PEER_SERVICES,
            source: None,
        };
        let outcome = self.admit_stranger(address, record, self.group_of(address.host()));
        if outcome == AdmissionOutcome::Added {
            self.untried_seed_addresses.push_back(address);
        }
        outcome
    }

    /// Adds an address that `source`, a peer, told of.
    pub fn add_address_heard_from(
        &mut self,
        gossiped: &GossipedAddress,
        source: impl Into<PeerHost>,
    ) -> AdmissionOutcome {
        let source = source.into();
        let told_host = PeerEndpoint::of_gossip(gossiped).map(|endpoint| endpoint.host());
        let penalty_seconds = if told_host == Some(source) {
            0
        } else {
            HEARSAY_PENALTY_SECONDS
        };
        let group = self.group_of(source);
        let outcome = self.add_told_address(gossiped, Some(group), penalty_seconds);
        if let Some(address) = PeerEndpoint::of_gossip(gossiped)
            && outcome == AdmissionOutcome::Added
        {
            self.note_source(address, AddressSource::Host(source));
        }
        outcome
    }

    /// Adds an address told by the host of `source`, whose own address is not known.
    pub fn add_address_told_by(
        &mut self,
        gossiped: &GossipedAddress,
        source: NetGroup,
    ) -> AdmissionOutcome {
        self.add_told_address(gossiped, Some(source), HEARSAY_PENALTY_SECONDS)
    }

    /// Adds a gossiped address whose teller is not known, once it passes every filter of the module
    /// documentation: as if it told of itself.
    pub fn add_gossiped_address(&mut self, gossiped: &GossipedAddress) -> AdmissionOutcome {
        self.add_told_address(gossiped, None, 0)
    }

    fn add_told_address(
        &mut self,
        gossiped: &GossipedAddress,
        source: Option<NetGroup>,
        penalty_seconds: u32,
    ) -> AdmissionOutcome {
        let told = PeerEndpoint::of_gossip(gossiped);
        let reachable = self.candidates.reachable();
        match told {
            Some(address) if reachable.contains(address.network()) => {
                self.add_kept_address(address, gossiped, source, penalty_seconds)
            }
            Some(_) | None => AdmissionOutcome::OtherNetwork,
        }
    }

    /// Adds an address of the peers file, of a network out of reach too: the next run may reach it.
    pub fn add_remembered_address(&mut self, gossiped: &GossipedAddress) -> AdmissionOutcome {
        let Some(address) = PeerEndpoint::of_gossip(gossiped) else {
            return AdmissionOutcome::OtherNetwork;
        };
        self.add_kept_address(address, gossiped, None, 0)
    }

    fn add_kept_address(
        &mut self,
        address: PeerEndpoint,
        gossiped: &GossipedAddress,
        source: Option<NetGroup>,
        penalty_seconds: u32,
    ) -> AdmissionOutcome {
        // The node keeps every address that may serve blocks, and looks at the rest of its services
        // when it draws one.
        let may_serve_blocks = gossiped.services.contains(ServiceFlags::NETWORK)
            || gossiped.services.contains(ServiceFlags::NETWORK_LIMITED);
        if !may_serve_blocks {
            return AdmissionOutcome::LacksServices;
        }
        if !address.host().is_routable() {
            return AdmissionOutcome::NotRoutable;
        }
        if !self.is_dialable_port(gossiped.port) {
            return AdmissionOutcome::OtherPort;
        }
        let claimed_seconds = believed_time(gossiped.time_seconds, seconds_now());
        let record = AddressRecord {
            last_seen_seconds: claimed_seconds.saturating_sub(penalty_seconds),
            services: gossiped.services,
            source: None,
        };
        let source = source.unwrap_or_else(|| self.group_of(address.host()));
        self.admit_stranger(address, record, source)
    }

    /// Admits a stranger's address that `source` told of, in the place this gives it; what is told
    /// of one the book has is taken as news of it.
    fn admit_stranger(
        &mut self,
        address: PeerEndpoint,
        record: AddressRecord,
        source: NetGroup,
    ) -> AdmissionOutcome {
        if self.known.contains(&address) {
            self.update_record(address, record);
            return AdmissionOutcome::AlreadyKnown;
        }
        if self.is_shunned(address.host()) {
            return AdmissionOutcome::Discouraged;
        }
        let place = self
            .new_places
            .place_of(address, self.group_of(address.host()), source);
        if !self.make_room_at(place) {
            return AdmissionOutcome::PlaceTaken;
        }
        let outcome = self.admit(address, AddressOrigin::Stranger);
        if outcome == AdmissionOutcome::Added {
            self.records.insert(address, record);
            self.new_places.give(place, address);
        }
        self.check_when_due();
        outcome
    }

    /// What an address told again brings: a time clearly newer, and any service more.
    fn update_record(&mut self, address: PeerEndpoint, told: AddressRecord) {
        let Some(known) = self.records.get_mut(&address) else {
            return;
        };
        let age_seconds = seconds_now().saturating_sub(told.last_seen_seconds);
        let update_seconds = if age_seconds < SECONDS_PER_DAY {
            ONLINE_UPDATE_SECONDS
        } else {
            OFFLINE_UPDATE_SECONDS
        };
        let newer_by = told
            .last_seen_seconds
            .saturating_sub(known.last_seen_seconds);
        if newer_by > update_seconds {
            known.last_seen_seconds = told.last_seen_seconds;
        }
        known.services = known.services.union(told.services);
    }

    /// Whether `place` is free, its holder let go of when it is of no use any more.
    fn make_room_at(&mut self, place: NewPlace) -> bool {
        let Some(holder) = self.new_places.holder_of(place) else {
            return true;
        };
        if !self.is_of_no_use(&holder, Instant::now()) {
            return false;
        }
        self.forget(&holder);
        true
    }

    /// For an address that never answered: not seen for a month, or tried three times in vain;
    /// never while a connection to it is under way.
    #[must_use]
    pub fn is_of_no_use(&self, address: &PeerEndpoint, now: Instant) -> bool {
        let is_in_use =
            self.stranger_dialing == StrangerDialing::Dial && !self.candidates.contains(address);
        let tries = self.tries.get(address);
        if is_in_use || tries.is_some_and(|tries| tries.is_under_way(now)) {
            return false;
        }
        let is_too_old = self.records.get(address).is_some_and(|record| {
            seconds_now().saturating_sub(record.last_seen_seconds) > HORIZON_SECONDS
        });
        is_too_old || tries.is_some_and(|tries| tries.has_failed_for_good())
    }

    /// Lets go of a stranger's address that never answered, and of its place.
    fn forget(&mut self, address: &PeerEndpoint) {
        self.candidates.remove(address);
        self.known.remove(address);
        self.remembered.retain(|remembered| remembered != address);
        self.records.remove(address);
        self.tries.remove(address);
        self.new_places.free(address);
    }

    /// The services `address` offers, from its own `version`.
    pub fn set_services(&mut self, address: impl Into<PeerEndpoint>, services: ServiceFlags) {
        let address = address.into();
        if let Some(record) = self.records.get_mut(&address) {
            record.services = services;
        }
    }

    /// A full-relay connection to `address` ended: it was there until now. Noted at the end only,
    /// so that the times told to others never show who the node is connected to.
    pub fn note_connection_ended(&mut self, address: impl Into<PeerEndpoint>) {
        let address = address.into();
        let now_seconds = seconds_now();
        if let Some(record) = self.records.get_mut(&address)
            && now_seconds.saturating_sub(record.last_seen_seconds) > CONNECTED_UPDATE_SECONDS
        {
            record.last_seen_seconds = now_seconds;
        }
    }

    /// The draws of an address for an automatic connection: up to [`MAX_ADDRESS_DRAWS`] random
    /// draws among the candidates.
    ///
    /// Every second one is an address of the DNS seeds, as long as some were never tried. The seeds
    /// give nodes that answered lately, where nine in ten of those the first peers tell of do not:
    /// drowned among them, a node that starts would spend its first minutes on hosts that are gone.
    /// The other half keeps the seeds from choosing every peer.
    pub fn take_candidate(&mut self, selection: &CandidateSelection<'_>) -> Option<PeerEndpoint> {
        self.is_seeds_turn = !self.is_seeds_turn;
        if self.is_seeds_turn
            && let Some(address) = self.take_untried_seed_address(selection)
        {
            return Some(address);
        }
        self.take_candidate_from(selection, DrawNetworks::Reachable, DrawTable::NewOrTried)
    }

    /// The first address of the DNS seeds that no connection tried and that `selection` does not pass
    /// over; one passed over waits behind the others.
    fn take_untried_seed_address(
        &mut self,
        selection: &CandidateSelection<'_>,
    ) -> Option<PeerEndpoint> {
        const FIRST_DRAW: u32 = 1;
        for _ in 0..self.untried_seed_addresses.len() {
            let address = self.untried_seed_addresses.pop_front()?;
            let is_waiting = !self.tries.contains_key(&address)
                && self.may_draw_from(address.network())
                && self.candidates.contains(&address);
            if !is_waiting {
                continue;
            }
            if self.is_passed_over(address, FIRST_DRAW, selection) {
                self.untried_seed_addresses.push_back(address);
                continue;
            }
            self.candidates.remove(&address);
            self.note_try(address, selection);
            return Some(address);
        }
        None
    }

    /// The draws of [`AddressBook::take_candidate`] among the addresses of `network` alone.
    pub fn take_candidate_of(
        &mut self,
        network: PeerNetwork,
        selection: &CandidateSelection<'_>,
    ) -> Option<PeerEndpoint> {
        self.take_candidate_from(
            selection,
            DrawNetworks::Only(network),
            DrawTable::NewOrTried,
        )
    }

    /// The draws of [`AddressBook::take_candidate`] for a feeler: among the addresses never
    /// tried only, so that an address a feeler or a connection reached is not felt again.
    pub fn take_candidate_for_feeler(
        &mut self,
        selection: &CandidateSelection<'_>,
    ) -> Option<PeerEndpoint> {
        self.take_candidate_from(selection, DrawNetworks::Reachable, DrawTable::NewOnly)
    }

    /// Records that a connection the node opened to `address`, a feeler included, took the peer's
    /// `version`
    pub fn mark_tried(&mut self, address: impl Into<PeerEndpoint>) {
        self.mark_tried_at(address, Instant::now());
    }

    /// As [`AddressBook::mark_tried`], at `now`.
    pub fn mark_tried_at(&mut self, address: impl Into<PeerEndpoint>, now: Instant) {
        let address = address.into();
        self.last_success = Some(now);
        if let Some(tries) = self.tries.get_mut(&address) {
            tries.last = now;
            tries.failures = 0;
        }
        self.reached.note_answer(address, seconds_now());
        self.new_places.free(&address);
        self.tried.insert(address);
        if self.candidates.remove(&address) {
            self.candidates.push(address, AddressTable::Tried);
        }
        self.check_when_due();
    }

    /// The answers of the addresses called, to add to or to write.
    pub(crate) fn reached_mut(&mut self) -> &mut ReachedAddresses {
        &mut self.reached
    }

    /// The answers of the addresses that the node called.
    #[must_use]
    pub fn reached(&self) -> &ReachedAddresses {
        &self.reached
    }

    /// Whether a connection the node opened to `address`, a feeler included, took the peer's
    /// `version`.
    #[must_use]
    pub fn is_tried(&self, address: impl Into<PeerEndpoint>) -> bool {
        let address = address.into();
        self.tried.contains(&address)
    }

    /// How many strangers' addresses are remembered.
    #[must_use]
    pub fn remembered_count(&self) -> usize {
        self.remembered.len()
    }

    /// The strangers' addresses remembered, by network and table, as `getaddrmaninfo` shows them.
    #[must_use]
    pub fn table_sizes(&self) -> AddressTableSizes {
        let mut sizes = AddressTableSizes::default();
        for address in &self.remembered {
            let network_sizes = match address.network() {
                PeerNetwork::Ipv4 => &mut sizes.ipv4,
                PeerNetwork::Ipv6 => &mut sizes.ipv6,
                PeerNetwork::Onion => &mut sizes.onion,
                PeerNetwork::I2p => &mut sizes.i2p,
                PeerNetwork::Cjdns => &mut sizes.cjdns,
            };
            if self.tried.contains(address) {
                network_sizes.tried = network_sizes.tried.saturating_add(1);
            } else {
                network_sizes.new = network_sizes.new.saturating_add(1);
            }
        }
        sizes
    }

    /// The draws among the candidates of `table`.
    fn take_candidate_from(
        &mut self,
        selection: &CandidateSelection<'_>,
        networks: DrawNetworks,
        table: DrawTable,
    ) -> Option<PeerEndpoint> {
        let only = match table {
            DrawTable::NewOrTried => None,
            DrawTable::NewOnly => Some(AddressTable::New),
        };
        for draw_number in 1..=MAX_ADDRESS_DRAWS {
            let tries_of = |address: &PeerEndpoint| self.tries.get(address).copied();
            let draw = self
                .candidates
                .draw_among(networks, only, tries_of, selection.now)?;
            if self.is_passed_over(draw.address, draw_number, selection) {
                continue;
            }
            self.note_try(draw.address, selection);
            return Some(self.candidates.take(draw));
        }
        None
    }

    /// Notes when `address` is tried, and one failure more until it answers.
    fn note_try(&mut self, address: PeerEndpoint, selection: &CandidateSelection<'_>) {
        let earlier = self.tries.get(&address).copied();
        let mut tries = earlier.unwrap_or(Tries {
            last: selection.now,
            failures: 0,
            last_counted: None,
        });
        tries.last = selection.now;
        let is_first_since_a_success = match (tries.last_counted, self.last_success) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(last_counted), Some(last_success)) => last_counted < last_success,
        };
        if selection.failures == FailureCount::Counted && is_first_since_a_success {
            tries.last_counted = Some(selection.now);
            tries.failures = tries.failures.saturating_add(1);
        }
        self.tries.insert(address, tries);
    }

    /// Whether draw `draw_number` of `candidate` is passed over (see
    /// [`AddressBook::take_candidate`]).
    fn is_passed_over(
        &self,
        candidate: PeerEndpoint,
        draw_number: u32,
        selection: &CandidateSelection<'_>,
    ) -> bool {
        let is_group_used = match selection.groups {
            GroupRule::Distinct(used_groups) => {
                used_groups.contains(&self.group_of(candidate.host()))
            }
            GroupRule::Any => false,
        };
        let own_hosts = [self.own_onion_service, self.own_i2p_address];
        let is_own_address = candidate.connected_address().map_or_else(
            || own_hosts.contains(&Some(candidate.host())),
            selection.is_own_address,
        );
        let is_bad_port_draw = draw_number < BAD_PORT_DRAWS
            && candidate.socket_address().is_some()
            && is_bad_port(candidate.port());
        let is_recent_try_draw =
            draw_number < RECENT_TRY_DRAWS && self.was_tried_recently(candidate, selection.now);
        let lacks_services = selection.blocks_needed.is_some_and(|needed| {
            let services = self.services_of(candidate);
            services.is_some_and(|services| !needed.are_served_by(services))
        });
        self.is_shunned(candidate.host())
            || is_group_used
            || lacks_services
            || is_own_address
            || is_bad_port_draw
            || is_recent_try_draw
    }

    /// Whether `candidate` was handed out less than [`RECENT_TRY_WINDOW`] before `now`.
    fn was_tried_recently(&self, candidate: PeerEndpoint, now: Instant) -> bool {
        self.tries
            .get(&candidate)
            .is_some_and(|tries| now.saturating_duration_since(tries.last) < RECENT_TRY_WINDOW)
    }

    /// Puts back an address handed out.
    pub fn return_candidate(&mut self, address: impl Into<PeerEndpoint>) {
        let address = address.into();
        if self.discouraged.contains(&address.host()) || self.candidates.contains(&address) {
            return;
        }
        let table = if self.tried.contains(&address) {
            AddressTable::Tried
        } else {
            AddressTable::New
        };
        self.candidates.push(address, table);
        self.check_when_due();
    }

    /// Hands out the candidates in the order they were added: the operator's peers, which the
    /// operator listed in the order of preference.
    pub fn take_oldest_candidate(&mut self) -> Option<PeerEndpoint> {
        while let Some(candidate) = self.candidates.take_oldest() {
            if !self.discouraged.contains(&candidate.host()) {
                return Some(candidate);
            }
        }
        None
    }

    /// Discourages the address of a peer that misbehaved, unless it is local.
    pub fn discourage(&mut self, address: impl Into<PeerEndpoint>) -> DiscouragementOutcome {
        let address = address.into();
        let host = address.host();
        if host.is_local() {
            return DiscouragementOutcome::LocalAddressSpared;
        }
        if self.discouraged.insert(host) {
            self.discouraged_order.push_back(host);
        }
        let is_over_capacity = self.discouraged_order.len() > MAX_DISCOURAGED_ADDRESSES;
        if is_over_capacity && let Some(oldest) = self.discouraged_order.pop_front() {
            self.discouraged.remove(&oldest);
        }
        self.check_when_due();
        DiscouragementOutcome::Discouraged
    }

    /// The addresses that the operator banned.
    pub fn bans(&mut self) -> &mut BanList {
        &mut self.bans
    }

    /// Whether `host` is one the node does not choose: discouraged, or banned.
    pub(crate) fn is_shunned(&self, host: PeerHost) -> bool {
        self.discouraged.contains(&host) || self.is_banned(host)
    }

    /// Whether the operator banned `host`.
    #[must_use]
    pub fn is_banned(&self, host: PeerHost) -> bool {
        self.bans.is_banned(host, signed_unix_seconds())
    }

    /// Whether `address` belongs to a discouraged peer.
    #[must_use]
    pub fn is_discouraged(&self, address: impl Into<PeerEndpoint>) -> bool {
        let address = address.into();
        self.discouraged.contains(&address.host())
    }

    fn admit(&mut self, address: PeerEndpoint, origin: AddressOrigin) -> AdmissionOutcome {
        if self.discouraged.contains(&address.host()) {
            return AdmissionOutcome::Discouraged;
        }
        if self.known.contains(&address) {
            return AdmissionOutcome::AlreadyKnown;
        }
        let is_dialled = match (origin, self.stranger_dialing) {
            (AddressOrigin::Operator, _) | (AddressOrigin::Stranger, StrangerDialing::Dial) => true,
            (AddressOrigin::Stranger, StrangerDialing::Never) => false,
        };
        let has_room_to_remember = self.remembered.len() < MAX_CANDIDATE_ADDRESSES;
        let is_full = if is_dialled {
            self.candidates.count() >= MAX_CANDIDATE_ADDRESSES
        } else {
            !has_room_to_remember
        };
        if is_full {
            return AdmissionOutcome::BookFull;
        }
        self.known.insert(address);
        // Past the bound, a dialled stranger is still a candidate, only not remembered: the peers
        // file keeps the first ones, as the book kept them.
        if origin == AddressOrigin::Stranger && has_room_to_remember {
            self.remembered.push(address);
        }
        if is_dialled {
            self.candidates.push(address, AddressTable::New);
        }
        AdmissionOutcome::Added
    }
}

/// Which of the tables a draw takes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrawTable {
    /// Both (`Select(false, …)`): an automatic connection.
    NewOrTried,
    /// The new addresses only (`Select(true, …)`): a feeler.
    NewOnly,
}

/// The draws of one choice of an address.
pub const MAX_ADDRESS_DRAWS: u32 = 100;
/// The draw from which the node accepts a bad port.
pub const BAD_PORT_DRAWS: u32 = 50;
/// The draw from which the node accepts an address tried within [`RECENT_TRY_WINDOW`].
pub const RECENT_TRY_DRAWS: u32 = 30;
/// How long after a try the node passes an address over during its first draws.
pub const RECENT_TRY_WINDOW: Duration = Duration::from_mins(10);

/// The bad ports: the well-known ports of other services, which an address gossiped by a stranger
/// could otherwise make the node knock on.
pub const BAD_PORTS: [u16; 85] = [
    1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102,
    103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465,
    512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993,
    995, 1719, 1720, 1723, 2049, 3306, 3389, 3659, 4045, 5060, 5061, 5432, 5900, 6000, 6566, 6665,
    6666, 6667, 6668, 6669, 6697, 10080, 27017,
];

/// Whether other programs use this port: a stranger's address there is not dialled.
#[must_use]
pub fn is_bad_port(port: u16) -> bool {
    BAD_PORTS.binary_search(&port).is_ok()
}

/// Which groups a choice of an address may draw from.
#[derive(Debug, Clone, Copy)]
pub enum GroupRule<'groups> {
    /// Outside these groups, those of the outbound peers already connected or connecting: one
    /// automatic connection per group.
    Distinct(&'groups HashSet<NetGroup>),
    /// Any group: a feeler, which the node exempts.
    Any,
}

/// How one automatic connection chooses its address.
pub struct CandidateSelection<'selection> {
    /// The groups it may draw from.
    pub groups: GroupRule<'selection>,
    /// Whether an address is one of the node's own.
    pub is_own_address: &'selection dyn Fn(SocketAddr) -> bool,
    /// The time of the draw: an address tried shortly before is passed over at first.
    pub now: Instant,
    /// The blocks the peer must serve, by the services the book knows of its address; `None` for a
    /// feeler, which asks for none.
    pub blocks_needed: Option<BlocksNeeded>,
    /// Whether an attempt that fails is held against the address.
    pub failures: FailureCount,
}

/// Whether the failures of the connections tried now are held against their addresses: not while
/// the node has almost no peer, since its own network is then the likelier cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureCount {
    /// The node has peers of two groups at least.
    Counted,
    /// It has not.
    Ignored,
}

impl FailureCount {
    /// For a node that has outbound peers of `connected_group_count` groups.
    #[must_use]
    pub fn with_groups(connected_group_count: usize) -> FailureCount {
        if connected_group_count >= GROUPS_THAT_PROVE_THE_NETWORK {
            FailureCount::Counted
        } else {
            FailureCount::Ignored
        }
    }
}

/// The groups of outbound peers past which a failure is the address's.
const GROUPS_THAT_PROVE_THE_NETWORK: usize = 2;

/// Who named an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressOrigin {
    /// The operator, on the command line.
    Operator,
    /// A seed, a peer, or the peers file.
    Stranger,
}

/// A gossiped time: five days old when before 1973 or more than ten minutes ahead of `now_seconds`.
fn believed_time(claimed_seconds: u32, now_seconds: u32) -> u32 {
    let latest_believed = now_seconds.saturating_add(LATEST_BELIEVED_FUTURE_SECONDS);
    if claimed_seconds <= EARLIEST_BELIEVED_TIME_SECONDS || claimed_seconds > latest_believed {
        return now_seconds.saturating_sub(UNBELIEVED_TIME_AGE_SECONDS);
    }
    claimed_seconds
}

/// A seed's address seen three to seven days before `now_seconds`, at random.
fn seed_address_time(now_seconds: u32) -> u32 {
    let spread = usize::try_from(SEED_ADDRESS_AGE_SPREAD_SECONDS).unwrap_or(usize::MAX);
    let extra_age = u32::try_from(random_below(spread)).unwrap_or(0);
    let age = SEED_ADDRESS_MIN_AGE_SECONDS.saturating_add(extra_age);
    now_seconds.saturating_sub(age)
}

/// A random position below `bound`, from the operating system's source.
pub(crate) fn random_below(bound: usize) -> usize {
    let mut random_bytes = [0_u8; 8];
    if getrandom::fill(&mut random_bytes).is_err() {
        return 0;
    }
    let random_value = u64::from_le_bytes(random_bytes);
    let bound_u64 = u64::try_from(bound).unwrap_or(u64::MAX);
    let position = random_value.checked_rem(bound_u64).unwrap_or(0);
    usize::try_from(position).unwrap_or(0)
}

/// Whether the node may dial `ip_address` on the strength of a stranger's word: routable, and
/// neither multicast nor broadcast.
#[must_use]
pub fn is_routable(ip_address: IpAddr) -> bool {
    match ip_address {
        IpAddr::V4(ipv4_address) => is_routable_ipv4(ipv4_address),
        IpAddr::V6(ipv6_address) => is_routable_ipv6(ipv6_address),
    }
}

/// Whether `ip_address` is local: IPv4 `127.0.0.0/8` and `0.0.0.0/8`, IPv6 `::1`.
#[must_use]
pub fn is_local(ip_address: IpAddr) -> bool {
    match ip_address {
        IpAddr::V4(ipv4_address) => is_local_ipv4(ipv4_address),
        IpAddr::V6(ipv6_address) => {
            if let Some(ipv4_address) = ipv6_address.to_ipv4_mapped() {
                return is_local_ipv4(ipv4_address);
            }
            ipv6_address.is_loopback()
        }
    }
}

fn is_local_ipv4(ipv4_address: Ipv4Addr) -> bool {
    let [first_octet, ..] = ipv4_address.octets();
    first_octet == 127 || first_octet == 0
}

/// The IPv4 ranges the node leaves out (RFC1918 private, RFC2544 benchmarking, RFC3927 link local,
/// RFC6598 shared, RFC5737 documentation, local), plus multicast and broadcast.
fn is_routable_ipv4(ipv4_address: Ipv4Addr) -> bool {
    let [first_octet, second_octet, third_octet, _] = ipv4_address.octets();
    let is_rfc2544 = first_octet == 198 && (second_octet == 18 || second_octet == 19);
    let is_rfc6598 = first_octet == 100 && (64..=127).contains(&second_octet);
    let is_rfc5737 = matches!(
        (first_octet, second_octet, third_octet),
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113)
    );
    let is_excluded = ipv4_address.is_private()
        || is_rfc2544
        || ipv4_address.is_link_local()
        || is_rfc6598
        || is_rfc5737
        || is_local_ipv4(ipv4_address)
        || ipv4_address.is_multicast()
        || ipv4_address.is_broadcast();
    !is_excluded
}

/// The IPv6 ranges the node leaves out (unspecified, RFC3849 and RFC9637 documentation, RFC4862
/// link local, RFC4193 unique local, RFC4843 and RFC7343 ORCHID, loopback, IPv4 mapped), plus multicast.
fn is_routable_ipv6(ipv6_address: Ipv6Addr) -> bool {
    if ipv6_address.to_ipv4_mapped().is_some() {
        return false;
    }
    let [first_group, second_group, ..] = ipv6_address.segments();
    let is_rfc3849 = first_group == 0x2001 && second_group == 0x0db8;
    let is_rfc9637 = first_group == 0x3fff && second_group & 0xf000 == 0;
    let is_rfc4862 = first_group == 0xfe80;
    let is_rfc4193 = first_group & 0xfe00 == 0xfc00;
    let is_orchid = first_group == 0x2001
        && (second_group & 0xfff0 == 0x0010 || second_group & 0xfff0 == 0x0020);
    let is_excluded = ipv6_address.is_unspecified()
        || is_rfc3849
        || is_rfc9637
        || is_rfc4862
        || is_rfc4193
        || is_orchid
        || ipv6_address.is_loopback()
        || ipv6_address.is_multicast();
    !is_excluded
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use bitcoin2050_p2p::message::ServiceFlags;

    use std::cell::Cell;

    use std::time::Duration;

    use super::{
        AddressBook, AdmissionOutcome, BAD_PORT_DRAWS, BAD_PORTS, CandidateSelection,
        DiscouragementOutcome, FailureCount, GroupRule, MAX_ADDRESS_DRAWS,
        MAX_DISCOURAGED_ADDRESSES, NetGroup, RECENT_TRY_DRAWS, RECENT_TRY_WINDOW, SeedReach,
        StrangerDialing, TableSizes, is_bad_port, is_routable, net_group_of,
    };
    use crate::address::{GossipedAddress, NetworkAddress};
    use crate::clock::Instant;
    use crate::handshake::REQUIRED_PEER_SERVICES;
    use crate::served_blocks::BlocksNeeded;
    use crate::siphash::SipHashKey;

    /// The draws these tests look into the book with: any candidate but the discouraged, then those
    /// outside some groups.
    impl AddressBook {
        fn take_random_candidate(&mut self) -> Option<SocketAddr> {
            self.take_random_candidate_outside(&HashSet::new())
        }

        fn take_random_candidate_outside(
            &mut self,
            used_groups: &HashSet<NetGroup>,
        ) -> Option<SocketAddr> {
            let selection = CandidateSelection {
                groups: GroupRule::Distinct(used_groups),
                is_own_address: &|_address| false,
                now: Instant::now(),
                blocks_needed: None,
                failures: FailureCount::Ignored,
            };
            let drawn = self.take_candidate(&selection)?;
            drawn.socket_address()
        }
    }

    fn public_node(last_octet: u8) -> SocketAddr {
        SocketAddr::from(([203, 0, 114, last_octet], 48_333))
    }

    fn gossiped(address: SocketAddr, services: ServiceFlags) -> GossipedAddress {
        let network_address = match address.ip() {
            IpAddr::V4(ipv4_address) => NetworkAddress::Ipv4(ipv4_address),
            IpAddr::V6(ipv6_address) => NetworkAddress::Ipv6(ipv6_address),
        };
        GossipedAddress {
            time_seconds: 0,
            services,
            address: network_address,
            port: address.port(),
        }
    }

    fn full_node_services() -> ServiceFlags {
        ServiceFlags::NETWORK.union(ServiceFlags::WITNESS)
    }

    /// An empty book whose places are the same at every run: under a secret key, two addresses of
    /// one group drew the same place once in sixty-four, and the second was not kept.
    fn known_book() -> AddressBook {
        AddressBook::new().with_place_key(SipHashKey {
            first_half: 1,
            second_half: 2,
        })
    }

    /// Each connection that an address takes is one answer more; those that nobody called have none.
    #[test]
    fn passing_an_address_that_answers_is_noted_each_time() {
        let mut book = AddressBook::new();
        let (called, silent) = (public_node(7), public_node(8));

        book.mark_tried(called);
        book.mark_tried(called);

        let count_of = |address: SocketAddr| {
            let answers = book.reached().answers_of(&address.into());
            answers.map(|answers| answers.count)
        };
        assert_eq!(count_of(called), Some(2));
        assert_eq!(count_of(silent), None);
    }

    #[test]
    fn passing_a_public_full_node_gossiped_becomes_a_candidate_handed_out_once() {
        let mut book = known_book();

        let outcome = book.add_gossiped_address(&gossiped(public_node(7), full_node_services()));

        assert_eq!(outcome, AdmissionOutcome::Added);
        assert_eq!(book.take_random_candidate(), Some(public_node(7)));
        assert_eq!(book.take_random_candidate(), None);
    }

    #[test]
    fn breaking_a_gossiped_loopback_or_private_address_is_never_dialled() {
        let mut book = known_book();
        let local_service = SocketAddr::from(([127, 0, 0, 1], 8_332));
        let private_host = SocketAddr::from(([192, 168, 1, 10], 48_333));

        assert_eq!(
            book.add_gossiped_address(&gossiped(local_service, full_node_services())),
            AdmissionOutcome::NotRoutable
        );
        assert_eq!(
            book.add_gossiped_address(&gossiped(private_host, full_node_services())),
            AdmissionOutcome::NotRoutable
        );
        assert_eq!(book.candidate_count(), 0);
    }

    /// An address that serves no block is not kept; one without witnesses is.
    #[test]
    fn breaking_a_node_without_blocks_is_left_out_and_one_without_witnesses_never_dialled() {
        let mut book = known_book();
        let without_blocks = gossiped(public_node(6), ServiceFlags::WITNESS);
        let without_witnesses = gossiped(public_node(7), ServiceFlags::NETWORK);

        assert_eq!(
            book.add_gossiped_address(&without_blocks),
            AdmissionOutcome::LacksServices
        );
        assert_eq!(
            book.add_gossiped_address(&without_witnesses),
            AdmissionOutcome::Added
        );
        let selection = CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &|_| false,
            now: Instant::now(),
            blocks_needed: Some(BlocksNeeded::Recent),
            failures: FailureCount::Counted,
        };
        assert_eq!(book.take_candidate(&selection), None);
    }

    /// A pruned node's address is kept, and drawn only by a node close enough to the tip for what
    /// it serves; a feeler draws it whatever the node needs.
    #[test]
    fn derived_a_pruned_nodes_address_is_drawn_only_close_to_the_tip() {
        let draw = |blocks_needed| {
            let mut book = known_book();
            let pruned = gossiped(public_node(7), crate::handshake::PRUNED_NODE_SERVICES);
            assert_eq!(book.add_gossiped_address(&pruned), AdmissionOutcome::Added);
            let selection = CandidateSelection {
                groups: GroupRule::Any,
                is_own_address: &|_| false,
                now: Instant::now(),
                blocks_needed,
                failures: FailureCount::Counted,
            };
            book.take_candidate(&selection).is_some()
        };

        assert!(!draw(Some(BlocksNeeded::Every)));
        assert!(draw(Some(BlocksNeeded::Recent)));
        assert!(draw(None));
    }

    #[test]
    fn breaking_a_discouraged_address_is_refused_on_any_port() {
        let mut book = known_book();
        book.discourage(public_node(7));
        let other_port = SocketAddr::new(public_node(7).ip(), 18_333);

        assert_eq!(
            book.add_seed_address(other_port),
            AdmissionOutcome::Discouraged
        );
        assert!(book.is_discouraged(other_port));
    }

    #[test]
    fn breaking_an_onion_address_is_not_dialled() {
        let mut book = known_book();
        let onion = GossipedAddress {
            time_seconds: 0,
            services: full_node_services(),
            address: NetworkAddress::Other {
                network_id: 4,
                address_bytes: vec![1; 32],
            },
            port: 48_333,
        };

        assert_eq!(
            book.add_gossiped_address(&onion),
            AdmissionOutcome::OtherNetwork
        );
    }

    /// A book of three seeds' addresses among sixty that peers told of.
    fn book_with_few_seeds() -> (AddressBook, Vec<SocketAddr>) {
        let mut book = known_book();
        let seeds: Vec<SocketAddr> = (1..=3).map(public_node).collect();
        for told in 100..160 {
            let node = SocketAddr::from(([198, 51, told, 1], 48_333));
            book.add_gossiped_address(&gossiped(node, full_node_services()));
        }
        for seed_address in &seeds {
            book.add_seed_address(*seed_address);
        }
        (book, seeds)
    }

    /// Few among many that no longer answer, the addresses of the seeds are not left to chance.
    #[test]
    fn passing_every_second_draw_is_an_address_of_the_seeds_while_some_are_left() {
        let (mut book, seeds) = book_with_few_seeds();

        let mut seeds_left = seeds;
        for draw in 0..6 {
            let drawn = book.take_random_candidate().unwrap();
            if draw % 2 == 0 && !seeds_left.is_empty() {
                assert_eq!(drawn, seeds_left[0], "draw {draw}");
            }
            // The draws between them take any address: one of the seeds' too, by chance.
            seeds_left.retain(|seed| *seed != drawn);
        }

        assert_eq!(seeds_left, []);
        assert!(book.take_random_candidate().is_some());
    }

    /// Of a used group, discouraged, or tried already, an address of the seeds is no better than
    /// another.
    #[test]
    fn breaking_an_address_of_the_seeds_that_must_not_be_dialled_waits_or_goes() {
        let (mut book, seeds) = book_with_few_seeds();
        let used_groups = HashSet::from([net_group_of(seeds[0].ip())]);

        for _ in 0..8 {
            let drawn = book.take_random_candidate_outside(&used_groups).unwrap();
            assert!(!seeds.contains(&drawn), "{drawn} of a used group");
        }
        book.discourage(seeds[0]);
        let first = book.take_random_candidate();
        // Between the two of the seeds, any address: the second of them too, by chance.
        let any = book.take_random_candidate();
        let second = book.take_random_candidate();
        book.return_candidate(seeds[1]);
        for _ in 0..8 {
            let later = book.take_random_candidate().unwrap();
            assert!(!seeds.contains(&later), "{later} again");
        }

        assert_eq!(first, Some(seeds[1]));
        assert!(
            [any, second].contains(&Some(seeds[2])),
            "{any:?} {second:?}"
        );
    }

    #[test]
    fn neutral_an_address_offered_twice_is_kept_once() {
        let mut book = known_book();
        book.add_seed_address(public_node(7));

        let second_outcome = book.add_seed_address(public_node(7));

        assert_eq!(second_outcome, AdmissionOutcome::AlreadyKnown);
        assert_eq!(book.candidate_count(), 1);
    }

    #[test]
    fn neutral_a_local_peer_is_spared_discouragement() {
        let mut book = known_book();
        let local_peer = SocketAddr::from(([127, 0, 0, 1], 48_433));

        assert_eq!(
            book.discourage(local_peer),
            DiscouragementOutcome::LocalAddressSpared
        );
        assert!(!book.is_discouraged(local_peer));
    }

    #[test]
    fn inverse_an_operator_address_skips_the_routability_filter_a_seed_address_meets() {
        let mut book = known_book();
        let local_node = SocketAddr::from(([127, 0, 0, 1], 48_433));

        assert_eq!(
            book.add_seed_address(local_node),
            AdmissionOutcome::NotRoutable
        );
        assert_eq!(
            book.add_operator_address(local_node),
            AdmissionOutcome::Added
        );
        assert_eq!(book.take_oldest_candidate(), Some(local_node.into()));
    }

    /// The seeds of a chain of one's own may live next door; what the peers tell of still may not.
    #[test]
    fn passing_a_private_seed_is_a_candidate_when_the_operator_named_the_seeds() {
        let mut book = known_book().with_seed_reach(SeedReach::PrivateToo);
        let neighbour = SocketAddr::from(([192, 168, 1, 20], 48_433));
        let another_neighbour = SocketAddr::from(([192, 168, 1, 21], 48_433));
        let told_by_a_peer = gossiped(another_neighbour, full_node_services());

        assert_eq!(book.add_seed_address(neighbour), AdmissionOutcome::Added);
        assert_eq!(
            book.add_address_heard_from(&told_by_a_peer, neighbour.ip()),
            AdmissionOutcome::NotRoutable
        );
        assert_eq!(book.take_oldest_candidate(), Some(neighbour.into()));
    }

    #[test]
    fn inverse_a_candidate_discouraged_after_its_admission_is_never_handed_out() {
        let mut book = known_book();
        book.add_seed_address(public_node(7));

        book.discourage(public_node(7));

        assert_eq!(book.take_random_candidate(), None);
    }

    /// The discouraged addresses roll: the oldest is forgotten past the capacity.
    #[test]
    fn derived_the_discouraged_addresses_stay_within_the_capacity() {
        let mut book = known_book();
        let first = SocketAddr::from(([11, 0, 0, 1], 48_333));
        book.discourage(first);
        let extra_count = u32::try_from(MAX_DISCOURAGED_ADDRESSES).unwrap();
        for index in 0..extra_count {
            let address = Ipv4Addr::from(0x0c00_0000 + index);
            book.discourage(SocketAddr::new(IpAddr::V4(address), 48_333));
        }

        assert!(!book.is_discouraged(first));
        assert_eq!(book.discouraged.len(), MAX_DISCOURAGED_ADDRESSES);
    }

    /// The ranges, one address each, against their routability.
    #[test]
    fn derived_the_unroutable_ranges_are_all_left_out() {
        let unroutable: [IpAddr; 12] = [
            Ipv4Addr::new(10, 1, 2, 3).into(),
            Ipv4Addr::new(172, 16, 0, 1).into(),
            Ipv4Addr::new(198, 18, 0, 1).into(),
            Ipv4Addr::new(169, 254, 1, 1).into(),
            Ipv4Addr::new(100, 64, 0, 1).into(),
            Ipv4Addr::new(192, 0, 2, 1).into(),
            Ipv4Addr::new(0, 1, 2, 3).into(),
            Ipv4Addr::new(224, 0, 0, 1).into(),
            "2001:db8::1".parse::<Ipv6Addr>().unwrap().into(),
            "fe80::1".parse::<Ipv6Addr>().unwrap().into(),
            "fd87:d87e:eb43::1".parse::<Ipv6Addr>().unwrap().into(),
            "2001:10::1".parse::<Ipv6Addr>().unwrap().into(),
        ];
        for ip_address in unroutable {
            assert!(
                !is_routable(ip_address),
                "{ip_address} must not be routable"
            );
        }
        assert!(is_routable(Ipv4Addr::new(203, 0, 114, 7).into()));
        assert!(is_routable(
            "2a01:4f8::10".parse::<Ipv6Addr>().unwrap().into()
        ));
    }

    #[test]
    fn passing_a_candidate_outside_the_used_groups_is_handed_out() {
        let mut book = known_book();
        book.add_seed_address(SocketAddr::from(([203, 0, 114, 7], 48_333)));
        book.add_seed_address(SocketAddr::from(([198, 51, 101, 9], 48_333)));
        let mut used_groups = HashSet::new();
        used_groups.insert(net_group_of(IpAddr::from([203, 0, 1, 1])));

        let candidate = book.take_random_candidate_outside(&used_groups);

        assert_eq!(
            candidate,
            Some(SocketAddr::from(([198, 51, 101, 9], 48_333)))
        );
    }

    #[test]
    fn breaking_every_candidate_in_a_used_group_gives_none_and_keeps_them() {
        let mut book = known_book();
        book.add_seed_address(SocketAddr::from(([203, 0, 114, 7], 48_333)));
        book.add_seed_address(SocketAddr::from(([203, 0, 200, 8], 48_333)));
        let mut used_groups = HashSet::new();
        used_groups.insert(net_group_of(IpAddr::from([203, 0, 1, 1])));

        assert_eq!(book.take_random_candidate_outside(&used_groups), None);
        assert_eq!(book.candidate_count(), 2);
    }

    #[test]
    fn neutral_an_ipv4_address_mapped_into_ipv6_is_grouped_as_ipv4() {
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 114, 7).to_ipv6_mapped());

        assert_eq!(
            net_group_of(mapped),
            net_group_of(IpAddr::from([203, 0, 9, 9]))
        );
    }

    #[test]
    fn inverse_two_ipv6_addresses_share_a_group_by_their_first_32_bits_only() {
        let first: Ipv6Addr = "2a01:4f8:1::1".parse().unwrap();
        let same_group: Ipv6Addr = "2a01:4f8:ffff::2".parse().unwrap();
        let other_group: Ipv6Addr = "2a01:4f9::1".parse().unwrap();

        assert_eq!(net_group_of(first.into()), net_group_of(same_group.into()));
        assert_ne!(net_group_of(first.into()), net_group_of(other_group.into()));
    }

    #[test]
    fn breaking_a_gossiped_address_on_mainnets_port_is_never_dialled_for_testnet4() {
        let mut book = AddressBook::with_default_port(48_333);
        let mainnet_port = SocketAddr::from(([203, 0, 114, 7], 8_333));

        assert_eq!(
            book.add_gossiped_address(&gossiped(mainnet_port, full_node_services())),
            AdmissionOutcome::OtherPort
        );
        assert_eq!(
            book.add_seed_address(mainnet_port),
            AdmissionOutcome::OtherPort
        );
        assert_eq!(book.candidate_count(), 0);
    }

    #[test]
    fn neutral_an_operator_address_on_another_port_is_still_dialled() {
        let mut book = AddressBook::with_default_port(48_333);
        let local_node = SocketAddr::from(([127, 0, 0, 1], 48_433));

        assert_eq!(
            book.add_operator_address(local_node),
            AdmissionOutcome::Added
        );
    }

    /// The operator named the peers: a stranger's address is remembered for the peers file, never
    /// dialled.
    #[test]
    fn neutral_with_the_operators_peers_a_gossiped_address_is_remembered_never_dialled() {
        let mut book = known_book().with_stranger_dialing(StrangerDialing::Never);
        book.add_operator_address(public_node(1));

        let outcome = book.add_gossiped_address(&gossiped(public_node(7), full_node_services()));

        assert_eq!(outcome, AdmissionOutcome::Added);
        assert_eq!(book.addresses_to_remember(), &[public_node(7)]);
        assert_eq!(book.take_oldest_candidate(), Some(public_node(1).into()));
        assert_eq!(book.take_oldest_candidate(), None);
    }

    /// The other mode: a stranger's address is both a candidate and remembered; the operator's is a
    /// candidate only, never written to the peers file.
    #[test]
    fn inverse_when_the_node_picks_its_peers_a_stranger_is_dialled_and_remembered() {
        let mut book = known_book();
        book.add_operator_address(public_node(1));

        book.add_seed_address(public_node(7));

        assert_eq!(book.addresses_to_remember(), &[public_node(7)]);
        assert_eq!(book.candidate_count(), 2);
    }

    /// A public address on `port`, never dialled.
    fn public_on_port(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 114, 9], port))
    }

    fn no_own_address(_: SocketAddr) -> bool {
        false
    }

    #[test]
    fn passing_a_gossiped_address_on_any_port_is_admitted() {
        let mut book = known_book();
        let gossiped = GossipedAddress {
            time_seconds: 1_700_000_000,
            services: REQUIRED_PEER_SERVICES,
            address: NetworkAddress::Ipv4(Ipv4Addr::new(203, 0, 114, 9)),
            port: 18_444,
        };

        assert_eq!(
            book.add_gossiped_address(&gossiped),
            AdmissionOutcome::Added
        );
        assert_eq!(book.candidate_count(), 1);
    }

    /// The node passes over a bad port during its first 50 draws only: a book holding nothing else
    /// gives it at the fiftieth.
    #[test]
    fn breaking_a_bad_port_is_passed_over_for_fifty_draws_then_taken() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(22));
        let draws = Cell::new(0_u32);
        let counting = |_: SocketAddr| {
            draws.set(draws.get() + 1);
            false
        };
        let selection = CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &counting,
            now: Instant::now(),
            blocks_needed: None,
            failures: FailureCount::Counted,
        };

        assert_eq!(
            book.take_candidate(&selection),
            Some(public_on_port(22).into())
        );
        assert_eq!(draws.get(), BAD_PORT_DRAWS);
    }

    /// A good port is taken at the first draw; discouraged and own addresses never.
    #[test]
    fn neutral_good_ports_are_taken_at_once_and_own_or_discouraged_ones_never() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));
        let draws = Cell::new(0_u32);
        let counting = |_: SocketAddr| {
            draws.set(draws.get() + 1);
            false
        };
        let selection = CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &counting,
            now: Instant::now(),
            blocks_needed: None,
            failures: FailureCount::Counted,
        };
        assert_eq!(
            book.take_candidate(&selection),
            Some(public_on_port(8_333).into())
        );
        assert_eq!(draws.get(), 1);

        let mut own = known_book();
        own.add_operator_address(public_on_port(8_334));
        let is_own = |address: SocketAddr| address == public_on_port(8_334);
        let own_selection = CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &is_own,
            now: Instant::now(),
            blocks_needed: None,
            failures: FailureCount::Counted,
        };
        assert_eq!(own.take_candidate(&own_selection), None);
        assert_eq!(own.candidate_count(), 1);
    }

    /// An automatic connection keeps to unused groups; a feeler does not.
    #[test]
    fn inverse_a_used_group_stops_a_connection_but_not_a_feeler() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));
        let used_groups: HashSet<NetGroup> = [net_group_of(public_on_port(1).ip())].into();
        let connection = CandidateSelection {
            groups: GroupRule::Distinct(&used_groups),
            is_own_address: &no_own_address,
            now: Instant::now(),
            blocks_needed: None,
            failures: FailureCount::Counted,
        };
        let feeler = CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &no_own_address,
            now: Instant::now(),
            blocks_needed: None,
            failures: FailureCount::Counted,
        };

        assert_eq!(book.take_candidate(&connection), None);
        assert_eq!(
            book.take_candidate(&feeler),
            Some(public_on_port(8_333).into())
        );
        book.return_candidate(public_on_port(8_333));
        assert_eq!(book.candidate_count(), 1);
    }

    /// Draws `book`'s candidate at `now`, counting the draws: how many it took.
    fn draws_to_take(book: &mut AddressBook, now: Instant) -> (Option<SocketAddr>, u32) {
        let draws = Cell::new(0_u32);
        let counting = |_: SocketAddr| {
            draws.set(draws.get() + 1);
            false
        };
        let selection = CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &counting,
            now,
            blocks_needed: None,
            failures: FailureCount::Counted,
        };
        let taken = book.take_candidate(&selection);
        (taken.and_then(|taken| taken.socket_address()), draws.get())
    }

    /// An address whose connection failed stays in the book, and comes back.
    #[test]
    fn passing_an_address_given_back_after_a_try_is_drawn_again_after_thirty_draws() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));
        let tried_at = Instant::now();
        let (first, _) = draws_to_take(&mut book, tried_at);

        book.return_candidate(public_on_port(8_333));
        let (again, draws) = draws_to_take(&mut book, tried_at + Duration::from_secs(1));

        assert_eq!(first, Some(public_on_port(8_333)));
        assert_eq!(again, Some(public_on_port(8_333)));
        assert_eq!(draws, RECENT_TRY_DRAWS);
    }

    /// An address tried more than ten minutes ago is drawn at once, as one never tried.
    #[test]
    fn neutral_an_address_tried_long_ago_is_drawn_at_the_first_draw() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));
        let tried_at = Instant::now();
        draws_to_take(&mut book, tried_at);
        book.return_candidate(public_on_port(8_333));

        let later = tried_at + RECENT_TRY_WINDOW + Duration::from_secs(1);
        let (again, draws) = draws_to_take(&mut book, later);

        assert_eq!(again, Some(public_on_port(8_333)));
        assert_eq!(draws, 1);
    }

    /// The address of a peer discouraged meanwhile never comes back.
    #[test]
    fn breaking_a_discouraged_address_given_back_is_never_drawn_again() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));
        draws_to_take(&mut book, Instant::now());
        book.discourage(public_on_port(8_333));

        book.return_candidate(public_on_port(8_333));

        assert_eq!(book.candidate_count(), 0);
    }

    /// The list, sorted for the search; the network's ports are not on it.
    #[test]
    fn derived_the_bad_ports_are_eighty_five() {
        assert_eq!(BAD_PORTS.len(), 85);
        assert!(BAD_PORTS.windows(2).all(|pair| pair[0] < pair[1]));
        for bad in [1, 22, 25, 53, 3306, 6667, 27017] {
            assert!(is_bad_port(bad), "{bad}");
        }
        for good in [8_333, 18_333, 48_333, 18_444, 38_333, 443, 0] {
            assert!(!is_bad_port(good), "{good}");
        }
        assert_eq!(MAX_ADDRESS_DRAWS, 100);
    }
    /// A selection with every group allowed and no address of the node's own.
    fn any_group_selection(now: Instant) -> CandidateSelection<'static> {
        CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &no_own_address,
            now,
            blocks_needed: None,
            failures: FailureCount::Counted,
        }
    }

    /// A feeler draws an address never tried.
    #[test]
    fn passing_a_feeler_draws_an_address_never_tried() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));

        let drawn = book.take_candidate_for_feeler(&any_group_selection(Instant::now()));

        assert_eq!(drawn, Some(public_on_port(8_333).into()));
    }

    /// An address a feeler reached, back among the candidates, is never felt again, past the thirty
    /// draws too
    #[test]
    fn breaking_a_feeler_never_draws_an_address_already_tried() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));
        let felt = book
            .take_candidate_for_feeler(&any_group_selection(Instant::now()))
            .unwrap();
        book.mark_tried(felt);
        book.return_candidate(felt);

        let again = book.take_candidate_for_feeler(&any_group_selection(Instant::now()));

        assert_eq!(again, None);
        assert_eq!(book.candidate_count(), 1);
        assert!(book.is_tried(felt));
    }

    /// An automatic connection still draws a tried address, as `Select(false)` draws from both
    /// tables.
    #[test]
    fn neutral_a_connection_still_draws_a_tried_address() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));
        book.mark_tried(public_on_port(8_333));

        let drawn = book.take_candidate(&any_group_selection(Instant::now()));

        assert_eq!(drawn, Some(public_on_port(8_333).into()));
    }

    /// Beside a tried address, the feeler takes the new one.
    #[test]
    fn inverse_beside_a_tried_address_the_feeler_takes_the_new_one() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));
        book.add_operator_address(public_on_port(8_334));
        book.mark_tried(public_on_port(8_333));

        let drawn = book.take_candidate_for_feeler(&any_group_selection(Instant::now()));

        assert_eq!(drawn, Some(public_on_port(8_334).into()));
        assert_eq!(book.candidate_count(), 1);
    }

    /// Being tried is the address's own state: it does not leave the candidates, and an address
    /// never marked stays new.
    #[test]
    fn derived_being_tried_keeps_an_address_among_the_candidates() {
        let mut book = known_book();
        book.add_operator_address(public_on_port(8_333));

        book.mark_tried(public_on_port(8_333));

        assert_eq!(book.candidate_count(), 1);
        assert!(book.is_tried(public_on_port(8_333)));
        assert!(!book.is_tried(public_on_port(8_334)));
    }

    /// A public IPv6 node, routable.
    fn public_ipv6_node() -> SocketAddr {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 1)),
            48_333,
        )
    }

    /// `getaddrmaninfo` counts a gossiped address in its network's table of new addresses.
    #[test]
    fn passing_gossiped_addresses_are_counted_new_in_their_network() {
        let mut book = known_book();
        book.add_gossiped_address(&gossiped(public_node(7), full_node_services()));
        book.add_gossiped_address(&gossiped(public_node(8), full_node_services()));
        book.add_seed_address(public_ipv6_node());

        let sizes = book.table_sizes();

        assert_eq!(sizes.ipv4, TableSizes { new: 2, tried: 0 });
        assert_eq!(sizes.ipv6, TableSizes { new: 1, tried: 0 });
    }

    /// An address that completed a handshake moves from the new table to the tried one.
    #[test]
    fn inverse_a_tried_address_moves_from_new_to_tried() {
        let mut book = known_book();
        book.add_gossiped_address(&gossiped(public_node(7), full_node_services()));
        book.add_seed_address(public_ipv6_node());

        book.mark_tried(public_node(7));

        let sizes = book.table_sizes();
        assert_eq!(sizes.ipv4, TableSizes { new: 0, tried: 1 });
        assert_eq!(sizes.ipv6, TableSizes { new: 1, tried: 0 });
    }

    /// The node keeps `-connect` and `-addnode` out of its address manager: the operator's
    /// addresses count in no table, tried or not.
    #[test]
    fn neutral_the_operators_addresses_are_not_counted() {
        let mut book = known_book();
        book.add_operator_address(public_node(7));
        book.mark_tried(public_node(7));

        assert_eq!(book.table_sizes(), super::AddressTableSizes::default());
    }

    #[test]
    fn breaking_a_refused_address_is_not_counted() {
        let mut book = known_book();
        let private_host = SocketAddr::from(([192, 168, 1, 10], 48_333));

        let outcome = book.add_gossiped_address(&gossiped(private_host, full_node_services()));

        assert_eq!(outcome, AdmissionOutcome::NotRoutable);
        assert_eq!(book.table_sizes(), super::AddressTableSizes::default());
    }

    /// Every remembered address is in exactly one table: the tables add up to what the peers file
    /// keeps.
    #[test]
    fn derived_the_tables_add_up_to_the_addresses_remembered() {
        let mut book = known_book();
        for last_octet in 1..=5 {
            book.add_gossiped_address(&gossiped(public_node(last_octet), full_node_services()));
        }
        book.add_seed_address(public_ipv6_node());
        book.mark_tried(public_node(2));
        book.mark_tried(public_ipv6_node());

        let sizes = book.table_sizes();
        let all_networks = sizes.ipv4.plus(sizes.ipv6);

        assert_eq!(all_networks, TableSizes { new: 4, tried: 2 });
        let remembered = u64::try_from(book.addresses_to_remember().len()).unwrap();
        assert_eq!(all_networks.total(), remembered);
    }
}
