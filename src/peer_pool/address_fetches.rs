//! The hosts asked for the addresses they know, then left: the operator's seed nodes, and the DNS
//! seeds behind a proxy, which looks their names up, so that no name is ever asked of the system in
//! the clear.

use std::collections::VecDeque;
use std::io;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use bitcoin2050_p2p::message::ServiceFlags;

use super::errands::{Errand, ErrandThread};
use super::{
    AddressReach, AttemptFailure, CandidateOrder, ConnectionError, ConnectionKind, NetworkSettings,
    PeerId, PeerPool, PoolOptions, RunningPeer, TransportPolicy, close_quietly, log_departure,
    offer_of,
};
use crate::address::GossipedAddress;
use crate::address_book::sources::AddressSource;
use crate::address_book::{AdmissionOutcome, NetGroup, random_below};
use crate::clock::Instant;
use crate::connection_threads::ConnectionThread;
use crate::handshake::{
    AddressRelayRole, HandshakeSettings, LocalNonces, OurFeatures,
    complete_outbound_handshake_reporting,
};
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::peer::{LinkWake, PeerError, PeerLink, TransportChoice};
use crate::peer_directions::{NodeHost, NodeToDial};
use crate::peer_endpoint::PeerEndpoint;
use crate::peer_permissions::PeerPermissions;
use crate::served_blocks::BlocksNeeded;
use crate::served_chain::ServedChain;
use crate::ways_out::WaysOut;

/// How many hosts are asked at once.
const MAX_FETCHES_AT_ONCE: usize = 4;
/// How long a host has to tell its addresses, once connected: ten times the average time between
/// two address messages.
const ANSWER_PATIENCE: Duration = Duration::from_mins(5);
/// A host that tells this many addresses told what it knows; one alone may be its own.
const ENOUGH_ADDRESSES: usize = 2;

/// The outbound peers with which a node lacks none: no seed node is asked any more.
pub(super) const ENOUGH_OUTBOUND_PEERS: usize = 2;
/// Between two seed nodes asked while the node lacks peers.
const SEED_NODE_INTERVAL: Duration = Duration::from_secs(10);
/// How long a seed node that told nothing is left alone before the node asks it again: the proxy may
/// be starting, or the seed node be away.
const SEED_NODE_RETRY_INTERVAL: Duration = Duration::from_mins(1);

/// The hosts to ask, and those being asked.
#[derive(Debug)]
pub(super) struct AddressFetches {
    waiting: VecDeque<NodeToDial>,
    /// The operator's seed nodes not asked yet, the next one last.
    seed_nodes: Vec<NodeToDial>,
    /// Those asked that have not answered yet.
    asked_seed_nodes: Vec<NodeToDial>,
    /// Those that told nothing, and when each is asked again, the next one first.
    silent_seed_nodes: VecDeque<(NodeToDial, Instant)>,
    /// When a node that lacks peers asks the next of them.
    next_seed_node_at: Option<Instant>,
    /// Whether the first of them was given its time: the addresses of the last run come after the seed nodes.
    has_looked_at_the_book: bool,
    running_count: usize,
    outcomes_sender: Sender<(PeerId, FetchOutcome)>,
    outcomes: Receiver<(PeerId, FetchOutcome)>,
}

/// What a host told.
#[derive(Debug)]
struct FetchOutcome {
    target: NodeToDial,
    told: Result<Vec<GossipedAddress>, ConnectionError>,
}

impl Default for AddressFetches {
    fn default() -> AddressFetches {
        let (outcomes_sender, outcomes) = mpsc::channel();
        AddressFetches {
            waiting: VecDeque::new(),
            seed_nodes: Vec::new(),
            asked_seed_nodes: Vec::new(),
            silent_seed_nodes: VecDeque::new(),
            next_seed_node_at: None,
            has_looked_at_the_book: false,
            running_count: 0,
            outcomes_sender,
            outcomes,
        }
    }
}

impl AddressFetches {
    /// The operator's seed nodes that were not asked yet.
    pub(super) const fn seed_node_count(&self) -> usize {
        self.seed_nodes.len()
    }

    /// Whether a host is still to answer.
    pub(super) fn is_under_way(&self) -> bool {
        self.running_count > 0 || !self.waiting.is_empty() || !self.seed_nodes.is_empty()
    }
}

/// What the thread of one fetch needs.
struct FetchContext {
    target: NodeToDial,
    /// The transport tried first.
    transport: TransportChoice,
    errand: ErrandThread,
    /// The blocks that a peer has to serve, as any the node calls by itself.
    needed: BlocksNeeded,
    options: PoolOptions,
    network: NetworkSettings,
    ways: WaysOut,
    served: ServedChain,
    local_nonces: LocalNonces,
    outcomes: Sender<(PeerId, FetchOutcome)>,
}

impl PeerPool {
    /// Asks each of `seeds` for addresses, by a connection the proxy opens to its name.
    pub(super) fn fetch_addresses_from(&mut self, seeds: &[&str]) {
        let calls_strangers = self.candidate_order == CandidateOrder::Random;
        for seed in seeds {
            let target = NodeToDial::of_dns_seed(seed, self.options.chain.default_port());
            crate::log_info!("Loading addresses from DNS seed {target}");
            if calls_strangers {
                self.address_fetches.waiting.push_back(target);
            }
        }
        crate::log_info!(
            "0 addresses found from DNS seeds so far: their nodes are asked through the proxy"
        );
        self.start_address_fetches();
    }

    /// Asks the operator's `seed_nodes` for addresses, in an order drawn: the first at once when the
    /// book has none, the others one by one while the node lacks outbound peers.
    pub fn ask_seed_nodes(&mut self, seed_nodes: Vec<NodeToDial>) {
        let mut left = seed_nodes;
        let mut drawn = Vec::with_capacity(left.len());
        while !left.is_empty() {
            drawn.push(left.swap_remove(random_below(left.len())));
        }
        self.address_fetches.seed_nodes = drawn;
        self.address_fetches.next_seed_node_at = Some(Instant::now());
    }

    /// At the first turn of the node, with the addresses of its last run: when it knows whom to call, the first seed node waits.
    fn look_at_the_book_once(&mut self, now: Instant) {
        if self.address_fetches.has_looked_at_the_book {
            return;
        }
        self.address_fetches.has_looked_at_the_book = true;
        if self.knows_whom_to_call() {
            self.address_fetches.next_seed_node_at = Some(now + SEED_NODE_INTERVAL);
        }
    }

    /// Asks the next seed node when its time has come and the node still lacks peers.
    fn ask_next_seed_node_when_due(&mut self, now: Instant) {
        if self.address_fetches.next_seed_node_at.is_none() {
            return;
        }
        self.look_at_the_book_once(now);
        let fetches = &self.address_fetches;
        let is_due = fetches.next_seed_node_at.is_some_and(|due| now >= due);
        let has_enough_peers = self.connected_full_relay_count() >= ENOUGH_OUTBOUND_PEERS;
        if !is_due || has_enough_peers || self.is_network_off {
            return;
        }
        let Some(seed_node) = self.take_seed_node(now) else {
            return;
        };
        let told = seed_node.text_with_default_port(self.options.chain.default_port());
        if self.knows_whom_to_call() {
            crate::log_info!(
                "Couldn't connect to peers from addrman after {} seconds. Adding seednode ({told}) to addrfetch",
                SEED_NODE_INTERVAL.as_secs()
            );
        } else {
            crate::log_info!("Empty addrman, adding seednode ({told}) to addrfetch");
        }
        self.address_fetches.next_seed_node_at = Some(now + SEED_NODE_INTERVAL);
        let asked = &mut self.address_fetches.asked_seed_nodes;
        asked.push(seed_node.clone());
        self.address_fetches.waiting.push_back(seed_node);
    }

    /// Whether the node has an address to call: one that it is calling now left the book, which may then seem empty.
    fn knows_whom_to_call(&self) -> bool {
        let is_from_the_book = |running: &RunningPeer| running.kind.is_automatic();
        self.book.has_reachable_candidate() || self.peers.values().any(is_from_the_book)
    }

    /// The next seed node to ask: one not asked yet, else one that told nothing when its time has
    /// come again. Those of Tor stay in line until it says the way to them.
    fn take_seed_node(&mut self, now: Instant) -> Option<NodeToDial> {
        let has_a_way = |seed_node: &NodeToDial| !self.awaits_the_way_to(&seed_node.host);
        let never_asked = self.address_fetches.seed_nodes.iter().rposition(has_a_way);
        if let Some(position) = never_asked {
            return Some(self.address_fetches.seed_nodes.remove(position));
        }
        let silent = &mut self.address_fetches.silent_seed_nodes;
        let (seed_node, _) = silent.pop_front_if(|(_, retry_at)| now >= *retry_at)?;
        Some(seed_node)
    }

    /// Notes how a seed node of the operator answered: one that told nothing is asked again later.
    /// The DNS seeds have rounds of their own.
    fn note_seed_node_answer(&mut self, target: &NodeToDial, has_told: bool, now: Instant) {
        let fetches = &mut self.address_fetches;
        let asked = fetches
            .asked_seed_nodes
            .iter()
            .position(|seed_node| seed_node == target);
        let Some(position) = asked else {
            return;
        };
        let seed_node = fetches.asked_seed_nodes.swap_remove(position);
        if !has_told {
            let retry_at = now + SEED_NODE_RETRY_INTERVAL;
            fetches.silent_seed_nodes.push_back((seed_node, retry_at));
        }
    }

    pub(super) fn connected_full_relay_count(&self) -> usize {
        let is_counted = |running: &&RunningPeer| {
            running.is_connected && running.kind == ConnectionKind::OutboundFullRelay
        };
        self.peers.values().filter(is_counted).count()
    }

    /// Takes what the hosts asked told into the book, and asks the next ones.
    pub(super) fn tend_address_fetches(&mut self) {
        self.ask_next_seed_node_when_due(Instant::now());
        while let Ok((peer, outcome)) = self.address_fetches.outcomes.try_recv() {
            if let Err(error) = &outcome.told {
                let label = self.label_of(peer);
                log_departure(&label, &DropCause::Connection(error.clone()));
            }
            self.end_errand(peer);
            self.address_fetches.running_count =
                self.address_fetches.running_count.saturating_sub(1);
            self.take_fetch_outcome(&outcome);
        }
        self.start_address_fetches();
    }

    fn take_fetch_outcome(&mut self, outcome: &FetchOutcome) {
        let target = &outcome.target;
        self.note_seed_node_answer(target, outcome.told.is_ok(), Instant::now());
        let told = match &outcome.told {
            Ok(told) => told,
            Err(error) => {
                let cause = DropCause::Connection(error.clone());
                crate::log_debug!(LogCategory::Net, "{target} told no address: {cause}");
                return;
            }
        };
        let (group, source) = match &target.host {
            NodeHost::Endpoint(endpoint) => {
                let host = endpoint.host();
                (self.book.group_of(host), AddressSource::Host(host))
            }
            NodeHost::Name(name) => (NetGroup::of_name(name), AddressSource::of_name(name)),
        };
        let mut added_count = 0_usize;
        for gossiped in told {
            if self.book.add_address_told_by(gossiped, group) != AdmissionOutcome::Added {
                continue;
            }
            if let Some(address) = PeerEndpoint::of_gossip(gossiped) {
                self.book.note_source(address, source);
            }
            added_count = added_count.saturating_add(1);
        }
        crate::log_info!(
            "{added_count} addresses found from {target}, of the {} it told",
            told.len()
        );
    }

    fn start_address_fetches(&mut self) {
        while !self.is_network_off && self.address_fetches.running_count < MAX_FETCHES_AT_ONCE {
            let Some(target) = self.address_fetches.waiting.pop_front() else {
                return;
            };
            let transport = match self.network.transport {
                TransportPolicy::V1Only => TransportChoice::V1Plaintext,
                TransportPolicy::V2Preferred => TransportChoice::V2Encrypted,
            };
            if self.ask_for_addresses(target.clone(), transport).is_err() {
                // The system has no thread to give now: the host is asked at a later round.
                self.address_fetches.waiting.push_front(target);
                return;
            }
        }
    }

    /// Asks `target` for the addresses it knows, now, in `transport` first.
    ///
    /// # Errors
    ///
    /// The system has no thread for it.
    pub(super) fn ask_for_addresses(
        &mut self,
        target: NodeToDial,
        transport: TransportChoice,
    ) -> io::Result<()> {
        let errand = self.begin_errand(Errand::AddressFetch, &target);
        let peer = errand.peer;
        let context = FetchContext {
            target,
            transport,
            errand,
            needed: self.blocks_needed(),
            options: self.options,
            network: self.network,
            // The operator named each of the hosts asked by their address: the others are known by name alone.
            ways: self.ways_out_by(&self.dialer.for_a_named_peer()),
            served: self.served.clone(),
            local_nonces: self.local_nonces.clone(),
            outcomes: self.address_fetches.outcomes_sender.clone(),
        };
        let started = self
            .threads
            .start(ConnectionThread::AddressFetch, move || run_fetch(context));
        if started.is_err() {
            self.end_errand(peer);
            return started;
        }
        self.address_fetches.running_count = self.address_fetches.running_count.saturating_add(1);
        Ok(())
    }
}

fn run_fetch(context: FetchContext) {
    let told = fetch(&context);
    let outcome = FetchOutcome {
        target: context.target,
        told,
    };
    // The pool may be gone already: then nobody needs the addresses.
    context.outcomes.send((context.errand.peer, outcome)).ok();
}

/// The addresses the host tells, asked in v2 first when the node speaks it, and again in v1 when
/// the host closed on our key without a byte, as for any outbound connection.
fn fetch(context: &FetchContext) -> Result<Vec<GossipedAddress>, ConnectionError> {
    let told = match fetch_in(context, context.transport) {
        Err(failure) if failure.may_retry_in_v1 => fetch_in(context, TransportChoice::V1Plaintext),
        outcome => outcome,
    };
    told.map_err(|failure| failure.error)
}

/// One attempt, in the transport `choice`.
fn fetch_in(
    context: &FetchContext,
    choice: TransportChoice,
) -> Result<Vec<GossipedAddress>, AttemptFailure> {
    let failed_link = |error| AttemptFailure {
        error: ConnectionError::Connect(error),
        may_retry_in_v1: false,
        reach: AddressReach::NotReached,
    };
    let mut link = open_fetch_link(context, choice).map_err(failed_link)?;
    let settings = HandshakeSettings {
        start_height: context.options.start_height,
        timeout: context.options.handshake_timeout,
        offer: offer_of(&context.served, context.network, PeerPermissions::NONE),
        address_relay: AddressRelayRole::Participates,
        local_nonces: &context.local_nonces,
        peer_services: ServiceFlags::NONE,
    };
    let handshake = complete_outbound_handshake_reporting(
        &mut link,
        &settings,
        OurFeatures::default(),
        context.needed,
    );
    let has_received_nothing = link.has_received_nothing();
    let told = match handshake {
        Ok(handshake) => {
            context.errand.note_their_version(&handshake.their_version);
            read_addresses(&mut link).map_err(failed_link)
        }
        Err(failure) => Err(AttemptFailure {
            error: ConnectionError::Handshake(failure.error),
            may_retry_in_v1: choice == TransportChoice::V2Encrypted && has_received_nothing,
            reach: AddressReach::of_outbound(failure.their_version),
        }),
    };
    close_quietly(link);
    told
}

fn open_fetch_link(context: &FetchContext, choice: TransportChoice) -> Result<PeerLink, PeerError> {
    let target = &context.target;
    let start = context.options.link_start(choice);
    crate::log_debug!(
        LogCategory::Net,
        "trying connection ({}) to {target}",
        Errand::AddressFetch.name()
    );
    let mut link = match &target.host {
        NodeHost::Endpoint(endpoint) => context.ways.link_to(*endpoint, &start)?,
        NodeHost::Name(name) => {
            PeerLink::dial_name(&context.ways.dialer, name, target.port, &start)?
        }
    };
    context.errand.watch(&mut link);
    Ok(link)
}

/// The addresses told after the handshake, which asked for them.
fn read_addresses(link: &mut PeerLink) -> Result<Vec<GossipedAddress>, PeerError> {
    let deadline = Instant::now() + ANSWER_PATIENCE;
    let mut told = link.take_gossiped_addresses();
    while told.len() < ENOUGH_ADDRESSES {
        match link.wait_before(deadline) {
            Ok(LinkWake::DeadlinePassed) => break,
            Ok(LinkWake::Message(_) | LinkWake::AddressesGossiped) => {
                told.extend(link.take_gossiped_addresses());
            }
            Err(_closed) if !told.is_empty() => break,
            Err(error) => return Err(error),
        }
    }
    Ok(told)
}

#[cfg(test)]
#[path = "address_fetches_tests.rs"]
mod tests;
