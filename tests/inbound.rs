//! Inbound connections: the node listens on 127.0.0.1 only, as the machine's rule asks, answers a
//! peer's handshake as the responder does, in v2 (BIP324) with v1 detected, refuses a connection to
//! itself, retries in v1 a v2 attempt a v1-only peer closes, evicts an inbound peer, and answers
//! `getaddr` from its book.

mod support;

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050::address::{
    AddressEncoding, AddressMessage, GossipedAddress, MAX_ADDRESSES_PER_MESSAGE, NetworkAddress,
};
use bitcoin2050::address_book::AddressBook;
use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::clock::Instant;
use bitcoin2050::connection_limits::ConnectionLimits;
use bitcoin2050::handshake::{
    AddressRelayRole, HandshakeError, HandshakeOffer, HandshakeSettings, LocalNonces,
    NODE_SERVICES, REQUIRED_PEER_SERVICES, complete_handshake, complete_inbound_handshake,
};
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050::peer::{PeerError, PeerLink, PeerMessage, SocketOperation, TransportChoice};
use bitcoin2050::peer_pool::{
    CandidateOrder, ConnectionError, ConnectionKind, NetworkSettings, PeerId, PeerPool,
    PoolOptions, TransportPolicy,
};
use bitcoin2050::served_chain::ServedChain;
use bitcoin2050::siphash::SipHashKey;
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::tx_relay::TransactionRelayMode;
use bitcoin2050::user_agent::OwnUserAgent;
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, ServiceFlags};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{TransportError, TransportKind};
use bitcoin2050_p2p::v2_transport::SessionId;
use support::TestDirectory;
use support::local_ports::unused_local_port;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long one handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// The slots for 32 connections: 21 inbound, the fewest at which the node evicts one plain inbound
/// peer (4 + 8 + 4 + 4 protected by their characteristics, then none by ratio).
const MAX_CONNECTIONS_FOR_21_INBOUND: u32 = 32;
/// The slots for 11 connections: every one outbound, none inbound.
const MAX_CONNECTIONS_WITHOUT_INBOUND: u32 = 11;

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn pool_options() -> PoolOptions {
    PoolOptions {
        chain: ChainName::Regtest,
        outbound_peers: NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: HANDSHAKE_TIMEOUT,
        start_height: 0,
    }
}

/// The slots for `max_connections`, speaking `transport`.
fn network(max_connections: u32, transport: TransportPolicy) -> NetworkSettings {
    NetworkSettings {
        limits: ConnectionLimits::from_max_connections(max_connections).0,
        transport,
        ..NetworkSettings::default()
    }
}

/// A pool whose storage is empty but present, so that it offers the services, with `book`,
/// listening on `bind`.
fn listening_pool(
    directory: &TestDirectory,
    book: AddressBook,
    settings: NetworkSettings,
    bind: SocketAddr,
) -> (PeerPool, SocketAddr) {
    let storage = NodeStorage::open(&directory.path.join("blocks"), NetworkMagic::REGTEST).unwrap();
    let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
    let mut pool = PeerPool::new(pool_options(), book, CandidateOrder::OperatorFirst);
    pool.configure_network(settings);
    pool.serve_from(served);
    let bound = pool.listen(&[bind]).unwrap();
    (pool, bound[0])
}

/// As [`listening_pool`], but the pool chooses its peers from the book as the address manager does
/// (`CandidateOrder::Random`): its connections are automatic ones.
fn listening_self_choosing_pool(
    directory: &TestDirectory,
    book: AddressBook,
    settings: NetworkSettings,
) -> PeerPool {
    let storage = NodeStorage::open(&directory.path.join("blocks"), NetworkMagic::REGTEST).unwrap();
    let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
    let mut pool = PeerPool::new(pool_options(), book, CandidateOrder::Random);
    pool.configure_network(settings);
    pool.serve_from(served);
    pool.listen(&[loopback(0)]).unwrap();
    pool
}

/// Takes the pool's events until `is_done` holds; `false` past [`WITHIN`].
fn pump_until(pool: &mut PeerPool, is_done: impl Fn(&PeerPool) -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < WITHIN {
        if is_done(pool) {
            return true;
        }
        pool.next_event(Instant::now() + Duration::from_millis(100));
    }
    is_done(pool)
}

/// What a test peer saw of its connection to the node.
#[derive(Debug)]
struct ClientRecord {
    transport: Result<TransportKind, HandshakeError>,
    session_id: Option<SessionId>,
    addresses: Vec<GossipedAddress>,
    closed_by_node: bool,
}

/// A test peer that connects to `node` in `choice`'s transport, completes the handshake the node
/// runs as an outbound peer, asks for addresses when `asks_addresses`, then reads until the node
/// closes or `stop` is raised.
fn spawn_client(
    node: SocketAddr,
    choice: TransportChoice,
    asks_addresses: bool,
    stop: Arc<AtomicBool>,
) -> JoinHandle<ClientRecord> {
    thread::spawn(move || {
        let mut link =
            PeerLink::connect_with(node, Network::Regtest, Duration::from_secs(5), choice).unwrap();
        let handshake = match complete_handshake(&mut link, 0, HANDSHAKE_TIMEOUT) {
            Ok(handshake) => handshake,
            Err(error) => {
                return ClientRecord {
                    transport: Err(error),
                    session_id: None,
                    addresses: Vec::new(),
                    closed_by_node: true,
                };
            }
        };
        if asks_addresses {
            link.send_getaddr().unwrap();
        }
        let (addresses, closed_by_node) = read_until_stopped(&mut link, &stop);
        ClientRecord {
            transport: Ok(handshake.transport),
            session_id: handshake.session_id,
            addresses,
            closed_by_node,
        }
    })
}

/// Reads `link` until `stop` is raised or the node closes; the addresses gossiped, and whether the
/// node closed.
fn read_until_stopped(link: &mut PeerLink, stop: &AtomicBool) -> (Vec<GossipedAddress>, bool) {
    let mut addresses = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let read = link.receive_before(Instant::now() + Duration::from_millis(50));
        addresses.extend(link.take_gossiped_addresses());
        if read.is_err() {
            return (addresses, true);
        }
    }
    (addresses, false)
}

fn finish(stop: &AtomicBool, clients: Vec<JoinHandle<ClientRecord>>) -> Vec<ClientRecord> {
    stop.store(true, Ordering::Relaxed);
    clients
        .into_iter()
        .map(|client| client.join().unwrap())
        .collect()
}

#[test]
fn passing_an_inbound_peer_completes_a_v2_handshake_and_shares_the_session_id() {
    let directory = TestDirectory::new("inbound-v2");
    let settings = network(200, TransportPolicy::V2Preferred);
    let (mut pool, node) = listening_pool(&directory, AddressBook::new(), settings, loopback(0));
    let stop = Arc::new(AtomicBool::new(false));
    let client = spawn_client(node, TransportChoice::V2Encrypted, false, Arc::clone(&stop));

    assert!(pump_until(&mut pool, |pool| pool.inbound_peers().len() == 1));
    let summary = pool.peer_summaries().remove(0);
    let record = finish(&stop, vec![client]).remove(0);

    assert_eq!(record.transport, Ok(TransportKind::V2Encrypted));
    assert_eq!(summary.kind, ConnectionKind::Inbound);
    assert_eq!(summary.handshake.transport, TransportKind::V2Encrypted);
    assert!(record.session_id.is_some());
    assert_eq!(summary.handshake.session_id, record.session_id);
    assert_eq!(pool.inbound_counts().accepted, 1);
    assert_eq!(pool.inbound_counts().evicted, 0);
    assert!(
        pool.connected_outbound_peers().is_empty(),
        "an inbound peer is no download peer"
    );
}

/// A client that completes the handshake, then sends an `addr` of more addresses than the node
/// accepts, a misbehaviour, and reads until the node closes the connection.
fn spawn_misbehaving_client(node: SocketAddr) -> JoinHandle<ClientRecord> {
    thread::spawn(move || {
        let mut link = PeerLink::connect_with(
            node,
            Network::Regtest,
            Duration::from_secs(5),
            TransportChoice::V1Plaintext,
        )
        .unwrap();
        let handshake = complete_handshake(&mut link, 0, HANDSHAKE_TIMEOUT).unwrap();
        // The whole list, not its count alone: nodes read it whole before they leave the peer that sent too long a one.
        let one_address = GossipedAddress {
            time_seconds: 1_766_000_000,
            services: ServiceFlags::NETWORK,
            address: NetworkAddress::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
            port: 8_333,
        };
        let one_encoded = AddressMessage::new(AddressEncoding::Addr, vec![one_address])
            .unwrap()
            .encode();
        let mut payload = vec![0xfd];
        let count = u16::try_from(MAX_ADDRESSES_PER_MESSAGE + 1).unwrap();
        payload.extend_from_slice(&count.to_le_bytes());
        for _ in 0..=MAX_ADDRESSES_PER_MESSAGE {
            // Each entry past the count: the single address encoded, without its own count byte.
            payload.extend_from_slice(&one_encoded[1..]);
        }
        let oversized = MessageFrame {
            command: CommandName::from_text("addr").unwrap(),
            payload,
        };
        link.send(&NetworkMessage::Unknown(oversized)).unwrap();
        let closed_by_node = read_until_closed(&mut link);
        ClientRecord {
            transport: Ok(handshake.transport),
            session_id: handshake.session_id,
            addresses: Vec::new(),
            closed_by_node,
        }
    })
}

/// Reads until the node closes the connection, at most [`WITHIN`]: whether it did.
fn read_until_closed(link: &mut PeerLink) -> bool {
    let deadline = Instant::now() + WITHIN;
    while Instant::now() < deadline {
        if link.receive_before(deadline).is_err() {
            return true;
        }
    }
    false
}

/// A misbehaving peer is disconnected alone, its address discouraged, and a peer sharing its IP
/// stays.
#[test]
fn neutral_a_peer_sharing_a_misbehaving_peers_ip_stays_connected() {
    let directory = TestDirectory::new("inbound-same-ip");
    let settings = network(200, TransportPolicy::V1Only);
    let (mut pool, node) = listening_pool(&directory, AddressBook::new(), settings, loopback(0));
    let stop = Arc::new(AtomicBool::new(false));
    let honest = spawn_client(node, TransportChoice::V1Plaintext, false, Arc::clone(&stop));
    assert!(pump_until(&mut pool, |pool| pool.inbound_peers().len() == 1));
    let misbehaving = spawn_misbehaving_client(node);

    let is_dropped = pump_until(&mut pool, |pool| !pool.dropped_peers().is_empty());
    let settled = pump_until(&mut pool, |pool| pool.inbound_peers().len() == 1);
    let records = finish(&stop, vec![honest, misbehaving]);

    assert!(is_dropped);
    assert!(settled);
    assert_eq!(pool.dropped_peers().len(), 1);
    assert!(
        !records[0].closed_by_node,
        "the honest peer of the same IP stays"
    );
    assert!(records[1].closed_by_node);
}

/// TCP urgent data on an established connection is no error and no byte of the stream.
#[test]
fn neutral_urgent_data_on_an_established_connection_is_no_error() {
    let listener = TcpListener::bind(loopback(0)).unwrap();
    let address = listener.local_addr().unwrap();
    let sender = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        socket2::SockRef::from(&stream)
            .send_out_of_band(b"U")
            .unwrap();
        let mut transport = bitcoin2050_p2p::transport::Transport::new_v1(Network::Regtest);
        transport
            .queue_message(&NetworkMessage::SendHeaders.to_frame())
            .unwrap();
        std::io::Write::write_all(&mut stream, &transport.take_bytes_to_send()).unwrap();
        stream
    });
    let mut link = PeerLink::connect(address, Network::Regtest, Duration::from_secs(5)).unwrap();

    let received = link.receive_before(Instant::now() + Duration::from_secs(10));
    let _sender_stream = sender.join().unwrap();

    assert_eq!(
        received,
        Ok(Some(PeerMessage::Decoded(NetworkMessage::SendHeaders)))
    );
}

/// A v1 peer is answered in v1 by the same responder, as BIP324 prescribes.
#[test]
fn inverse_a_v1_peer_is_answered_in_v1_by_the_v2_responder() {
    let directory = TestDirectory::new("inbound-v1");
    let settings = network(200, TransportPolicy::V2Preferred);
    let (mut pool, node) = listening_pool(&directory, AddressBook::new(), settings, loopback(0));
    let stop = Arc::new(AtomicBool::new(false));
    let client = spawn_client(node, TransportChoice::V1Plaintext, false, Arc::clone(&stop));

    assert!(pump_until(&mut pool, |pool| pool.inbound_peers().len() == 1));
    let summary = pool.peer_summaries().remove(0);
    let record = finish(&stop, vec![client]).remove(0);

    assert_eq!(record.transport, Ok(TransportKind::V1Plaintext));
    assert_eq!(summary.handshake.transport, TransportKind::V1Plaintext);
    assert_eq!(summary.handshake.session_id, None);
}

#[test]
fn breaking_the_node_dialling_itself_is_refused_as_a_connection_to_itself() {
    let directory = TestDirectory::new("inbound-self");
    let own_address = loopback(unused_local_port());
    let mut book = AddressBook::new();
    book.add_operator_address(own_address);
    let settings = network(200, TransportPolicy::V1Only);
    let (mut pool, _) = listening_pool(&directory, book, settings, own_address);
    pool.fill_connections();

    let is_refused_as_self = |watched: &PeerPool| {
        watched.dropped_peers().iter().any(|dropped| {
            dropped.cause
                == DropCause::Connection(ConnectionError::Handshake(
                    HandshakeError::ConnectedToSelf,
                ))
        })
    };
    assert!(pump_until(&mut pool, is_refused_as_self));
    assert_eq!(pool.connected_outbound_peers(), Vec::<PeerId>::new());
    assert_eq!(pool.inbound_peers(), Vec::<PeerId>::new());
}

/// A peer that speaks v1 only, the way an old the node does: each connection is answered in v1; one
/// that opens with anything but a v1 `version` of our network is closed without a byte sent.
fn spawn_v1_only_peer(
    attempts: usize,
    stop: Arc<AtomicBool>,
) -> (SocketAddr, JoinHandle<Vec<Result<(), HandshakeError>>>) {
    let listener = TcpListener::bind(loopback(0)).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let local_nonces = LocalNonces::new();
        let mut outcomes = Vec::new();
        let mut kept_links = Vec::new();
        for _ in 0..attempts {
            let (stream, peer_address) = listener.accept().unwrap();
            let mut link = PeerLink::accept(
                stream,
                peer_address,
                Network::Regtest,
                TransportChoice::V1Plaintext,
            )
            .unwrap();
            let settings = HandshakeSettings {
                start_height: 0,
                timeout: HANDSHAKE_TIMEOUT,
                offer: HandshakeOffer {
                    services: NODE_SERVICES,
                    transaction_relay: TransactionRelayMode::Disabled,
                    user_agent: OwnUserAgent::default(),
                },
                address_relay: AddressRelayRole::Participates,
                local_nonces: &local_nonces,
                peer_services: ServiceFlags::NONE,
            };
            let outcome = complete_inbound_handshake(&mut link, &settings).map(|_| ());
            if outcome.is_ok() {
                kept_links.push(link);
            }
            outcomes.push(outcome);
        }
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(20));
        }
        outcomes
    });
    (address, handle)
}

/// A v2 attempt the peer closes before sending a byte is opened again at once in v1.
#[test]
fn passing_a_v2_attempt_closed_by_a_v1_only_peer_is_retried_in_v1() {
    let directory = TestDirectory::new("outbound-v1-fallback");
    let stop = Arc::new(AtomicBool::new(false));
    let (v1_peer, v1_peer_thread) = spawn_v1_only_peer(2, Arc::clone(&stop));
    let mut book = AddressBook::new();
    book.add_operator_address(v1_peer);
    let settings = network(200, TransportPolicy::V2Preferred);
    let (mut pool, _) = listening_pool(&directory, book, settings, loopback(0));
    pool.fill_connections();

    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));
    let summary = pool.peer_summaries().remove(0);
    stop.store(true, Ordering::Relaxed);
    let outcomes = v1_peer_thread.join().unwrap();

    assert_eq!(summary.kind, ConnectionKind::Manual);
    assert_eq!(summary.handshake.transport, TransportKind::V1Plaintext);
    assert!(summary.handshake.retried_in_v1);
    assert!(matches!(
        outcomes[0],
        Err(HandshakeError::Peer(PeerError::Transport(
            TransportError::WrongNetworkMagic { .. }
        )))
    ));
    assert_eq!(outcomes[1], Ok(()));
    assert!(pool.dropped_peers().is_empty(), "the retry is no drop");
}

/// Whether a peer's counts hold only its messages: in v1, with no handshake of its own, the bytes
/// of each message type make every byte counted, each way.
fn counts_only_messages(pool: &PeerPool) -> bool {
    let Some(summary) = pool.peer_summaries().into_iter().next() else {
        return false;
    };
    let traffic = summary.traffic;
    let sent_in_messages: u64 = traffic.by_message_type.sent.values().sum();
    let received_in_messages: u64 = traffic.by_message_type.received.values().sum();
    traffic.sent_bytes > 0
        && traffic.sent_bytes == sent_in_messages
        && traffic.received_bytes == received_in_messages
}

/// A v2 attempt retried in v1 counts its bytes from zero.
#[test]
fn derived_a_retry_in_v1_counts_its_bytes_from_zero() {
    let directory = TestDirectory::new("outbound-v1-fallback-counts");
    let stop = Arc::new(AtomicBool::new(false));
    let (v1_peer, v1_peer_thread) = spawn_v1_only_peer(2, Arc::clone(&stop));
    let mut book = AddressBook::new();
    book.add_operator_address(v1_peer);
    let settings = network(200, TransportPolicy::V2Preferred);
    let (mut pool, _) = listening_pool(&directory, book, settings, loopback(0));
    pool.fill_connections();

    let is_connected = pump_until(&mut pool, |pool| pool.connected_outbound_peers().len() == 1);
    let counts_messages_only = pump_until(&mut pool, counts_only_messages);
    let peer_sent_bytes = pool.peer_summaries().remove(0).traffic.sent_bytes;
    let node_sent_bytes = pool.traffic_totals().sent_bytes;
    stop.store(true, Ordering::Relaxed);
    v1_peer_thread.join().unwrap();

    assert!(is_connected);
    assert!(counts_messages_only);
    assert!(
        node_sent_bytes > peer_sent_bytes,
        "the v2 attempt's bytes stay in the totals"
    );
}

/// A v1-only peer, as [`spawn_v1_only_peer`], that reports the services the node's `version`
/// offered on each attempt it completed.
fn spawn_v1_peer_reporting_services(
    attempts: usize,
    stop: Arc<AtomicBool>,
) -> (SocketAddr, JoinHandle<Vec<ServiceFlags>>) {
    let listener = TcpListener::bind(loopback(0)).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let local_nonces = LocalNonces::new();
        let mut offered_services = Vec::new();
        let mut kept_links = Vec::new();
        for _ in 0..attempts {
            let (stream, peer_address) = listener.accept().unwrap();
            let mut link = PeerLink::accept(
                stream,
                peer_address,
                Network::Regtest,
                TransportChoice::V1Plaintext,
            )
            .unwrap();
            let settings = HandshakeSettings {
                start_height: 0,
                timeout: HANDSHAKE_TIMEOUT,
                offer: HandshakeOffer {
                    services: NODE_SERVICES,
                    transaction_relay: TransactionRelayMode::Disabled,
                    user_agent: OwnUserAgent::default(),
                },
                address_relay: AddressRelayRole::Participates,
                local_nonces: &local_nonces,
                peer_services: ServiceFlags::NONE,
            };
            if let Ok(handshake) = complete_inbound_handshake(&mut link, &settings) {
                offered_services.push(handshake.their_version.services);
                kept_links.push(link);
            }
        }
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(20));
        }
        offered_services
    });
    (address, handle)
}

/// The node signals `NODE_P2P_V2` in every `version` it sends once v2 transport is on, a connection
/// in v1 included: the flag is one of its local services, and each peer gets those.
#[test]
fn derived_a_v1_connection_of_a_v2_node_still_offers_p2p_v2() {
    let directory = TestDirectory::new("outbound-v1-offers-v2");
    let stop = Arc::new(AtomicBool::new(false));
    let (v1_peer, v1_peer_thread) = spawn_v1_peer_reporting_services(1, Arc::clone(&stop));
    let mut book = AddressBook::new();
    book.add_operator_address(v1_peer);
    let settings = network(200, TransportPolicy::V2Preferred);
    let mut pool = listening_self_choosing_pool(&directory, book, settings);
    pool.fill_connections();

    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));
    let summary = pool.peer_summaries().remove(0);
    stop.store(true, Ordering::Relaxed);
    let offered_services = v1_peer_thread.join().unwrap();

    assert_eq!(summary.kind, ConnectionKind::OutboundFullRelay);
    assert_eq!(
        summary.handshake.transport,
        TransportKind::V1Plaintext,
        "an address the book knows without NODE_P2P_V2 is dialled in v1"
    );
    assert_eq!(offered_services.len(), 1);
    assert!(offered_services[0].contains(ServiceFlags::P2P_V2));
    assert_eq!(pool.local_services(), offered_services[0]);
}

/// A node with v2 off never offers `NODE_P2P_V2`.
#[test]
fn neutral_a_v1_only_node_never_offers_p2p_v2() {
    let directory = TestDirectory::new("outbound-v1-only-offers");
    let stop = Arc::new(AtomicBool::new(false));
    let (v1_peer, v1_peer_thread) = spawn_v1_peer_reporting_services(1, Arc::clone(&stop));
    let mut book = AddressBook::new();
    book.add_operator_address(v1_peer);
    let settings = network(200, TransportPolicy::V1Only);
    let (mut pool, _) = listening_pool(&directory, book, settings, loopback(0));
    pool.fill_connections();

    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));
    stop.store(true, Ordering::Relaxed);
    let offered_services = v1_peer_thread.join().unwrap();

    assert_eq!(offered_services.len(), 1);
    assert!(!offered_services[0].contains(ServiceFlags::P2P_V2));
    assert_eq!(pool.local_services(), offered_services[0]);
}

/// With every inbound slot taken (21 of 32 connections), a newcomer makes the eviction pick one
/// inbound peer to disconnect; the newcomer then takes its slot.
#[test]
fn derived_with_every_inbound_slot_taken_one_inbound_peer_is_evicted_for_a_newcomer() {
    let directory = TestDirectory::new("inbound-eviction");
    let settings = network(MAX_CONNECTIONS_FOR_21_INBOUND, TransportPolicy::V1Only);
    assert_eq!(settings.limits.inbound(), 21);
    let (mut pool, node) = listening_pool(&directory, AddressBook::new(), settings, loopback(0));
    let stop = Arc::new(AtomicBool::new(false));
    let mut clients = Vec::new();
    for _ in 0..21 {
        clients.push(spawn_client(
            node,
            TransportChoice::V1Plaintext,
            false,
            Arc::clone(&stop),
        ));
    }
    assert!(pump_until(&mut pool, |pool| pool.inbound_peers().len() == 21));
    assert_eq!(
        pool.inbound_counts().evicted,
        0,
        "no eviction below the limit"
    );

    clients.push(spawn_client(
        node,
        TransportChoice::V1Plaintext,
        false,
        Arc::clone(&stop),
    ));
    let has_made_room = |watched: &PeerPool| {
        watched.inbound_counts().evicted == 1 && watched.inbound_peers().len() == 21
    };
    assert!(pump_until(&mut pool, has_made_room));
    let newcomer_connected = pool
        .inbound_peers()
        .contains(&pool.peer_summaries()[20].peer);
    thread::sleep(Duration::from_millis(500));
    let records = finish(&stop, clients);

    let closed: Vec<usize> = (0..records.len())
        .filter(|index| records[*index].closed_by_node)
        .collect();
    assert_eq!(closed.len(), 1, "one inbound peer evicted: {closed:?}");
    assert!(closed[0] < 21, "the newcomer is never the one evicted");
    assert!(newcomer_connected);
    assert_eq!(
        pool.dropped_peers().last().unwrap().cause,
        DropCause::Evicted
    );
}

/// No inbound slot at all (11 connections are all outbound) and nobody to evict: the connection is
/// closed before any handshake.
#[test]
fn breaking_without_an_inbound_slot_a_connection_is_refused() {
    let directory = TestDirectory::new("inbound-refused");
    let settings = network(MAX_CONNECTIONS_WITHOUT_INBOUND, TransportPolicy::V1Only);
    assert_eq!(settings.limits.inbound(), 0);
    let (mut pool, node) = listening_pool(&directory, AddressBook::new(), settings, loopback(0));
    let stop = Arc::new(AtomicBool::new(false));
    let client = spawn_client(node, TransportChoice::V1Plaintext, false, Arc::clone(&stop));

    assert!(pump_until(&mut pool, |pool| pool.inbound_counts().refused == 1));
    let record = finish(&stop, vec![client]).remove(0);

    // The node closes the socket at once: the peer reads its end, or a reset when the node dropped
    // its unread `version`.
    assert!(
        matches!(
            record.transport,
            Err(HandshakeError::Peer(
                PeerError::PeerClosed
                    | PeerError::Socket {
                        operation: SocketOperation::Read | SocketOperation::Write,
                        ..
                    }
            ))
        ),
        "{:?}",
        record.transport
    );
    assert_eq!(pool.inbound_peers(), Vec::<PeerId>::new());
    assert_eq!(pool.inbound_counts().accepted, 0);
}

/// A key under which the ten addresses of [`book_with_ten_addresses`], of one group, told by one
/// source, draw ten places of the sixty-four of their bucket.
const TEN_PLACES_KEY: SipHashKey = SipHashKey {
    first_half: 1,
    second_half: 2,
};

/// Ten routable addresses of regtest's port, seen now, offering every block.
fn book_with_ten_addresses() -> Vec<GossipedAddress> {
    let now_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    (1..=10)
        .map(|last_octet| GossipedAddress {
            time_seconds: u32::try_from(now_seconds).unwrap(),
            services: REQUIRED_PEER_SERVICES,
            address: NetworkAddress::Ipv4(Ipv4Addr::new(8, 8, 8, last_octet)),
            port: ChainName::Regtest.default_port(),
        })
        .collect()
}

/// An inbound peer's `getaddr` is answered from the book, at most 23 % of it.
#[test]
fn passing_an_inbound_getaddr_is_answered_from_the_book() {
    let directory = TestDirectory::new("inbound-getaddr");
    // Under this key, each of the ten addresses has a place of its own.
    let book = AddressBook::with_default_port(ChainName::Regtest.default_port())
        .with_place_key(TEN_PLACES_KEY);
    let settings = network(200, TransportPolicy::V2Preferred);
    let (mut pool, node) = listening_pool(&directory, book, settings, loopback(0));
    let known = book_with_ten_addresses();
    for address in &known {
        pool.remember_gossiped_address(address);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let client = spawn_client(node, TransportChoice::V2Encrypted, true, Arc::clone(&stop));

    assert!(pump_until(&mut pool, |pool| pool.inbound_peers().len() == 1));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        pool.next_event(Instant::now() + Duration::from_millis(100));
    }
    let record = finish(&stop, vec![client]).remove(0);

    assert_eq!(
        record.addresses.len(),
        2,
        "23 % of 10: {:?}",
        record.addresses
    );
    for address in &record.addresses {
        assert!(known.contains(address), "{address:?} is not the book's");
    }
}

/// An inbound peer that offers no service is served and announced to, but takes no outbound place
/// and is never asked for blocks.
#[test]
fn neutral_an_inbound_peer_without_services_is_no_block_source() {
    let directory = TestDirectory::new("inbound-no-services");
    let settings = network(200, TransportPolicy::V1Only);
    let (mut pool, node) = listening_pool(&directory, AddressBook::new(), settings, loopback(0));
    let stop = Arc::new(AtomicBool::new(false));
    let client = spawn_client(node, TransportChoice::V1Plaintext, false, Arc::clone(&stop));

    assert!(pump_until(&mut pool, |watched| watched
        .inbound_peers()
        .len()
        == 1));
    let inbound = pool.inbound_peers();
    let announced = pool.all_connected_peers();
    let block_sources = pool.block_source_peers();
    let downloads = pool.connected_outbound_peers();
    finish(&stop, vec![client]);

    assert_eq!(announced, inbound);
    assert_eq!(block_sources, Vec::<PeerId>::new());
    assert_eq!(downloads, Vec::<PeerId>::new());
}
