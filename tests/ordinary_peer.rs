//! The node as an ordinary peer, over the wire.

mod support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050::address::{GossipedAddress, NetworkAddress};
use bitcoin2050::address_book::AddressBook;
use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::clock::Instant;
use bitcoin2050::connection_limits::ConnectionLimits;
use bitcoin2050::handshake::{
    HandshakeError, NODE_PROTOCOL_VERSION, NODE_SERVICES, REQUIRED_PEER_SERVICES,
    node_version_message_offering,
};
use bitcoin2050::local_address::{AddressAdvertisement, LocalAddressPolicy, LocalDiscovery};
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050::negotiation::{
    FeaturePayloadError, FeatureRefusal, NegotiationMessage, encode_feature_payload,
};
use bitcoin2050::peer::{PeerError, PeerLink, PeerMessage, TransportChoice};
use bitcoin2050::peer_pool::{
    CandidateOrder, ConnectionError, Discouragement, FEELER_INTERVAL, FEELER_SLEEP_WINDOW,
    FeelerCounts, InitialDownloadState, NetworkSettings, PeerPool, PoolOptions, TransportPolicy,
};
use bitcoin2050::port_mapping::{Routers, Surroundings};
use bitcoin2050::served_chain::ServedChain;
use bitcoin2050::storage::NodeStorage;
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{
    MessageFrame, NetworkMessage, PeerAddress, PingNonce, RelayField, VersionMessage,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::BlockHeader;
use support::TestDirectory;
use support::scripted_router::{ScriptedRouter, opened_by_pcp};

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);

fn pool_options() -> PoolOptions {
    PoolOptions {
        chain: ChainName::Regtest,
        outbound_peers: NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(30),
        start_height: 0,
    }
}

/// A pool listening on 127.0.0.1, its storage empty but present so that it offers the services, in
/// v1 so that the raw test peer reads it in plain text.
fn listening_pool(directory: &TestDirectory) -> (PeerPool, SocketAddr) {
    listening_pool_with(directory, LocalAddressPolicy::default())
}

/// [`listening_pool`], learning and giving its own address as `policy` says.
fn listening_pool_with(
    directory: &TestDirectory,
    policy: LocalAddressPolicy,
) -> (PeerPool, SocketAddr) {
    let storage = NodeStorage::open(&directory.path.join("blocks"), NetworkMagic::REGTEST).unwrap();
    let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
    let mut pool = PeerPool::new(
        pool_options(),
        AddressBook::new(),
        CandidateOrder::OperatorFirst,
    );
    pool.configure_network(NetworkSettings {
        limits: ConnectionLimits::from_max_connections(200).0,
        transport: TransportPolicy::V1Only,
        ..NetworkSettings::default()
    });
    pool.serve_from(served);
    pool.configure_local_addresses(policy);
    let bound = pool
        .listen(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))])
        .unwrap();
    (pool, bound[0])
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

/// A raw peer connected to `node`, which has sent its `version` and read the node's.
struct RawPeer {
    link: PeerLink,
    node_version: VersionMessage,
}

impl RawPeer {
    /// Connects, sends a `version` of a full node, lets the pool admit the connection, then reads
    /// until the node's `version`.
    fn connect(pool: &mut PeerPool, node: SocketAddr) -> RawPeer {
        RawPeer::connect_after_saying(pool, node, &[])
    }

    /// The same, `said_first` sent before the `version`.
    fn connect_after_saying(
        pool: &mut PeerPool,
        node: SocketAddr,
        said_first: &[NetworkMessage],
    ) -> RawPeer {
        let mut link = PeerLink::connect_with(
            node,
            Network::Regtest,
            Duration::from_secs(5),
            TransportChoice::V1Plaintext,
        )
        .unwrap();
        for message in said_first {
            link.send(message).unwrap();
        }
        let version = node_version_message_offering(node, 0, REQUIRED_PEER_SERVICES).unwrap();
        link.send(&NetworkMessage::Version(version)).unwrap();
        let admitted_before = pool.inbound_counts().accepted;
        assert!(pump_until(pool, |pool| pool.inbound_counts().accepted
            > admitted_before));
        let deadline = Instant::now() + WITHIN;
        let node_version = loop {
            let received = link.receive_before(deadline).unwrap();
            if let Some(PeerMessage::Decoded(NetworkMessage::Version(node_version))) = received {
                break node_version;
            }
            assert!(Instant::now() < deadline, "the node's version came in time");
        };
        RawPeer { link, node_version }
    }

    fn send(&mut self, message: &NetworkMessage) {
        self.link.send(message).unwrap();
    }

    /// Sends `ping` and reads until its `pong`: every message sent before it was taken without
    /// closing the connection. `false` when the node closed it first.
    fn is_still_answered(&mut self) -> bool {
        let nonce = PingNonce(0x2050);
        if self.link.send(&NetworkMessage::Ping(nonce)).is_err() {
            return false;
        }
        let deadline = Instant::now() + WITHIN;
        while Instant::now() < deadline {
            match self.link.receive_before(deadline) {
                Ok(Some(PeerMessage::Decoded(NetworkMessage::Pong(answered)))) => {
                    return answered == nonce;
                }
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        false
    }
}

fn unknown_message(command_text: &str, payload: Vec<u8>) -> NetworkMessage {
    NetworkMessage::Unknown(MessageFrame {
        command: CommandName::from_text(command_text).unwrap(),
        payload,
    })
}

fn feature(identifier: &[u8]) -> NetworkMessage {
    unknown_message("feature", encode_feature_payload(identifier, &[1, 2]))
}

/// A peer connected and done with its handshake, `before_verack` sent between its `version` and its
/// `verack`.
fn connected_peer(
    pool: &mut PeerPool,
    node: SocketAddr,
    before_verack: &[NetworkMessage],
) -> RawPeer {
    let mut peer = RawPeer::connect(pool, node);
    for message in before_verack {
        peer.send(message);
    }
    peer.send(&NetworkMessage::Verack);
    assert!(pump_until(pool, |pool| pool.inbound_peers().len() == 1));
    peer
}

/// The one peer the pool left, once it left it.
fn the_dropped_peer(pool: &mut PeerPool) -> (DropCause, Discouragement) {
    assert!(pump_until(pool, |pool| !pool.dropped_peers().is_empty()));
    let dropped = &pool.dropped_peers()[0];
    (dropped.cause.clone(), dropped.discouragement)
}

#[test]
fn passing_a_well_formed_feature_before_verack_is_ignored_and_the_peer_kept() {
    let directory = TestDirectory::new("negotiation-feature");
    let (mut pool, node) = listening_pool(&directory);

    let mut peer = connected_peer(&mut pool, node, &[feature(b"test-feature")]);

    assert!(peer.is_still_answered());
    assert_eq!(pool.dropped_peers(), []);
    assert_eq!(peer.node_version.protocol_version, NODE_PROTOCOL_VERSION);
}

/// A node that has run for a year still says where it is now, and not where it was when it started.
#[test]
fn derived_the_version_says_the_height_of_the_moment() {
    let directory = TestDirectory::new("height-of-the-moment");
    let (mut pool, node) = listening_pool(&directory);
    let served = ServedChain::new(ChainWork::ZERO, None);
    pool.serve_from(served.clone());
    let height_said =
        |listening: &mut PeerPool| RawPeer::connect(listening, node).node_version.start_height;
    let at_start = height_said(&mut pool);

    let genesis = Network::Regtest.genesis_header();
    let mut header = genesis;
    served.push_active_block(genesis, None, ChainWork::ZERO);
    for _ in 0..3 {
        header = BlockHeader {
            previous_block_hash: header.block_hash(),
            ..header
        };
        served.push_active_block(header, None, ChainWork::ZERO);
    }
    let after_three_blocks = height_said(&mut pool);
    served.pop_active_block(ChainWork::ZERO);
    let after_one_undone = height_said(&mut pool);

    assert_eq!((at_start, after_three_blocks, after_one_undone), (0, 3, 2));
}

/// A `version` that is cut short is passed over, as any message whose bytes do not read: the whole one that follows is not taken for a second.
#[test]
fn breaking_a_version_cut_short_does_not_keep_the_next_one_from_being_read() {
    let directory = TestDirectory::new("version-cut-short");
    let (mut pool, node) = listening_pool(&directory);
    let cut_short = unknown_message("version", vec![0xff; 20]);

    let mut peer = RawPeer::connect_after_saying(&mut pool, node, &[cut_short]);
    peer.send(&NetworkMessage::Verack);

    assert!(pump_until(&mut pool, |pool| pool.inbound_peers().len() == 1));
    assert!(peer.is_still_answered());
    assert_eq!(pool.dropped_peers(), []);
}

/// Before the peer's `verack`, the node answers nothing but the handshake.
#[test]
fn breaking_requests_before_verack_get_no_answer() {
    let directory = TestDirectory::new("requests-before-verack");
    let (mut pool, node) = listening_pool(&directory);
    let mut peer = RawPeer::connect(&mut pool, node);

    peer.send(&NetworkMessage::Ping(PingNonce(0x1)));
    peer.send(&unknown_message("getaddr", Vec::new()));
    peer.send(&unknown_message("mempool", Vec::new()));
    let silence = Instant::now() + Duration::from_millis(500);
    while let Some(message) = peer.link.receive_before(silence).unwrap() {
        let PeerMessage::Decoded(message) = message else {
            panic!("a request before verack was answered: {message:?}");
        };
        assert!(
            matches!(
                message,
                NetworkMessage::Verack
                    | NetworkMessage::WtxidRelay
                    | NetworkMessage::SendAddrV2
                    | NetworkMessage::Unknown(_)
            ),
            "{message:?}"
        );
    }

    peer.send(&NetworkMessage::Verack);
    assert!(pump_until(&mut pool, |pool| pool.inbound_peers().len() == 1));
    assert!(peer.is_still_answered());
    assert_eq!(pool.dropped_peers(), []);
}

#[test]
fn breaking_wtxidrelay_after_verack_disconnects_without_discouraging() {
    let directory = TestDirectory::new("negotiation-late-wtxidrelay");
    let (mut pool, node) = listening_pool(&directory);
    let mut peer = connected_peer(&mut pool, node, &[NetworkMessage::WtxidRelay]);

    peer.send(&NetworkMessage::WtxidRelay);

    let (cause, discouragement) = the_dropped_peer(&mut pool);
    assert_eq!(
        cause,
        DropCause::Link(PeerError::NegotiationAfterVerack(
            NegotiationMessage::WtxidRelay
        ))
    );
    assert_eq!(discouragement, Discouragement::DisconnectOnly);
    assert!(!peer.is_still_answered());
}

#[test]
fn breaking_a_malformed_feature_before_verack_fails_the_handshake() {
    let directory = TestDirectory::new("negotiation-bad-feature");
    let (mut pool, node) = listening_pool(&directory);
    let mut peer = RawPeer::connect(&mut pool, node);

    peer.send(&feature(b"abc"));
    peer.send(&NetworkMessage::Verack);

    let (cause, discouragement) = the_dropped_peer(&mut pool);
    assert_eq!(
        cause,
        DropCause::Connection(ConnectionError::Handshake(HandshakeError::FeatureRefused(
            FeatureRefusal::InvalidPayload(FeaturePayloadError::IdentifierTooShort {
                length_bytes: 3
            })
        )))
    );
    assert_eq!(discouragement, Discouragement::DisconnectOnly);
    assert_eq!(pool.inbound_peers(), Vec::new());
}

#[test]
fn neutral_sendtxrcncl_after_verack_is_ignored() {
    let directory = TestDirectory::new("negotiation-sendtxrcncl");
    let (mut pool, node) = listening_pool(&directory);
    let mut peer = connected_peer(&mut pool, node, &[]);

    peer.send(&unknown_message("sendtxrcncl", vec![0; 12]));

    assert!(peer.is_still_answered());
    pool.next_event(Instant::now() + Duration::from_millis(200));
    assert_eq!(pool.dropped_peers(), []);
    assert_eq!(pool.inbound_peers().len(), 1);
}

/// The same `feature` taken before `verack` leaves the peer once the connection is up; so does
/// `sendaddrv2`, the other negotiation message the node itself sends.
#[test]
fn inverse_feature_and_sendaddrv2_taken_before_verack_disconnect_after_it() {
    for late in [feature(b"test-feature"), NetworkMessage::SendAddrV2] {
        let directory = TestDirectory::new("negotiation-late-feature");
        let (mut pool, node) = listening_pool(&directory);
        let mut peer = connected_peer(&mut pool, node, std::slice::from_ref(&late));
        assert!(peer.is_still_answered());

        peer.send(&late);

        let (cause, _) = the_dropped_peer(&mut pool);
        let DropCause::Link(PeerError::NegotiationAfterVerack(message)) = cause else {
            panic!("{late:?} after verack leaves the peer as a late negotiation: {cause:?}");
        };
        assert_eq!(NegotiationMessage::classify(&late), Some(message));
    }
}

/// What the node's `version` carries to a loopback peer, and the reason the node logs for a late
/// `wtxidrelay`.
#[test]
fn derived_the_version_and_the_disconnection_keep_their_words() {
    let directory = TestDirectory::new("negotiation-version");
    let (mut pool, node) = listening_pool(&directory);
    let peer = connected_peer(&mut pool, node, &[]);

    let version = &peer.node_version;
    assert_eq!(version.protocol_version, 70_017);
    assert_eq!(
        version.receiver,
        PeerAddress::UNSPECIFIED,
        "a loopback peer is not routable: an empty address is sent"
    );
    assert_eq!(version.sender.services, NODE_SERVICES);
    assert_eq!(version.sender.port, 0);
    assert_eq!(
        PeerError::NegotiationAfterVerack(NegotiationMessage::WtxidRelay).to_string(),
        "wtxidrelay received after verack"
    );
}

/// The address the tests give the node as its `--externalip`: routable, outside the documentation
/// ranges, and never dialled.
const EXTERNAL_ADDRESS: &str = "203.0.114.7:18444";

fn advertising_policy(advertisement: AddressAdvertisement, external: &str) -> LocalAddressPolicy {
    let external = external.parse::<SocketAddr>().unwrap();
    LocalAddressPolicy {
        listen_port: external.port(),
        discovery: LocalDiscovery::Disabled,
        advertisement,
        external: vec![external],
        ..LocalAddressPolicy::default()
    }
}

/// The addresses the node gossips to a peer that asked for them (which makes an inbound peer take
/// part in address relay), read for `window`.
fn addresses_gossiped_within(
    pool: &mut PeerPool,
    peer: &mut RawPeer,
    window: Duration,
) -> Vec<GossipedAddress> {
    peer.send(&unknown_message("getaddr", Vec::new()));
    let deadline = Instant::now() + window;
    let mut gossiped = Vec::new();
    while Instant::now() < deadline {
        pool.next_event(Instant::now() + Duration::from_millis(20));
        if peer
            .link
            .receive_before(Instant::now() + Duration::from_millis(20))
            .is_err()
        {
            break;
        }
        gossiped.extend(peer.link.take_gossiped_addresses());
        if !gossiped.is_empty() {
            break;
        }
    }
    gossiped
}

fn is_the_external_address(gossiped: &GossipedAddress) -> bool {
    let external = EXTERNAL_ADDRESS.parse::<SocketAddr>().unwrap();
    let IpAddr::V4(external_host) = external.ip() else {
        return false;
    };
    gossiped.address == NetworkAddress::Ipv4(external_host) && gossiped.port == external.port()
}

#[test]
fn passing_the_node_advertises_its_address_once_out_of_ibd_when_asked_to() {
    let directory = TestDirectory::new("own-address-on");
    let policy = advertising_policy(AddressAdvertisement::Ordinary, EXTERNAL_ADDRESS);
    let (mut pool, node) = listening_pool_with(&directory, policy);
    pool.set_initial_download(InitialDownloadState::Left);
    let mut peer = connected_peer(&mut pool, node, &[]);

    let gossiped = addresses_gossiped_within(&mut pool, &mut peer, WITHIN);

    assert_eq!(
        gossiped.len(),
        1,
        "alone in its first message: {gossiped:?}"
    );
    assert!(is_the_external_address(&gossiped[0]), "{gossiped:?}");
}

#[test]
fn breaking_an_unroutable_external_address_is_never_advertised() {
    let directory = TestDirectory::new("own-address-unroutable");
    let policy = advertising_policy(AddressAdvertisement::Ordinary, "10.0.0.7:18444");
    let (mut pool, node) = listening_pool_with(&directory, policy);
    pool.set_initial_download(InitialDownloadState::Left);
    let mut peer = connected_peer(&mut pool, node, &[]);

    let gossiped = addresses_gossiped_within(&mut pool, &mut peer, Duration::from_secs(2));

    assert_eq!(gossiped, Vec::new());
    assert!(
        !pool
            .local_addresses()
            .contains("10.0.0.7:18444".parse().unwrap())
    );
}

/// During the initial download, the node advertises nothing, even when it would after.
#[test]
fn neutral_no_advertisement_during_the_initial_download() {
    let directory = TestDirectory::new("own-address-ibd");
    let policy = advertising_policy(AddressAdvertisement::Ordinary, EXTERNAL_ADDRESS);
    let (mut pool, node) = listening_pool_with(&directory, policy);
    let mut peer = connected_peer(&mut pool, node, &[]);

    let gossiped = addresses_gossiped_within(&mut pool, &mut peer, Duration::from_secs(2));

    assert_eq!(gossiped, Vec::new());
}

/// The owner's default: the same node, out of its initial download, keeps its address to itself.
#[test]
fn inverse_by_default_the_node_never_advertises_its_address() {
    let directory = TestDirectory::new("own-address-off");
    let policy = advertising_policy(AddressAdvertisement::Off, EXTERNAL_ADDRESS);
    let (mut pool, node) = listening_pool_with(&directory, policy);
    pool.set_initial_download(InitialDownloadState::Left);
    let mut peer = connected_peer(&mut pool, node, &[]);

    let gossiped = addresses_gossiped_within(&mut pool, &mut peer, Duration::from_secs(2));

    assert_eq!(gossiped, Vec::new());
    assert!(
        pool.local_addresses()
            .contains(EXTERNAL_ADDRESS.parse().unwrap())
    );
    assert_eq!(AddressAdvertisement::default(), AddressAdvertisement::Off);
}

/// What a pool that listens, out of its initial download, tells a peer once a router opened `EXTERNAL_ADDRESS` to it.
fn told_once_the_router_opened_the_port(
    advertisement: AddressAdvertisement,
) -> Vec<GossipedAddress> {
    let opened: SocketAddr = EXTERNAL_ADDRESS.parse().unwrap();
    let router =
        ScriptedRouter::start(move |question| vec![opened_by_pcp(question, opened, 3_600)]);
    let SocketAddr::V4(address) = router.address else {
        panic!("{}", router.address);
    };
    let directory = TestDirectory::new("own-address-opened");
    let policy = LocalAddressPolicy {
        listen_port: opened.port(),
        discovery: LocalDiscovery::Enabled,
        advertisement,
        ..LocalAddressPolicy::default()
    };
    let (mut pool, node) = listening_pool_with(&directory, policy);
    pool.set_initial_download(InitialDownloadState::Left);
    pool.keep_port_opened(Routers::Named(Surroundings {
        router_v4: Some(address),
        ..Surroundings::default()
    }));
    assert!(pump_until(&mut pool, |pool| {
        pool.local_addresses().contains(opened)
    }));
    assert_eq!(pool.local_addresses().score_of(opened), 3);

    let mut peer = connected_peer(&mut pool, node, &[]);
    addresses_gossiped_within(&mut pool, &mut peer, Duration::from_secs(5))
}

/// The address that the router opened is told to the peers as any other of the node's own.
#[test]
fn passing_the_address_opened_by_the_router_is_advertised_when_asked_to() {
    let gossiped = told_once_the_router_opened_the_port(AddressAdvertisement::Ordinary);

    assert_eq!(gossiped.len(), 1, "{gossiped:?}");
    assert!(is_the_external_address(&gossiped[0]), "{gossiped:?}");
}

/// `-advertise-address=0` says no for every address, whatever the router opened: a peer that asks is told nothing.
#[test]
fn breaking_an_open_port_is_told_to_nobody_when_the_node_advertises_nothing() {
    let gossiped = told_once_the_router_opened_the_port(AddressAdvertisement::Off);

    assert_eq!(gossiped, Vec::new());
}

/// The advertised address carries the node's services, offered as in its `version`, and a time of
/// now.
#[test]
fn derived_the_advertised_address_carries_our_services_and_a_fresh_time() {
    let directory = TestDirectory::new("own-address-services");
    let policy = advertising_policy(AddressAdvertisement::Ordinary, EXTERNAL_ADDRESS);
    let (mut pool, node) = listening_pool_with(&directory, policy);
    pool.set_initial_download(InitialDownloadState::Left);
    let mut peer = connected_peer(&mut pool, node, &[]);

    let gossiped = addresses_gossiped_within(&mut pool, &mut peer, WITHIN);

    assert_eq!(gossiped[0].services, peer.node_version.services);
    let now_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(u64::from(gossiped[0].time_seconds).abs_diff(now_seconds) < 120);
}

/// What a scripted peer saw of a connection the node opened to it.
#[derive(Debug, Default)]
struct DialledRecord {
    their_version: Option<VersionMessage>,
    has_verack: bool,
    asked_addresses: bool,
}

/// A peer on 127.0.0.1 that answers one connection as a full node would: its `version` and `verack`
/// on the node's `version`, then reads until the node closes or `linger` passes; what it saw.
fn scripted_peer(linger: Duration) -> (SocketAddr, JoinHandle<DialledRecord>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, peer_address) = listener.accept().unwrap();
        let mut link = PeerLink::accept(
            stream,
            peer_address,
            Network::Regtest,
            TransportChoice::V1Plaintext,
        )
        .unwrap();
        let mut record = DialledRecord::default();
        let deadline = Instant::now() + linger;
        while Instant::now() < deadline {
            let Ok(received) = link.receive_before(Instant::now() + Duration::from_millis(50))
            else {
                break;
            };
            match received {
                Some(PeerMessage::Decoded(NetworkMessage::Version(version))) => {
                    let ours =
                        node_version_message_offering(peer_address, 0, REQUIRED_PEER_SERVICES)
                            .unwrap();
                    link.send(&NetworkMessage::Version(ours)).unwrap();
                    link.send(&NetworkMessage::Verack).unwrap();
                    record.their_version = Some(version);
                }
                Some(PeerMessage::Decoded(NetworkMessage::Verack)) => record.has_verack = true,
                Some(PeerMessage::Decoded(NetworkMessage::Unknown(frame)))
                    if frame.command.as_text() == "getaddr" =>
                {
                    record.asked_addresses = true;
                }
                _ => {}
            }
        }
        record
    });
    (address, handle)
}

/// A pool picking its own peers, one full-relay slot and no block-relay-only one, drawing from
/// `book`.
fn self_choosing_pool(book: AddressBook, order: CandidateOrder) -> PeerPool {
    let mut pool = PeerPool::new(pool_options(), book, order);
    pool.configure_network(NetworkSettings {
        limits: ConnectionLimits::from_max_connections(MAX_CONNECTIONS_WITHOUT_BLOCK_RELAY).0,
        transport: TransportPolicy::V1Only,
        ..NetworkSettings::default()
    });
    pool
}

/// The slots for 8 connections: 8 full-relay, no block-relay-only one.
const MAX_CONNECTIONS_WITHOUT_BLOCK_RELAY: u32 = 8;

/// Pumps the pool for `window`.
fn pump_for(pool: &mut PeerPool, window: Duration) {
    let started = Instant::now();
    while started.elapsed() < window {
        pool.next_event(Instant::now() + Duration::from_millis(50));
    }
}

/// Once its slot is taken, the pool feels the other address: a handshake without `getaddr` nor
/// transaction relay, closed by the node, and the address kept for later.
#[test]
fn passing_a_feeler_completes_the_handshake_then_closes_and_keeps_the_address() {
    let (first, first_peer) = scripted_peer(Duration::from_secs(8));
    let (second, second_peer) = scripted_peer(Duration::from_secs(8));
    let mut book = AddressBook::new();
    book.add_operator_address(first);
    book.add_operator_address(second);
    let mut pool = self_choosing_pool(book, CandidateOrder::Random);
    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));

    pool.schedule_next_feeler_at(Instant::now());
    assert!(pump_until(&mut pool, |pool| pool.feeler_counts().reached == 1));
    let records = [first_peer.join().unwrap(), second_peer.join().unwrap()];

    let feeler = records
        .iter()
        .find(|record| !record.asked_addresses)
        .unwrap();
    let feeler_version = feeler.their_version.as_ref().unwrap();
    assert_eq!(feeler_version.relay, RelayField::Present(0));
    assert!(feeler.has_verack);
    assert_eq!(
        pool.connected_outbound_peers().len(),
        1,
        "a feeler is no peer"
    );
    assert_eq!(pool.address_book().candidate_count(), 1);
}

/// A feeler opened before the test asks for one (the pool's first feeler time is drawn at random,
/// an exponential of two minutes' mean, and may fall within the first second).
#[test]
fn derived_an_address_felt_once_is_not_felt_again() {
    let (first, first_peer) = scripted_peer(Duration::from_secs(8));
    let (second, second_peer) = scripted_peer(Duration::from_secs(8));
    let mut book = AddressBook::new();
    book.add_operator_address(first);
    book.add_operator_address(second);
    let mut pool = self_choosing_pool(book, CandidateOrder::Random);
    pool.schedule_next_feeler_at(Instant::now());
    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| pool.feeler_counts().reached == 1));

    pool.schedule_next_feeler_at(Instant::now());
    pump_for(&mut pool, Duration::from_secs(2));
    first_peer.join().unwrap();
    second_peer.join().unwrap();

    assert_eq!(pool.feeler_counts().reached, 1);
    assert_eq!(pool.feeler_counts().failed, 0);
    assert_eq!(pool.address_book().candidate_count(), 1);
}

/// The address stays in the book, its failure noted, until it failed for good.
#[test]
fn breaking_a_feeler_to_a_closed_port_fails_and_keeps_the_address_for_later() {
    let (first, first_peer) = scripted_peer(Duration::from_secs(4));
    let closed = {
        let probe = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        probe.local_addr().unwrap()
    };
    let mut book = AddressBook::new();
    book.add_operator_address(first);
    let mut pool = self_choosing_pool(book, CandidateOrder::Random);
    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));
    pool.address_book_mut().add_operator_address(closed);

    pool.schedule_next_feeler_at(Instant::now());
    assert!(pump_until(&mut pool, |pool| pool.feeler_counts().failed == 1));

    assert_eq!(pool.feeler_counts().reached, 0);
    assert_eq!(pool.address_book().candidate_count(), 1);
    assert!(!pool.address_book().is_tried(closed));
    drop(pool);
    first_peer.join().unwrap();
}

/// The node opens no feeler under `-connect` (the operator's peers only).
#[test]
fn neutral_no_feeler_when_the_operator_names_the_peers() {
    let (first, first_peer) = scripted_peer(Duration::from_secs(4));
    let (second, _second_peer) = scripted_peer(Duration::from_secs(4));
    let mut book = AddressBook::new();
    book.add_operator_address(first);
    book.add_operator_address(second);
    let mut pool = self_choosing_pool(book, CandidateOrder::OperatorFirst);
    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));

    pool.schedule_next_feeler_at(Instant::now());
    pump_for(&mut pool, Duration::from_secs(2));

    assert_eq!(pool.feeler_counts(), FeelerCounts::default());
    drop(pool);
    first_peer.join().unwrap();
}

/// While a full-relay slot is free, the pool fills it rather than feel an address.
#[test]
fn inverse_no_feeler_while_an_outbound_slot_is_free() {
    let (first, first_peer) = scripted_peer(Duration::from_secs(4));
    let mut book = AddressBook::new();
    book.add_operator_address(first);
    let options = PoolOptions {
        outbound_peers: NonZeroUsize::new(2).unwrap(),
        ..pool_options()
    };
    let mut pool = PeerPool::new(options, book, CandidateOrder::Random);
    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));
    pool.address_book_mut().add_operator_address(first);

    pool.schedule_next_feeler_at(Instant::now());
    pump_for(&mut pool, Duration::from_secs(2));

    assert_eq!(pool.feeler_counts(), FeelerCounts::default());
    drop(pool);
    first_peer.join().unwrap();
}

/// The feeler timing: two minutes on average, within a second of noise.
#[test]
fn derived_feelers_follow_the_timing() {
    assert_eq!(FEELER_INTERVAL, Duration::from_secs(120));
    assert_eq!(FEELER_SLEEP_WINDOW, Duration::from_secs(1));
}
