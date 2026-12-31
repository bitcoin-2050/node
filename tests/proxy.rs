//! Behind `-proxy`, every connection the node opens goes through the proxy, which looks the names
//! up too: nothing leaves beside it, even when it fails.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/fake_proxy.rs"]
mod fake_proxy;
#[path = "support/local_ports.rs"]
#[allow(dead_code, reason = "a single port is needed here")]
mod local_ports;
#[path = "support/telling_node.rs"]
mod telling_node;
#[path = "../src/test_folders.rs"]
mod test_folders;

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bitcoin2050::address::{GossipedAddress, NetworkAddress};
use bitcoin2050::address_book::AddressBook;
use bitcoin2050::archive::fetching::{FetchError, FetchSettings, fetch_heights};
use bitcoin2050::archive::sampling::TrustedChain;
use bitcoin2050::chain::ChainName;
use bitcoin2050::clock::Instant;
use bitcoin2050::connection_limits::ConnectionLimits;
use bitcoin2050::dialer::{Destination, Dialer, ProxyFault, StreamIsolation};
use bitcoin2050::dns_seeds::HostResolver;
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050::peer::PeerError;
use bitcoin2050::peer_pool::{
    CandidateOrder, ConnectionError, NetworkSettings, PeerPool, PoolOptions, TransportPolicy,
};
use bitcoin2050::proxy_options::dialer_of;
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::swiftsync::peer_source::{PeerSpentCoins, SourceError, SpentCoinsSource};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::message::PeerAddress;
use bitcoin2050_primitives::BlockHeader;
use bitcoin2050_swiftsync::Cutoff;
use bitcoin2050_validation::chain::ChainTip;
use fake_proxy::FakeProxy;
use telling_node::TellingNode;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// Room for the two block-relay-only peers and the feeler past the eight full-relay ones.
const MAX_CONNECTIONS: u32 = 20;

fn dialer_through(proxy: &FakeProxy) -> Dialer {
    let text = proxy.address.to_string();
    dialer_of(&[&text], StreamIsolation::PerConnection).unwrap()
}

/// A pool that opens every connection by `dialer`.
fn pool_dialing_by(
    dialer: &Dialer,
    chain: ChainName,
    book: AddressBook,
    order: CandidateOrder,
) -> PeerPool {
    let options = PoolOptions {
        chain,
        outbound_peers: NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(30),
        start_height: 0,
    };
    let mut pool = PeerPool::new(options, book, order);
    pool.configure_network(NetworkSettings {
        limits: ConnectionLimits::from_max_connections(MAX_CONNECTIONS).0,
        transport: TransportPolicy::V1Only,
        ..NetworkSettings::default()
    });
    pool.dial_by(dialer);
    pool
}

fn book_of(addresses: &[SocketAddr]) -> AddressBook {
    let mut book = AddressBook::new();
    for address in addresses {
        book.add_operator_address(*address);
    }
    book
}

/// Takes the pool's events until `is_done` holds; `false` past [`WITHIN`].
fn pump_until(pool: &mut PeerPool, is_done: impl Fn(&PeerPool) -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < WITHIN {
        if is_done(pool) {
            return true;
        }
        pool.next_event(Instant::now() + Duration::from_millis(50));
    }
    is_done(pool)
}

/// The peers of a node, which the tests' routing alone leads to: no connection of the machine
/// could reach them.
const FAR_AWAY: &str = "203.0.114.7:8333";
const FAR_AWAY_TOO: &str = "198.17.0.9:8333";
const FAR_AWAY_IPV6: &str = "[2a01:4f8::7]:8333";

fn far(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A resolver that counts the names it is asked.
#[derive(Clone, Default)]
struct WatchedResolver(Arc<AtomicUsize>);

impl HostResolver for WatchedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, io::ErrorKind> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(io::ErrorKind::NotFound)
    }
}

/// A full-relay peer, a block-relay-only one and a feeler: each reached through the proxy, by the
/// text of its address, and each with credentials of its own.
#[test]
fn passing_each_kind_of_connection_goes_through_the_proxy_with_its_own_credentials() {
    let node = TellingNode::serving(ChainName::Regtest);
    let targets = [
        far(FAR_AWAY),
        far(FAR_AWAY_TOO),
        far("11.1.0.1:8333"),
        far("12.1.0.1:8333"),
    ];
    let texts = targets.map(|target| target.to_string());
    let routes = texts.each_ref().map(|text| (text.as_str(), node.address));
    let proxy = FakeProxy::leading_to(&routes);
    let mut pool = pool_dialing_by(
        &dialer_through(&proxy),
        ChainName::Regtest,
        book_of(&targets),
        CandidateOrder::Random,
    );

    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 3));
    pool.schedule_next_feeler_at(Instant::now());
    assert!(pump_until(&mut pool, |pool| pool.feeler_counts().reached == 1));

    let requests = proxy.requests();
    let mut hosts = proxy.hosts();
    hosts.sort();
    let mut expected = texts.to_vec();
    expected.sort();
    assert_eq!(hosts, expected);
    let mut credentials: Vec<_> = requests
        .iter()
        .map(|request| request.credentials.clone().unwrap())
        .collect();
    credentials.sort();
    credentials.dedup();
    assert_eq!(credentials.len(), targets.len());
}

/// Behind a proxy, the seeds are asked by a connection to their name, which the proxy looks up:
/// the system is never asked for one, at the start nor later.
#[test]
fn passing_the_dns_seeds_are_asked_through_the_proxy_and_never_of_the_system() {
    let chain = ChainName::Testnet4;
    let told = [11_u8, 12, 13].map(|first_octet| GossipedAddress {
        time_seconds: 1_798_000_000,
        services: REQUIRED_PEER_SERVICES,
        address: NetworkAddress::Ipv4(Ipv4Addr::new(first_octet, 1, 0, 1)),
        port: 48_333,
    });
    let seed_node = TellingNode::telling(chain, &told);
    let seed = "seed.testnet4.wiz.biz:48333";
    let proxy = FakeProxy::leading_to(&[(seed, seed_node.address)]);
    let resolver = WatchedResolver::default();
    let mut pool = pool_dialing_by(
        &dialer_through(&proxy),
        chain,
        AddressBook::new(),
        CandidateOrder::Random,
    );
    let long_ago = Instant::now()
        .checked_sub(Duration::from_mins(2))
        .unwrap_or_else(Instant::now);

    pool.ask_dns_seeds_again_when_stuck(Box::new(resolver.clone()), long_ago);
    // As the loops of the node do, all the time: the seeds are asked there, when nobody else is left to call.
    pool.fill_connections();
    // Two of three addresses told by one source have the same place once in 1,300 books, whose key is
    // drawn at random, and the book keeps one of them.
    assert!(pump_until(&mut pool, |pool| pool
        .address_book()
        .candidate_count()
        >= told.len() - 1));
    // Each seed is asked by a thread of its own: the one that answered may be ahead of the other's first word.
    let expected = ["seed.testnet4.bitcoin.sprovoost.nl:48333", seed];
    assert!(proxy.wait_for(WITHIN, |hosts| hosts.len() >= expected.len()));

    let mut hosts = proxy.hosts();
    hosts.sort();
    assert_eq!(hosts, expected);
    assert_eq!(resolver.0.load(Ordering::SeqCst), 0);
}

/// The proxy is down: the connection fails, and the peer that the node picked, which it could reach directly, is
/// left alone.
#[test]
fn breaking_a_proxy_that_is_down_is_never_gone_around() {
    let node = TellingNode::serving(ChainName::Regtest);
    let nobody = format!("127.0.0.1:{}", local_ports::unused_local_port());
    let mut pool = pool_dialing_by(
        &dialer_of(&[&nobody], StreamIsolation::PerConnection).unwrap(),
        ChainName::Regtest,
        book_of(&[node.address]),
        CandidateOrder::Random,
    );

    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| !pool
        .dropped_peers()
        .is_empty()));

    let cause = pool.dropped_peers()[0].cause.clone();
    let DropCause::Connection(ConnectionError::Connect(PeerError::Proxy(failure))) = cause else {
        panic!("the proxy is to blame: {cause:?}");
    };
    let refused = ProxyFault::Unreachable {
        kind: io::ErrorKind::ConnectionRefused,
    };
    assert_eq!(failure.fault, refused);
    assert_eq!(failure.proxy.to_string(), nobody);
    assert!(node.is_left_alone());
}

/// A proxy that reaches no one: the reason is its own, and the peer is left alone.
#[test]
fn breaking_a_proxy_that_refuses_gives_its_reason() {
    let node = TellingNode::serving(ChainName::Regtest);
    let proxy = FakeProxy::leading_nowhere();
    let mut pool = pool_dialing_by(
        &dialer_through(&proxy),
        ChainName::Regtest,
        book_of(&[node.address]),
        CandidateOrder::Random,
    );

    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| !pool
        .dropped_peers()
        .is_empty()));

    let reason = pool.dropped_peers()[0].cause.to_string();
    let expected = "the proxy opened no connection: the host cannot be reached";
    assert!(reason.contains(expected), "{reason}");
    assert_eq!(proxy.hosts(), [node.address.to_string()]);
    assert!(node.is_left_alone());
}

/// Without a proxy, the node connects directly, and asks the system for the seeds' names.
#[test]
fn neutral_without_a_proxy_nothing_asks_one() {
    let node = TellingNode::serving(ChainName::Regtest);
    let resolver = WatchedResolver::default();
    let mut seeded = pool_dialing_by(
        &Dialer::direct(),
        ChainName::Testnet4,
        AddressBook::new(),
        CandidateOrder::Random,
    );
    let long_ago = Instant::now()
        .checked_sub(Duration::from_mins(2))
        .unwrap_or_else(Instant::now);
    seeded.ask_dns_seeds_again_when_stuck(Box::new(resolver.clone()), long_ago);
    seeded.fill_connections();
    assert!(pump_until(&mut seeded, |_| resolver
        .0
        .load(Ordering::SeqCst)
        == 4));

    let mut direct = pool_dialing_by(
        &Dialer::direct(),
        ChainName::Regtest,
        book_of(&[node.address]),
        CandidateOrder::OperatorFirst,
    );
    direct.fill_connections();

    assert!(pump_until(&mut direct, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));
}

/// A proxy for one network leaves the other direct.
#[test]
fn inverse_a_proxy_for_ipv6_alone_leaves_the_ipv4_peers_direct() {
    let node = TellingNode::serving(ChainName::Regtest);
    let proxy = FakeProxy::leading_to(&[(FAR_AWAY_IPV6.trim_start_matches('['), node.address)]);
    let text = format!("{}=ipv6", proxy.address);
    let dialer = dialer_of(&[&text], StreamIsolation::Off).unwrap();
    let mut pool = pool_dialing_by(
        &dialer,
        ChainName::Regtest,
        book_of(&[node.address]),
        CandidateOrder::OperatorFirst,
    );

    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));
    assert_eq!(proxy.hosts(), Vec::<String>::new());

    pool.dial(far(FAR_AWAY_IPV6));
    assert!(proxy.wait_for(WITHIN, |hosts| hosts.len() == 1));
    let request = proxy.requests()[0].clone();
    assert_eq!(
        (request.host.as_str(), request.port),
        ("2a01:4f8::7", 8_333)
    );
    assert_eq!(request.credentials, None);
}

/// A `version` tells the peer its own address, never the node's, nor the proxy's.
#[test]
fn derived_the_version_message_tells_nothing_of_where_the_node_is() {
    let node = TellingNode::serving(ChainName::Regtest);
    let proxy = FakeProxy::leading_to(&[(FAR_AWAY, node.address)]);
    let mut pool = pool_dialing_by(
        &dialer_through(&proxy),
        ChainName::Regtest,
        book_of(&[far(FAR_AWAY)]),
        CandidateOrder::OperatorFirst,
    );

    pool.fill_connections();
    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));

    let version = node.next_version();
    assert_eq!(
        version.sender.ip_address,
        PeerAddress::UNSPECIFIED.ip_address
    );
    assert_eq!(version.sender.port, 0);
    let receiver = version.receiver;
    let expected = PeerAddress::from_socket_address(far(FAR_AWAY), receiver.services);
    assert_eq!(receiver, expected);
}

/// A proxy that listens on a socket of the file system does what one on a port does.
#[cfg(unix)]
#[test]
fn derived_a_proxy_on_a_socket_of_the_file_system_carries_a_peer() {
    let node = TellingNode::serving(ChainName::Regtest);
    let proxy = FakeProxy::leading_to(&[(FAR_AWAY, node.address)]);
    let path = test_folders::own_folder().join(format!("proxy-{}.sock", std::process::id()));
    std::fs::remove_file(&path).ok();
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let behind = proxy.address;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            fake_proxy::lead_on(stream, behind);
        }
    });
    let text = format!("unix:{}", path.display());
    let mut pool = pool_dialing_by(
        &dialer_of(&[&text], StreamIsolation::PerConnection).unwrap(),
        ChainName::Regtest,
        book_of(&[far(FAR_AWAY)]),
        CandidateOrder::OperatorFirst,
    );

    pool.fill_connections();
    let is_connected = pump_until(&mut pool, |pool| pool.connected_outbound_peers().len() == 1);
    std::fs::remove_file(&path).ok();

    assert!(is_connected, "{:?}", pool.dropped_peers());
    assert_eq!(proxy.hosts(), [FAR_AWAY]);
}

/// The headers of a chain nobody has: what an archive is asked against.
struct NoChain;

impl TrustedChain for NoChain {
    fn tip_height(&self) -> Option<u32> {
        None
    }

    fn header_at(&self, _height: u32) -> Option<BlockHeader> {
        None
    }

    fn holds_block(&self, _height: u32) -> bool {
        false
    }
}

/// The nodes the operator names beside the peers, archives and servers of spent coins, are asked
/// through the proxy too.
#[test]
fn passing_the_archives_and_the_servers_of_spent_coins_are_reached_through_the_proxy() {
    let proxy = FakeProxy::leading_nowhere();
    let dialer = dialer_through(&proxy);
    let directory =
        test_folders::own_folder().join(format!("proxy-archive-{}", std::process::id()));
    let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
    let settings = FetchSettings {
        network: ChainName::Regtest.p2p_network(),
        chain: ChainName::Regtest.rule_chain(),
        timeout: Duration::from_secs(5),
        batch_blocks: 1,
        max_blocks_per_round: 1,
    };
    let base = ChainTip {
        height: 1,
        block_hash: ChainName::Regtest.p2p_network().genesis_block_hash(),
    };
    let servers = [far(FAR_AWAY_TOO)];
    let mut client = PeerSpentCoins::new(ChainName::Regtest, base, 0, &servers).unwrap();
    client.take_dialer(&dialer);

    let archive = Destination {
        dialer: &dialer,
        address: far(FAR_AWAY),
    };
    let fetched = fetch_heights(archive, &mut storage, &NoChain, &[1], &settings);
    let answered = client.spent_coins(1, &base.block_hash, Cutoff::AllCoins);
    std::fs::remove_dir_all(&directory).ok();

    assert!(matches!(
        fetched,
        Err(FetchError::Connect(PeerError::Proxy(_)))
    ));
    assert!(matches!(answered, Err(SourceError::NoServerLeft { .. })));
    assert_eq!(proxy.hosts(), [FAR_AWAY, FAR_AWAY_TOO]);
}
