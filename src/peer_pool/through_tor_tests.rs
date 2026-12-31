//! What the pool does with the news of Tor, and with the peers behind it.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin2050_p2p::message::ServiceFlags;

use super::Arrival;
use crate::address_book::AddressBook;
use crate::chain::ChainName;
use crate::dialer::{Dialer, Proxy, StreamIsolation};
use crate::misbehaviour::DropCause;
use crate::peer_directions::NodeHost;
use crate::peer_endpoint::{
    OnionEndpoint, PeerEndpoint, PeerNetwork, ReachableNetworks, UNKNOWN_ENDPOINT,
};
use crate::peer_pool::{CandidateOrder, ConnectionKind, PeerPool, PoolOptions};
use crate::tor::TorNews;

const SERVICE: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:8333";

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn service() -> OnionEndpoint {
    match SERVICE.parse().unwrap() {
        PeerEndpoint::Onion(onion) => onion,
        PeerEndpoint::Internet(_) | PeerEndpoint::I2p(_) | PeerEndpoint::Cjdns(_) => {
            unreachable!("an onion service")
        }
    }
}

fn pool() -> PeerPool {
    let options = PoolOptions {
        chain: ChainName::Mainnet,
        outbound_peers: NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(2),
        handshake_timeout: Duration::from_secs(2),
        start_height: 0,
    };
    PeerPool::new(options, AddressBook::new(), CandidateOrder::Random)
}

/// Whether the pool has an onion service to tell the peers of Tor.
fn tells_a_service(pool: &PeerPool) -> bool {
    let told = pool.own_onion_as_gossip(ServiceFlags::NETWORK, 1_798_000_000);
    if let Some(gossiped) = &told {
        assert_eq!(
            PeerEndpoint::of_gossip(gossiped),
            Some(SERVICE.parse().unwrap())
        );
    }
    told.is_some()
}

/// Tor said the way: onion services are dialled through it, on circuits of their own, and picked
/// among when they are wanted.
#[test]
fn passing_the_way_tor_says_is_taken() {
    let proxy = address("127.0.0.1:9150");
    let mut wanted = pool();
    wanted.want_onions(true);
    let mut left_out = pool();

    for pool in [&mut wanted, &mut left_out] {
        pool.take_the_way_to_onions(proxy);
        let expected = Proxy {
            address: proxy.into(),
            isolation: StreamIsolation::PerConnection,
        };
        assert_eq!(pool.dialer.proxy_of(PeerNetwork::Onion), Some(expected));
        assert_eq!(pool.dialer.proxy_of(PeerNetwork::Ipv4), None);
    }

    assert!(wanted.reachable.contains(PeerNetwork::Onion));
    assert!(!left_out.reachable.contains(PeerNetwork::Onion));
}

/// Only an onion service waits, and only while Tor may still say the way: with nobody to say it, the
/// service is asked, and the log tells why it cannot be reached.
#[test]
fn neutral_nothing_waits_for_a_way_that_nobody_says() {
    let of_tor = NodeHost::Endpoint(SERVICE.parse().unwrap());
    let of_the_internet = NodeHost::Endpoint(address("8.8.8.8:8333").into());
    let mut pool = pool();
    assert!(!pool.awaits_the_way_to(&of_tor));

    pool.await_the_way_from_tor(true);
    assert!(pool.awaits_the_way_to(&of_tor));
    assert!(!pool.awaits_the_way_to(&of_the_internet));

    pool.take_the_way_to_onions(address("127.0.0.1:9150"));
    assert!(!pool.awaits_the_way_to(&of_tor));
}

/// Every peer behind Tor has the address of Tor: one that misbehaves is left, and the address stays
/// open to the others, even when Tor runs on another machine.
#[test]
fn breaking_a_peer_of_tor_that_misbehaves_does_not_close_the_door_to_the_others() {
    let tor_machine = address("8.8.8.8:40000");
    let stranger = address("9.9.9.9:40000");
    let misbehaviour = || DropCause::InvalidSendCompact {
        high_bandwidth_byte: 7,
    };
    let mut pool = pool();
    pool.note_tor_host(tor_machine.ip().into());

    pool.record_drop(tor_machine, misbehaviour());
    pool.record_drop(stranger, misbehaviour());

    assert!(!pool.book.is_discouraged(tor_machine));
    assert!(pool.book.is_discouraged(stranger));
}

/// A peer that came through Tor, or from the node's own proxy, is not told the address it is seen
/// at: it would learn where the operator's Tor is.
#[test]
fn breaking_no_peer_of_tor_learns_where_the_operators_tor_is() {
    let tor_machine = address("8.8.8.8:40000");
    let mut pool = pool();

    let told = |node: &PeerPool, came_through_tor| {
        node.address_told_to_inbound(tor_machine, came_through_tor)
    };
    assert_eq!(told(&pool, true), UNKNOWN_ENDPOINT);
    assert_eq!(told(&pool, false), PeerEndpoint::from(tor_machine));

    let mut dialer = Dialer::direct();
    dialer.route(
        PeerNetwork::Onion,
        Some(Proxy {
            address: address("8.8.8.8:9050").into(),
            isolation: StreamIsolation::Off,
        }),
    );
    pool.dial_by(&dialer);
    assert_eq!(told(&pool, false), UNKNOWN_ENDPOINT);
}

/// Kept out of Tor, the node tells nobody of a service, though Tor made it one.
#[test]
fn neutral_a_service_is_told_only_while_the_node_reaches_tor() {
    let mut pool = pool();
    pool.take_one_news(TorNews::ServicePublished(service()));
    assert!(!tells_a_service(&pool));

    pool.reach(ReachableNetworks::default().with(PeerNetwork::Onion));

    assert!(tells_a_service(&pool));
}

/// The operator who gives the service of the node wants it known: whom the node calls (`-onlynet`) is another matter.
#[test]
fn passing_the_service_that_the_operator_names_is_told_whatever_the_node_calls() {
    let mut pool = pool();

    pool.name_own_onions(vec![service()]);

    assert!(!pool.reachable.contains(PeerNetwork::Onion));
    assert!(tells_a_service(&pool));
}

/// Tor gone, its service is told no more; while it lasts, the node never dials itself.
#[test]
fn inverse_a_service_gone_is_told_no_more() {
    let mut pool = pool();
    pool.reach(ReachableNetworks::all());

    pool.take_one_news(TorNews::ServicePublished(service()));
    assert!(tells_a_service(&pool));
    pool.book
        .add_operator_address(PeerEndpoint::Onion(service()));
    pool.fill_connections();
    assert_eq!(pool.peers.len(), 0);

    pool.take_one_news(TorNews::ServiceGone);
    assert!(!tells_a_service(&pool));
}

/// A peer of Tor counts as one, whatever address it shows.
#[test]
fn derived_a_peer_that_came_through_tor_is_of_tor() {
    let mut pool = pool();
    let peer = pool.register_silent_peer(address("127.0.0.1:40000"), ConnectionKind::Inbound);
    let running = pool.peers.get_mut(&peer).unwrap();
    assert_eq!(running.connected_network(), PeerNetwork::Ipv4);

    running.arrival = Arrival::ThroughTor;

    assert_eq!(running.connected_network(), PeerNetwork::Onion);
}
