//! One node known by its name and by its address is one peer, whichever is dialled first and however far the first one is.

#![allow(
    clippy::unwrap_used,
    reason = "tests: a failure is the test failure, with its location"
)]

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::time::Duration;

use super::{PeerPlaces, PlaceRefused, dial_one_of};
use crate::address_book::AddressBook;
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::misbehaviour::DropCause;
use crate::peer::{PeerLink, TransportChoice};
use crate::peer_directions::{NodeHost, NodeToDial};
use crate::peer_endpoint::{PeerEndpoint, UNKNOWN_ENDPOINT};
use crate::peer_pool::{
    AskedBy, CandidateOrder, ConnectionError, ConnectionKind, PeerEvent, PeerId, PeerPool,
    PoolOptions,
};
use crate::services::requests::AddNodeCommand;
use crate::sync::HANDSHAKE_TIMEOUT;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// The longest wait before a peer of `-connect` is dialled again.
const LONGEST_REDIAL_WAIT: Duration = Duration::from_secs(5);

/// A pool whose operator names the peers.
fn operator_pool() -> PeerPool {
    let options = PoolOptions {
        chain: ChainName::Regtest,
        outbound_peers: NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(2),
        handshake_timeout: HANDSHAKE_TIMEOUT,
        start_height: 0,
    };
    let mut pool = PeerPool::new(options, AddressBook::new(), CandidateOrder::OperatorFirst);
    pool.redial_named_peers_for_ever();
    pool
}

/// A host of this computer that counts who comes, and its address.
fn local_host() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn has_been_called(listener: &TcpListener) -> bool {
    match listener.accept() {
        Ok(_) => true,
        Err(error) => {
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            false
        }
    }
}

/// The name of this computer, at the port of `address`.
fn local_name(address: SocketAddr) -> (String, NodeToDial) {
    let port = address.port();
    let node = NodeToDial {
        host: NodeHost::Name("localhost".to_owned()),
        port,
    };
    (format!("localhost:{port}"), node)
}

/// A peer dialled as `name`, whose thread has not found where it is; no thread runs.
fn register_named_peer(pool: &mut PeerPool, name: &str) -> PeerId {
    let peer = pool.register_silent_peer(UNKNOWN_ENDPOINT, ConnectionKind::Manual);
    let running = pool.peers.get_mut(&peer).unwrap();
    running.dialled_name = Some(name.to_owned());
    running.asked_by = AskedBy::Operator;
    peer
}

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

fn place(port: u16) -> PeerEndpoint {
    SocketAddr::from(([203, 0, 114, 9], port)).into()
}

/// The address is dialled first, and has not answered yet when the name is looked up.
#[test]
fn breaking_a_name_that_leads_to_a_peer_being_dialled_opens_no_connection() {
    let (listener, address) = local_host();
    let mut pool = operator_pool();
    let first = pool.register_silent_peer(address, ConnectionKind::Manual);
    let (name, node) = local_name(address);

    pool.command_added_node(name.clone(), node, AddNodeCommand::Add)
        .unwrap();
    let event = pool.next_event(Instant::now() + WITHIN);

    let Some(PeerEvent::ConnectionFailed { error, .. }) = event else {
        panic!("a connection was opened: {event:?}");
    };
    assert_eq!(error, ConnectionError::AlreadyAPeer(address.into()));
    assert!(!has_been_called(&listener));
    assert_eq!(pool.peers.keys().copied().collect::<Vec<_>>(), [first]);
    // The name is that peer's: it is not looked up again as long as it stays.
    assert_eq!(pool.dialled_name_of(first), Some(&name));
}

/// The other way round: the name has been looked up, and its host has not answered yet, when its address is asked for.
#[test]
fn inverse_the_address_that_a_name_is_on_its_way_to_is_not_dialled() {
    let (listener, address) = local_host();
    let mut pool = operator_pool();
    let (name, _) = local_name(address);
    let first = register_named_peer(&mut pool, &name);
    pool.places.take(first, address.into()).unwrap();

    for command in [AddNodeCommand::OneTry, AddNodeCommand::Add] {
        pool.command_added_node(address.to_string(), address, command)
            .unwrap();
    }

    assert_eq!(pool.peers.keys().copied().collect::<Vec<_>>(), [first]);
    assert!(!has_been_called(&listener));
}

/// `-connect` with a name and with its address: the address waits, and is dialled once the peer known by its name has left.
#[test]
fn passing_an_address_of_connect_waits_for_the_peer_known_by_its_name_to_leave() {
    let (_listener, address) = local_host();
    let mut pool = operator_pool();
    let (name, _) = local_name(address);
    let first = register_named_peer(&mut pool, &name);
    pool.places.take(first, address.into()).unwrap();
    pool.book.add_operator_address(address);

    pool.fill_connections();

    assert_eq!(pool.peers.len(), 1);
    pool.drop_peer(first, DropCause::OperatorRequest);
    assert!(!pool.places.is_taken(address.into()));
    let due = pool.named_peer_due(Instant::now() + LONGEST_REDIAL_WAIT);
    assert_eq!(due, Some(address.into()));
}

/// Dials a host that has `addresses`, for `peer`.
fn dial_a_host_at(
    pool: &PeerPool,
    peer: PeerId,
    addresses: &[SocketAddr],
) -> Result<PeerLink, ConnectionError> {
    let transport = TransportChoice::V1Plaintext;
    let context = pool.outbound_context(UNKNOWN_ENDPOINT, ConnectionKind::Manual, transport);
    dial_one_of(
        addresses,
        peer,
        &context,
        &pool.options.link_start(transport),
    )
}

/// A host with two addresses, and a peer at the second: it is that host, and its first address is not called.
#[test]
fn breaking_a_host_that_is_a_peer_at_another_of_its_addresses_is_not_dialled() {
    let (listener, free) = local_host();
    let (_other_listener, taken) = local_host();
    let mut pool = operator_pool();
    pool.register_silent_peer(taken, ConnectionKind::OutboundFullRelay);
    let named = register_named_peer(&mut pool, "node.example");

    let refused = dial_a_host_at(&pool, named, &[free, taken]).err();

    assert_eq!(refused, Some(ConnectionError::AlreadyAPeer(taken.into())));
    assert!(!has_been_called(&listener));
    assert_eq!(pool.places.place_of(named), UNKNOWN_ENDPOINT);
}

/// The first address of the host does not answer: the peer is at the second, and the first is free again.
#[test]
fn inverse_a_host_that_answers_at_its_second_address_is_a_peer_there_alone() {
    let (closed_listener, closed) = local_host();
    drop(closed_listener);
    let (_listener, answering) = local_host();
    let mut pool = operator_pool();
    let named = register_named_peer(&mut pool, "node.example");

    let link = dial_a_host_at(&pool, named, &[closed, answering]).unwrap();

    assert_eq!(link.peer_address(), answering);
    assert_eq!(pool.places.place_of(named), answering);
    assert!(!pool.places.is_taken(closed.into()));
}

/// Two names of one host: the peer keeps the first, which would else be looked up again, and take it back, for ever.
#[test]
fn neutral_a_second_name_does_not_take_the_place_of_the_first() {
    let (listener, address) = local_host();
    let mut pool = operator_pool();
    let first = register_named_peer(&mut pool, "node.example");
    pool.places.take(first, address.into()).unwrap();
    let (name, node) = local_name(address);

    pool.command_added_node(name, node, AddNodeCommand::OneTry)
        .unwrap();
    pool.next_event(Instant::now() + WITHIN).unwrap();

    assert_eq!(pool.peers.len(), 1);
    assert_eq!(
        pool.dialled_name_of(first),
        Some(&"node.example".to_owned())
    );
    assert!(!has_been_called(&listener));
}

/// The peers the pool picks are on other networks than the one a name led to, from the moment it is found.
#[test]
fn derived_the_network_a_name_leads_to_is_used_from_then_on() {
    let mut pool = operator_pool();
    let named = register_named_peer(&mut pool, "node.example");
    let group = place(8_333).host().net_group();
    assert!(!pool.used_net_groups().contains(&group));

    pool.places.take(named, place(8_333)).unwrap();

    assert!(pool.used_net_groups().contains(&group));
}

/// The operator writes the address of a peer inside the sixth version: it is that peer, shown as connected and not dialled.
#[test]
fn neutral_a_peer_added_by_its_mapped_address_is_connected_already() {
    let mut pool = operator_pool();
    let first = pool.register_connected_peer(place(8_333), ConnectionKind::Manual);
    let mapped: SocketAddr = "[::ffff:203.0.114.9]:8333".parse().unwrap();

    pool.command_added_node(mapped.to_string(), mapped, AddNodeCommand::Add)
        .unwrap();

    assert_eq!(pool.peers.keys().copied().collect::<Vec<_>>(), [first]);
    let shown = pool.added_node_infos();
    let connection = shown.first().unwrap().connection.as_ref().unwrap();
    assert_eq!(connection.address, place(8_333));
}

/// Two threads that ask at once: one goes, and the other hears that it is not alone.
#[test]
fn passing_of_two_peers_that_ask_for_one_place_the_first_has_it() {
    let places = PeerPlaces::default();
    places.enter(peer(1), UNKNOWN_ENDPOINT);
    places.enter(peer(2), UNKNOWN_ENDPOINT);

    assert_eq!(places.take(peer(1), place(1)), Ok(()));
    assert_eq!(places.take(peer(2), place(1)), Err(PlaceRefused));
    // Its own place is refused to nobody: a connection is tried again in the older transport.
    assert_eq!(places.take(peer(1), place(1)), Ok(()));
    assert_eq!(places.take(peer(2), place(2)), Ok(()));
    assert_eq!(places.other_peer_at(place(1), peer(2)), Some(peer(1)));
    assert_eq!(places.other_peer_at(place(1), peer(1)), None);
}

/// The pool leaves a peer while its name is looked up: its thread, which does not know it yet, holds no place for ever.
#[test]
fn breaking_a_peer_that_has_left_takes_no_place() {
    let places = PeerPlaces::default();
    places.enter(peer(1), UNKNOWN_ENDPOINT);
    places.leave(peer(1));

    assert_eq!(places.take(peer(1), place(1)), Err(PlaceRefused));

    assert!(!places.is_taken(place(1)));
}

/// Behind a proxy, the node never knows where its names lead: two of them are two peers.
#[test]
fn neutral_two_peers_nobody_knows_the_place_of_are_not_one() {
    let places = PeerPlaces::default();
    places.enter(peer(1), UNKNOWN_ENDPOINT);
    places.enter(peer(2), UNKNOWN_ENDPOINT);

    assert!(!places.is_taken(UNKNOWN_ENDPOINT));
    assert_eq!(places.other_peer_at(UNKNOWN_ENDPOINT, peer(1)), None);
}

/// One node, written as an address of the fourth version or as the same inside the sixth.
#[test]
fn derived_an_address_mapped_into_the_sixth_version_is_the_same_place() {
    let places = PeerPlaces::default();
    let mapped: SocketAddr = "[::ffff:203.0.114.9]:1".parse().unwrap();
    places.enter(peer(1), mapped.into());

    assert!(places.is_taken(place(1)));
    assert_eq!(places.place_of(peer(1)), place(1));
}
