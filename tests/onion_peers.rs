//! The onion services among the peers: kept, drawn, written and dialled as the networks the node
//! reaches say.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin2050::address::{GossipedAddress, NetworkAddress};
use bitcoin2050::address_book::{
    AddressBook, AdmissionOutcome, CandidateSelection, FailureCount, GroupRule,
};
use bitcoin2050::chain::ChainName;
use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050::onion_address::OnionAddress;
use bitcoin2050::peer::PeerError;
use bitcoin2050::peer_endpoint::{
    OnionEndpoint, PeerEndpoint, PeerHost, PeerNetwork, ReachableNetworks,
};
use bitcoin2050::peer_pool::{CandidateOrder, ConnectionError, PeerPool, PoolOptions};
use bitcoin2050::peers_file::{decode_peers_file, encode_peers_file};
use bitcoin2050::siphash::SipHashKey;
use bitcoin2050_block_files::NetworkMagic;

/// The teller of every address, on the Internet.
const TELLER: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);
const WITHIN: Duration = Duration::from_secs(60);

/// The `number`-th onion service, whose key starts with the four same bits as every other.
fn onion(number: u8) -> PeerEndpoint {
    let mut key = [0x55; 32];
    key[31] = number;
    PeerEndpoint::Onion(OnionEndpoint {
        address: OnionAddress::from_public_key(key),
        port: 8_333,
    })
}

fn internet(number: u8) -> PeerEndpoint {
    SocketAddr::from(([11, number, 0, 1], 8_333)).into()
}

fn told(endpoint: PeerEndpoint) -> GossipedAddress {
    GossipedAddress {
        time_seconds: 1_798_000_000,
        services: REQUIRED_PEER_SERVICES,
        address: endpoint.network_address(),
        port: endpoint.port(),
    }
}

/// A book whose places are the same at every run: under a secret key, two services of one group drew the
/// same place once in sixty-four, and the second was not kept.
fn empty_book() -> AddressBook {
    AddressBook::new().with_place_key(SipHashKey {
        first_half: 1,
        second_half: 2,
    })
}

fn book_reaching(networks: ReachableNetworks) -> AddressBook {
    let mut book = empty_book();
    book.reach(networks);
    book
}

fn selection() -> CandidateSelection<'static> {
    CandidateSelection {
        groups: GroupRule::Any,
        is_own_address: &|_| false,
        now: Instant::now(),
        blocks_needed: None,
        failures: FailureCount::Ignored,
    }
}

#[test]
fn passing_an_onion_service_told_of_is_kept_and_drawn_once_tor_is_reached() {
    let mut book = book_reaching(ReachableNetworks::default().with(PeerNetwork::Onion));

    let outcome = book.add_address_heard_from(&told(onion(1)), std::net::IpAddr::V4(TELLER));

    assert_eq!(outcome, AdmissionOutcome::Added);
    assert_eq!(book.table_sizes().onion.new, 1);
    let shared = book.addresses_to_share();
    assert_eq!(shared[0].address, told(onion(1)).address);
    assert_eq!(book.take_candidate(&selection()), Some(onion(1)));
    book.mark_tried(onion(1));
    assert_eq!(book.table_sizes().onion.tried, 1);
}

/// An address of another network than those reached is neither kept when told nor drawn when kept.
#[test]
fn breaking_a_network_out_of_reach_gives_no_peer() {
    let only_tor = ReachableNetworks::none().with(PeerNetwork::Onion);
    let mut book = book_reaching(only_tor);

    assert_eq!(
        book.add_gossiped_address(&told(internet(1))),
        AdmissionOutcome::OtherNetwork
    );
    // First, or one of the others may hold its place in the book, drawn at random.
    assert_eq!(
        book.add_remembered_address(&told(onion(1))),
        AdmissionOutcome::Added
    );
    for number in 1..=200 {
        book.add_remembered_address(&told(internet(number)));
    }

    assert_eq!(book.take_candidate(&selection()), Some(onion(1)));
    assert_eq!(book.take_candidate(&selection()), None);
    assert_eq!(book.take_candidate_for_feeler(&selection()), None);
    assert!(!book.has_reachable_candidate());
}

/// The peers file keeps the onion services read while Tor is out of reach, for a later run.
#[test]
fn neutral_the_peers_file_keeps_what_the_node_does_not_reach_today() {
    let written = [internet(1), onion(1), internet(2), onion(2)];
    let contents = encode_peers_file(NetworkMagic::MAINNET, &written, 1_798_000_000);
    let mut book = empty_book();

    for gossiped in decode_peers_file(&contents, NetworkMagic::MAINNET).unwrap() {
        assert_eq!(
            book.add_remembered_address(&gossiped),
            AdmissionOutcome::Added
        );
    }

    assert_eq!(book.addresses_to_remember(), written);
    let mut drawn = Vec::new();
    while let Some(candidate) = book.take_candidate(&selection()) {
        drawn.push(candidate.network());
    }
    assert_eq!(drawn, [PeerNetwork::Ipv4, PeerNetwork::Ipv4]);
}

/// A network reached again gives its addresses back, and one named alone gives only its own.
#[test]
fn inverse_a_network_reached_again_gives_its_addresses_back() {
    let mut book = book_reaching(ReachableNetworks::all());
    book.add_gossiped_address(&told(onion(1)));
    book.add_gossiped_address(&told(internet(1)));

    book.reach(ReachableNetworks::default());
    assert!(!book.may_draw_from(PeerNetwork::Onion));
    assert_eq!(
        book.take_candidate_of(PeerNetwork::Onion, &selection()),
        None
    );

    book.reach(ReachableNetworks::all());
    assert!(book.may_draw_from(PeerNetwork::Onion));
    let drawn = book.take_candidate_of(PeerNetwork::Onion, &selection());
    assert_eq!(drawn, Some(onion(1)));
}

/// The group of an onion service tells nothing of who holds it: several of one group may be dialled
/// at once, where one IPv4 peer of a group keeps the others out. Without a way to Tor, each fails
/// with its reason and none is dialled on the Internet.
#[test]
fn derived_onion_services_of_one_group_are_dialled_together() {
    let options = PoolOptions {
        chain: ChainName::Regtest,
        outbound_peers: NonZeroUsize::new(4).unwrap(),
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(5),
        start_height: 0,
    };
    let mut book = book_reaching(ReachableNetworks::all());
    let mut groups = HashSet::new();
    for number in 1..=4 {
        book.add_operator_address(onion(number));
        groups.insert(onion(number).host().net_group());
    }
    assert_eq!(groups.len(), 1);
    let mut pool = PeerPool::new(options, book, CandidateOrder::Random);

    pool.fill_connections();
    let started = Instant::now();
    while pool.dropped_peers().len() < 4 && started.elapsed() < WITHIN {
        pool.next_event(Instant::now() + Duration::from_millis(50));
    }

    assert_eq!(pool.dropped_peers().len(), 4);
    for dropped in pool.dropped_peers() {
        assert_eq!(dropped.address.network(), PeerNetwork::Onion);
        assert_eq!(
            dropped.cause,
            DropCause::Connection(ConnectionError::Connect(PeerError::NoWayToOnions))
        );
    }
}

/// The key travels in `addrv2` as BIP155 writes it.
#[test]
fn derived_an_onion_service_is_gossiped_by_its_key() {
    let PeerHost::Onion(address) = onion(7).host() else {
        panic!("an onion service");
    };

    let expected = NetworkAddress::Other {
        network_id: 4,
        address_bytes: address.public_key().to_vec(),
    };
    assert_eq!(onion(7).network_address(), expected);
}
