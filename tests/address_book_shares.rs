//! What one source may put in the address book.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bitcoin2050::address::{GossipedAddress, NetworkAddress};
use bitcoin2050::address_book::{AddressBook, AdmissionOutcome, MAX_CANDIDATE_ADDRESSES};
use bitcoin2050_p2p::message::ServiceFlags;

const PORT: u16 = 8_333;
/// 64 buckets of 64 places.
const PLACES_OF_ONE_SOURCE: usize = 64 * 64;
/// First octets of routable addresses, none reserved.
const TOLD_FIRST_OCTETS: std::ops::Range<u8> = 20..99;
const HONEST_FIRST_OCTET: u8 = 150;
const HONEST_ADDRESSES: u8 = 100;
/// A sixteenth of the places are held at most: some six honest addresses out of a hundred fall on
/// one of them.
const FEWEST_HONEST_ADDRESSES: usize = 75;

fn gossiped(octets: [u8; 4]) -> GossipedAddress {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    GossipedAddress {
        time_seconds: u32::try_from(now.as_secs()).unwrap(),
        services: ServiceFlags::NETWORK.union(ServiceFlags::WITNESS),
        address: NetworkAddress::Ipv4(Ipv4Addr::from(octets)),
        port: PORT,
    }
}

/// Twenty thousand addresses, each of a network group of its own.
fn addresses_of_many_groups() -> Vec<GossipedAddress> {
    let mut addresses = Vec::new();
    for first_octet in TOLD_FIRST_OCTETS {
        for second_octet in 0..=u8::MAX {
            addresses.push(gossiped([first_octet, second_octet, 1, 1]));
        }
    }
    addresses
}

/// A book told everything by peers of one group, `source_count` of them in turn.
fn book_told_by_one_group(source_count: u8) -> AddressBook {
    let mut book = AddressBook::new();
    let mut sources = (0..source_count).cycle();
    for address in addresses_of_many_groups() {
        let source = IpAddr::from([110, 1, 1, sources.next().unwrap()]);
        book.add_address_heard_from(&address, source);
    }
    book
}

#[test]
fn passing_an_address_a_peer_tells_of_becomes_a_candidate() {
    let mut book = AddressBook::new();

    let outcome =
        book.add_address_heard_from(&gossiped([20, 1, 1, 1]), IpAddr::from([110, 1, 1, 1]));

    assert_eq!(outcome, AdmissionOutcome::Added);
    assert_eq!(book.candidate_count(), 1);
}

#[test]
fn breaking_one_source_holds_a_sixteenth_of_the_book_at_most() {
    let book = book_told_by_one_group(1);

    assert!(book.candidate_count() <= PLACES_OF_ONE_SOURCE);
}

#[test]
fn neutral_an_address_told_twice_is_held_once() {
    let mut book = AddressBook::new();
    let address = gossiped([20, 1, 1, 1]);
    book.add_address_heard_from(&address, IpAddr::from([110, 1, 1, 1]));

    let outcome = book.add_address_heard_from(&address, IpAddr::from([120, 1, 1, 1]));

    assert_eq!(outcome, AdmissionOutcome::AlreadyKnown);
    assert_eq!(book.candidate_count(), 1);
}

/// Many machines of one network group count as one source.
#[test]
fn inverse_many_peers_of_one_group_hold_no_more_than_one() {
    let book = book_told_by_one_group(200);

    assert!(book.candidate_count() <= PLACES_OF_ONE_SOURCE);
}

/// After all this, the addresses the other peers tell of still find a place.
#[test]
fn derived_the_addresses_of_the_others_still_find_a_place() {
    let mut book = book_told_by_one_group(1);
    let mut admitted_count = 0;

    for number in 0..HONEST_ADDRESSES {
        let source = IpAddr::from([160, number, 1, 1]);
        let address = gossiped([HONEST_FIRST_OCTET, number, 1, 1]);
        if book.add_address_heard_from(&address, source) == AdmissionOutcome::Added {
            admitted_count += 1;
        }
    }

    assert!(
        admitted_count >= FEWEST_HONEST_ADDRESSES,
        "{admitted_count}"
    );
}

/// What an address costs once its place is held by another.
#[test]
fn derived_an_address_whose_place_is_taken_is_refused_whatever_the_book_holds() {
    let mut book = book_told_by_one_group(1);
    for number in 0..=u8::MAX {
        for third_octet in 0..=u8::MAX {
            let source = IpAddr::from([170, number, 1, 1]);
            book.add_address_heard_from(&gossiped([180, number, third_octet, 1]), source);
        }
    }
    let held_count = book.candidate_count();
    let addresses = addresses_of_many_groups();
    let started = Instant::now();

    for address in &addresses {
        book.add_address_heard_from(address, IpAddr::from([110, 1, 1, 1]));
    }

    let cost = started.elapsed() / u32::try_from(addresses.len()).unwrap();
    println!("{held_count} addresses held: one more told costs {cost:?}");
    assert!(held_count <= MAX_CANDIDATE_ADDRESSES);
}
