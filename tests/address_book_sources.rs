//! What one source of addresses can do to the book: it held the whole book, first come, first
//! served.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050::address::{GossipedAddress, NetworkAddress};
use bitcoin2050::address_book::{
    AddressBook, AdmissionOutcome, CandidateSelection, FailureCount, GroupRule,
    MAX_CANDIDATE_ADDRESSES,
};
use bitcoin2050::clock::Instant;
use bitcoin2050_p2p::message::ServiceFlags;

const PORT: u16 = 8_333;
/// The peer that tells of every address it can make up.
const STRANGER: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 1, 1));
/// What the peers of one group reach of the book: 64 buckets of its 1,024.
const PLACES_OF_ONE_GROUP: usize = MAX_CANDIDATE_ADDRESSES / 16;
const SECONDS_PER_DAY: u32 = 86_400;

fn seconds_now() -> u32 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    u32::try_from(since_epoch.as_secs()).unwrap()
}

fn seen_days_ago(address: Ipv4Addr, days: u32) -> GossipedAddress {
    GossipedAddress {
        time_seconds: seconds_now() - days * SECONDS_PER_DAY,
        services: ServiceFlags::NETWORK.union(ServiceFlags::WITNESS),
        address: NetworkAddress::Ipv4(address),
        port: PORT,
    }
}

/// The `number`-th address made up: every one routable, over 25,000 groups.
fn made_up(number: u32) -> GossipedAddress {
    let [_, high, middle, low] = number.wrapping_mul(7_919).to_be_bytes();
    let first = u8::try_from(20 + number % 100).unwrap();
    seen_days_ago(Ipv4Addr::new(first, high, middle, low), 1)
}

/// An honest peer, alone in its group, telling of an address alone in its own.
fn honest_address(number: u8) -> (GossipedAddress, IpAddr) {
    let address = seen_days_ago(Ipv4Addr::new(150, number, 0, 1), 1);
    (address, IpAddr::V4(Ipv4Addr::new(160, number, 0, 1)))
}

fn flooded_by_a_stranger(told_count: u32) -> (AddressBook, usize) {
    let mut book = AddressBook::new();
    let mut added_count = 0;
    for number in 0..told_count {
        let outcome = book.add_address_heard_from(&made_up(number), STRANGER);
        added_count += usize::from(outcome == AdmissionOutcome::Added);
    }
    (book, added_count)
}

#[test]
fn passing_an_address_told_by_a_peer_is_a_candidate() {
    let (address, source) = honest_address(1);
    let mut book = AddressBook::new();

    let outcome = book.add_address_heard_from(&address, source);

    assert_eq!(outcome, AdmissionOutcome::Added);
    assert_eq!(book.candidate_count(), 1);
}

/// Three times the book's capacity told by one stranger: a sixteenth of it is the most it holds,
/// and honest addresses still come in.
#[test]
fn breaking_one_source_never_holds_more_than_a_sixteenth_of_the_book() {
    let told_count = u32::try_from(MAX_CANDIDATE_ADDRESSES * 3).unwrap();
    let (mut book, added_count) = flooded_by_a_stranger(told_count);

    assert!(added_count <= PLACES_OF_ONE_GROUP, "{added_count}");
    assert_eq!(book.candidate_count(), added_count);
    let mut honest_count = 0;
    for number in 0..200 {
        let (address, source) = honest_address(number);
        let outcome = book.add_address_heard_from(&address, source);
        honest_count += usize::from(outcome == AdmissionOutcome::Added);
    }
    // A place in sixteen is the stranger's.
    assert!(honest_count >= 160, "{honest_count} of 200");
}

/// An address already there is not pushed out by the ones that would take its place.
#[test]
fn neutral_the_addresses_there_first_stay() {
    let mut book = AddressBook::new();
    let mut first_ones = Vec::new();
    for number in 0..100 {
        let (address, source) = honest_address(number);
        if book.add_address_heard_from(&address, source) == AdmissionOutcome::Added {
            first_ones.push(address);
        }
    }
    assert!(first_ones.len() > 90, "{} of 100", first_ones.len());

    for number in 0..u32::try_from(MAX_CANDIDATE_ADDRESSES).unwrap() {
        book.add_address_heard_from(&made_up(number), STRANGER);
    }

    for address in first_ones {
        let again = book.add_address_heard_from(&address, STRANGER);
        assert_eq!(again, AdmissionOutcome::AlreadyKnown);
    }
}

/// The places come back: a book full of addresses nobody saw for two months takes new ones in their
/// stead.
#[test]
fn inverse_an_address_not_seen_for_a_month_gives_its_place_up() {
    let mut book = AddressBook::new();
    let two_months_old = |number: u32| GossipedAddress {
        time_seconds: seconds_now() - 60 * SECONDS_PER_DAY,
        ..made_up(number)
    };
    for number in 0..50_000 {
        book.add_address_heard_from(&two_months_old(number), STRANGER);
    }
    let old_count = book.candidate_count();

    let mut refused_count = 0;
    for number in 50_000..52_000 {
        let outcome = book.add_address_heard_from(&made_up(number), STRANGER);
        refused_count += usize::from(outcome == AdmissionOutcome::PlaceTaken);
    }

    // Two of the new ones may still be given the same place.
    assert!(refused_count < 600, "{refused_count} of 2,000 refused");
    assert!(book.candidate_count() <= PLACES_OF_ONE_GROUP);
    assert!(book.candidate_count() >= old_count);
}

/// Three failures without an answer, a success elsewhere between them, make an address of no use;
/// without a success anywhere, none is blamed.
#[test]
fn derived_a_node_without_a_network_blames_no_address() {
    let tried_after_failures = |has_a_success_between: bool| {
        let mut book = AddressBook::new();
        let (address, source) = honest_address(1);
        assert_eq!(
            book.add_address_heard_from(&address, source),
            AdmissionOutcome::Added
        );
        let reached = SocketAddr::from(([150, 200, 0, 1], PORT));
        let started = Instant::now();
        let no_group = HashSet::new();
        for hour in 1..=4 {
            let selection = CandidateSelection {
                groups: GroupRule::Distinct(&no_group),
                is_own_address: &|_address| false,
                now: started + Duration::from_hours(hour),
                blocks_needed: None,
                failures: FailureCount::Counted,
            };
            let drawn = book.take_candidate(&selection).unwrap();
            book.return_candidate(drawn);
            if has_a_success_between {
                book.mark_tried_at(
                    reached,
                    started + Duration::from_hours(hour) + Duration::from_mins(1),
                );
            }
        }
        let drawn = SocketAddr::from(([150, 1, 0, 1], PORT));
        book.is_of_no_use(&drawn.into(), started + Duration::from_hours(10))
    };

    assert!(tried_after_failures(true));
    assert!(!tried_after_failures(false));
}
