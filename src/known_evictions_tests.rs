//! The peers that nodes keep when they have no room left, and those they may leave: every case, whatever the order the peers are listed in.
//! Where these values come from is in the `NOTICE` file at the root.

use serde_json::Value;

use super::*;
use crate::random::NodeRandom;

const KEPT_CASE_COUNT: usize = 32;
/// The orders that each case is tried in.
const SEEDS: std::ops::Range<u64> = 0..10;
const MOST_PEERS: u64 = 200;
/// From this number of peers on, one can always be left; up to the other, none can.
const ALWAYS_ONE_FROM: u64 = 29;
const NEVER_ONE_TO: u64 = 20;

/// A peer of which nothing is known but what chance gives it.
fn some_peer(number: u64, random: &mut NodeRandom) -> EvictionCandidate {
    let networks = [
        CandidateNetwork::Ipv4,
        CandidateNetwork::Ipv6,
        CandidateNetwork::Onion,
        CandidateNetwork::I2p,
        CandidateNetwork::Cjdns,
    ];
    let network = usize::try_from(random.random_range(5)).unwrap();
    EvictionCandidate {
        peer: PeerId::for_tests(number),
        connected_at_micros: random.random_range(100),
        min_ping: Some(Duration::from_micros(random.random_range(100))),
        last_block_time_seconds: random.random_range(100),
        last_transaction_time_seconds: random.random_range(100),
        has_wanted_services: random.random_range(2) == 1,
        relays_transactions: random.random_range(2) == 1,
        has_bloom_filter: random.random_range(2) == 1,
        keyed_net_group: random.random_range(100),
        is_preferred_for_eviction: random.random_range(2) == 1,
        is_local: random.random_range(2) == 1,
        network: networks[network],
        has_noban_permission: false,
        direction: CandidateDirection::Inbound,
    }
}

fn network_named(name: &Value) -> CandidateNetwork {
    match name.as_str().unwrap() {
        "IPV4" => CandidateNetwork::Ipv4,
        "IPV6" => CandidateNetwork::Ipv6,
        "ONION" => CandidateNetwork::Onion,
        "I2P" => CandidateNetwork::I2p,
        other => {
            assert_eq!(other, "CJDNS");
            CandidateNetwork::Cjdns
        }
    }
}

fn has_peer(candidates: &[EvictionCandidate], number: &Value) -> bool {
    let peer = PeerId::for_tests(number.as_u64().unwrap());
    candidates.iter().any(|candidate| candidate.peer == peer)
}

#[test]
fn passing_every_known_peer_is_kept_for_its_network_or_for_its_age() {
    let json = include_str!("../tests/data/reference/peers_kept.json");
    let cases: Vec<Value> = serde_json::from_str(json).unwrap();
    assert_eq!(cases.len(), KEPT_CASE_COUNT);
    for (case, seed) in cases
        .iter()
        .flat_map(|case| SEEDS.map(move |seed| (case, seed)))
    {
        let mut random = NodeRandom::seeded(seed);
        let mut candidates = Vec::new();
        for (number, listed) in (0..).zip(case["peers"].as_array().unwrap()) {
            let mut candidate = some_peer(number, &mut random);
            if let Some(connected_at) = listed[0].as_u64() {
                candidate.connected_at_micros = connected_at;
            }
            candidate.is_local = listed[1].as_bool().unwrap();
            candidate.network = network_named(&listed[2]);
            candidates.push(candidate);
        }
        random.shuffle(&mut candidates);
        let left_count = candidates.len().div_ceil(2);
        protect_by_ratio(&mut candidates);
        assert_eq!(candidates.len(), left_count, "{case}");
        for kept in case["kept"].as_array().unwrap() {
            assert!(
                !has_peer(&candidates, kept),
                "{kept} is left of {case}, order {seed}"
            );
        }
        for other in case["others"].as_array().unwrap() {
            assert!(
                has_peer(&candidates, other),
                "{other} is kept of {case}, order {seed}"
            );
        }
    }
}

/// What makes the first peers of a list the best ones, and how many of them are never left.
type Merit = (fn(&mut EvictionCandidate, u64, u64), u64);

const MERITS: [Merit; 7] = [
    (
        |peer, number, count| peer.keyed_net_group = count - number,
        4,
    ),
    (
        |peer, number, _count| peer.min_ping = Some(Duration::from_micros(number)),
        8,
    ),
    (
        |peer, number, count| peer.last_transaction_time_seconds = count - number,
        4,
    ),
    (
        |peer, number, count| {
            peer.last_block_time_seconds = count - number;
            if number <= 7 {
                peer.relays_transactions = false;
                peer.has_wanted_services = true;
            }
        },
        12,
    ),
    (
        |peer, number, count| peer.last_block_time_seconds = count - number,
        4,
    ),
    (
        |peer, number, count| {
            peer.keyed_net_group = count - number;
            peer.min_ping = Some(Duration::from_micros(number));
            peer.last_transaction_time_seconds = count - number;
            peer.last_block_time_seconds = count - number;
        },
        20,
    ),
    (|_peer, _number, _count| {}, 0),
];

#[test]
fn breaking_the_best_peers_of_each_merit_are_never_left() {
    for count in 0..MOST_PEERS {
        for (is_the_best, kept_count) in MERITS {
            let mut random = NodeRandom::seeded(count);
            let mut candidates = Vec::new();
            for number in 0..count {
                let mut candidate = some_peer(number, &mut random);
                is_the_best(&mut candidate, number, count);
                candidates.push(candidate);
            }
            random.shuffle(&mut candidates);
            let left = select_peer_to_evict(candidates);
            if let Some(peer) = left {
                assert!(peer.number() >= kept_count, "{} of {count}", peer.number());
            }
            if count >= ALWAYS_ONE_FROM {
                assert_ne!(left, None, "{count}");
            }
            if count <= NEVER_ONE_TO {
                assert_eq!(left, None, "{count}");
            }
        }
    }
}
