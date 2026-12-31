//! Who the archive's keeper samples: only the addresses the operator names with `--archive-peer`. A
//! peer of the network cannot add itself.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use std::net::SocketAddr;

use bitcoin2050::arguments::parse_arguments;

const FIRST_ARCHIVE: &str = "127.0.0.1:47801";
const SECOND_ARCHIVE: &str = "127.0.0.1:47802";

/// The addresses the keeper would sample, for a partial archive started with `peers`.
fn sampled_addresses(peers: &[&str]) -> Vec<SocketAddr> {
    let mut words = vec![
        "--chain",
        "main",
        "--state-file",
        "/data/utxo-set.bin",
        "--prune",
        "550",
        "--archive-classes",
        "40:3",
        "--archive-budget",
        "19073",
        "--peer",
        SECOND_ARCHIVE,
    ];
    for peer in peers {
        words.extend(["--archive-peer", peer]);
    }
    let line: Vec<String> = words.into_iter().map(str::to_owned).collect();
    parse_arguments(&line).unwrap().archive_network.peers
}

#[test]
fn passing_two_archives_are_both_sampled() {
    let sampled = sampled_addresses(&[FIRST_ARCHIVE, SECOND_ARCHIVE]);

    let named = [FIRST_ARCHIVE, SECOND_ARCHIVE].map(|text| text.parse().unwrap());
    assert_eq!(sampled, named);
}

/// An ordinary peer, here the one of `--peer`, is never sampled for the archive's count.
#[test]
fn neutral_an_ordinary_peer_is_never_sampled() {
    assert_eq!(sampled_addresses(&[]), []);
}
