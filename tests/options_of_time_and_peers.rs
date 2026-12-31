//! The options that change the clock, the rules of a test chain, and what the node takes from those who call it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use bitcoin::hex::FromHex;
use bitcoin2050::handshake::{HandshakeOffer, NODE_SERVICES, complete_handshake_with};
use bitcoin2050::peer::{PeerLink, TransportChoice};
use bitcoin2050::tx_relay::TransactionRelayMode;
use bitcoin2050::user_agent::OwnUserAgent;
use bitcoin2050_p2p::network::Network as PeerNetwork;
use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);
const NOBODYS_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ALONE: &str = "-connect=0";
/// A time of the day, long after the first block of the chain.
const NOON: u32 = 1_700_000_000;
const SECONDS_PER_DAY: u32 = 86_400;
const SECONDS_PER_HOUR: u32 = 3_600;
/// The blocks of one period of the difficulty, on regtest.
const PERIOD: u32 = 144;

fn mine(node: &mut Daemon, block_count: u32) -> Vec<Value> {
    let hashes = node.expect("generatetoaddress", &json!([block_count, NOBODYS_ADDRESS]));
    hashes.as_array().unwrap().clone()
}

fn clock_at(time: u32) -> String {
    format!("-mocktime={time}")
}

/// The clock and the rules of a network that others follow are nobody's to change.
#[test]
fn breaking_the_clock_and_the_rules_of_a_real_network_stay() {
    let cases = [
        ("-mocktime=1", "regtest only"),
        ("-test=bip94", "can only be used with regtest"),
        ("-testactivationheight=segwit@5", "may not be used on"),
    ];
    for network in [Network::Mainnet, Network::Testnet4, Network::Signet] {
        for (option, reason) in cases {
            let directory = fresh_directory("real-network");
            let refusal = refusal_to_start(network, &directory, &[ALONE, option]);
            std::fs::remove_dir_all(&directory).unwrap();
            assert!(refusal.contains(reason), "{network:?} {option}: {refusal}");
        }
    }
}

#[test]
fn passing_a_clock_stopped_from_the_start_dates_the_blocks() {
    let mut node = Daemon::start_with("clock-from-the-start", &[ALONE, &clock_at(NOON)]);

    let mined = mine(&mut node, 1);

    let header = node.expect("getblockheader", &json!([mined[0]]));
    assert_eq!(header["time"], json!(NOON));
}

/// What the node says of a first block of a period dated two hours before the last one of the period before.
fn verdict_on_a_period_begun_early(name: &str, options: &[&str]) -> Value {
    let mut node = Daemon::start_with(name, options);
    node.expect("setmocktime", &json!([NOON]));
    mine(&mut node, PERIOD - 2);
    node.expect("setmocktime", &json!([NOON + 2 * SECONDS_PER_HOUR]));
    mine(&mut node, 1);
    let mined = mine(&mut node, 1);
    let height = node.expect("getblockcount", &json!([]));
    assert_eq!(height, json!(PERIOD));
    let text = node.expect("getblock", &json!([mined[0], 0]));
    let bytes = Vec::<u8>::from_hex(text.as_str().unwrap()).unwrap();
    let mut early: bitcoin::Block = bitcoin::consensus::deserialize(&bytes).unwrap();
    // Later than most of the blocks before it, as every chain asks.
    early.header.time = NOON + PERIOD;
    let target = early.header.target();
    while early.header.validate_pow(target).is_err() {
        early.header.nonce += 1;
    }
    let given = bitcoin::consensus::encode::serialize_hex(&early);
    node.expect("submitblock", &json!([given]))
}

#[test]
fn passing_the_rule_of_testnet4_on_time_holds_when_it_is_asked_for() {
    let verdict = verdict_on_a_period_begun_early("rule-asked", &[ALONE, "-test=bip94"]);
    assert_eq!(verdict, "time-timewarp-attack");
}

/// The block is as good as the one it stands beside: the first there stays the tip.
#[test]
fn neutral_the_rule_of_testnet4_on_time_is_not_that_of_a_test_chain() {
    let verdict = verdict_on_a_period_begun_early("rule-not-asked", &[ALONE]);
    assert_eq!(verdict, "inconclusive");
}

#[test]
fn passing_an_older_tip_ends_the_initial_download_when_it_is_asked_for() {
    let mut node = Daemon::start_with("tip-age", &[ALONE, &clock_at(NOON)]);
    mine(&mut node, 1);
    let two_days_later = clock_at(NOON + 2 * SECONDS_PER_DAY);
    let three_days = format!("-maxtipage={}", 3 * SECONDS_PER_DAY);
    let mut is_downloading = |options: &[&str]| {
        node.restart(options);
        let chain = node.expect("getblockchaininfo", &json!([]));
        chain["initialblockdownload"].clone()
    };

    assert_eq!(is_downloading(&[ALONE, &two_days_later]), json!(true));
    let with_the_option = is_downloading(&[ALONE, &two_days_later, &three_days]);
    assert_eq!(with_the_option, json!(false));
}

fn listening_node(name: &str, option: &str) -> (Daemon, SocketAddr) {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let node = Daemon::start_with(name, &["-listen=1", &bind, ALONE, option]);
    (node, SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

/// Whether the node keeps a peer that calls it and wants its payments: it shows the peer once it has decided.
fn keeps_a_peer_that_relays(name: &str, option: &str) -> bool {
    let (mut node, address) = listening_node(name, option);
    let choice = TransportChoice::V1Plaintext;
    let mut link = PeerLink::connect_with(address, PeerNetwork::Regtest, WITHIN, choice).unwrap();
    let offer = HandshakeOffer {
        services: NODE_SERVICES,
        transaction_relay: TransactionRelayMode::Enabled,
        user_agent: OwnUserAgent::default(),
    };
    if complete_handshake_with(&mut link, 0, WITHIN, offer).is_err() {
        return false;
    }
    let called_at = Instant::now();
    while called_at.elapsed() < WITHIN {
        if !node.greeted_peers().is_empty() {
            return true;
        }
        let next_look = bitcoin2050::clock::Instant::now() + POLL;
        if link.receive_before(next_look).is_err() {
            return false;
        }
    }
    panic!("the node neither shows its peer nor leaves it");
}

#[test]
fn inverse_no_place_for_the_peers_that_relay_when_none_is_given() {
    assert!(keeps_a_peer_that_relays(
        "relay-places",
        "-inboundrelaypercent=100"
    ));
    assert!(!keeps_a_peer_that_relays(
        "no-relay-place",
        "-inboundrelaypercent=0"
    ));
}

#[test]
fn derived_a_caller_that_says_nothing_is_left_after_the_time_given() {
    let (_node, address) = listening_node("silent-caller", "-peertimeout=1");
    let mut silent = TcpStream::connect(address).unwrap();
    silent.set_read_timeout(Some(WITHIN)).unwrap();
    let called_at = Instant::now();

    let read = silent.read(&mut [0; 1]);

    assert!(!matches!(read, Ok(1..)), "{read:?}");
    // A minute is what it has without the option.
    assert!(called_at.elapsed() < WITHIN / 2);
}

#[test]
fn breaking_no_time_at_all_for_the_peers_is_refused() {
    let directory = fresh_directory("no-peer-timeout");
    let refusal = refusal_to_start(Network::Regtest, &directory, &[ALONE, "-peertimeout=0"]);
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(
        refusal.contains("peertimeout must be a positive integer."),
        "{refusal}"
    );
}
