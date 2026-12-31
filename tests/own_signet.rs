//! A signet of one's own, on real daemons that a `bitcoin.conf` alone puts on it. No block is mined here: those of
//! `data/own-signet` were, once, on the signet whose challenge is `OP_TRUE`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, fresh_directory};
use serde_json::{Value, json};

/// The first three blocks of the signet of `OP_TRUE`, one a line.
const BLOCKS: &str = include_str!("data/own-signet/blocks-1-to-3.hex");
/// That signet: its challenge, and the directory of its data.
const SIGNET_OF_EVERYONE: (&str, Network) = ("51", Network::OfItsFile("signet-54d26fbd"));
/// The signet of `OP_0`, whose challenge no block satisfies.
const SIGNET_OF_NOBODY: (&str, Network) = ("00", Network::OfItsFile("signet-677b2d71"));
const SIGNET_GENESIS: &str = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";
const PATIENCE: Duration = Duration::from_secs(60);

/// A data directory with this `bitcoin.conf`.
fn directory_with(name: &str, configuration: &str) -> PathBuf {
    let directory = fresh_directory(name);
    std::fs::write(directory.join("bitcoin.conf"), configuration).unwrap();
    directory
}

/// A node that only its file puts on a signet, with `more_lines` in the section of the signet.
fn start_on_signet(name: &str, signet: (&str, Network), more_lines: &str) -> Daemon {
    let (challenge, network) = signet;
    let configuration = format!("signet=1\n[signet]\nsignetchallenge={challenge}\n{more_lines}\n");
    let directory = directory_with(name, &configuration);
    Daemon::start_on_in(network, &directory, &["-dnsseed=0", "-listen=1"])
}

/// Listens to this computer only, on `port`.
fn listening_on(port: u16) -> String {
    format!("bind=127.0.0.1:{port}")
}

fn submit_every_block(daemon: &mut Daemon) {
    for block in BLOCKS.lines() {
        assert_eq!(daemon.expect("submitblock", &json!([block])), Value::Null);
    }
}

fn wait_for_height(daemon: &mut Daemon, height: u64) {
    let started = Instant::now();
    while daemon.expect("getblockcount", &json!([])) != height {
        assert!(started.elapsed() < PATIENCE, "{}", daemon.log());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Nobody else is on the chain yet: the node begins it, and says which one it is.
#[test]
fn passing_a_file_alone_puts_the_first_node_on_a_signet_of_ones_own() {
    let alone = listening_on(unused_local_port());
    let mut daemon = start_on_signet("own-signet-alone", SIGNET_OF_EVERYONE, &alone);

    submit_every_block(&mut daemon);

    let chain = daemon.expect("getblockchaininfo", &json!([]));
    assert_eq!(chain["chain"], "signet");
    assert_eq!(chain["signet_challenge"], "51");
    assert_eq!(chain["blocks"], 3);
    let log = daemon.log();
    for line in [
        "Signet with challenge 51",
        "Signet derived magic (message start): 54d26fbd",
        "This signet is a test network of your own: its coins are worth nothing",
    ] {
        assert!(log.contains(line), "{line}");
    }
}

/// The blocks are right for the first signet: only the challenge refuses them.
#[test]
fn breaking_a_block_that_does_not_satisfy_the_challenge_is_refused() {
    let alone = listening_on(unused_local_port());
    let mut daemon = start_on_signet("own-signet-nobody", SIGNET_OF_NOBODY, &alone);
    let first_block = BLOCKS.lines().next().unwrap();

    let refusal = daemon.expect("submitblock", &json!([first_block]));

    assert_eq!(refusal, "bad-signet-blksig");
    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
}

/// On another chain, the options of a signet are left unread, even one that no signet would take.
#[test]
fn neutral_the_options_of_a_signet_change_nothing_on_another_chain() {
    let options = "signetchallenge=not hexadecimal\nsignetseednode=127.0.0.1:1\n";
    let directory = directory_with("own-signet-regtest", &format!("regtest=1\n{options}"));
    let mut daemon =
        Daemon::start_on_in(Network::OfItsFile("regtest"), &directory, &["-connect=0"]);

    let chain = daemon.expect("getblockchaininfo", &json!([]));

    assert_eq!(chain["chain"], "regtest");
    assert_eq!(chain["signet_challenge"], Value::Null);
}

/// What one node was given, another one of the same signet takes from it.
#[test]
fn inverse_a_second_node_of_the_signet_takes_its_chain_from_the_first() {
    let port = unused_local_port();
    let mut first = start_on_signet("own-signet-first", SIGNET_OF_EVERYONE, &listening_on(port));
    submit_every_block(&mut first);

    let lines = format!(
        "{}\nconnect=127.0.0.1:{port}",
        listening_on(unused_local_port())
    );
    let mut second = start_on_signet("own-signet-second", SIGNET_OF_EVERYONE, &lines);
    wait_for_height(&mut second, 3);

    assert_eq!(
        first.expect("getbestblockhash", &json!([])),
        second.expect("getbestblockhash", &json!([]))
    );
}

/// The data of each signet are in a directory of their own: a line changed in the file, and changed back, finds
/// the first chain as it was left.
#[test]
fn derived_two_signets_never_share_their_data() {
    let alone = listening_on(unused_local_port());
    let mut daemon = start_on_signet("own-signet-changed", SIGNET_OF_EVERYONE, &alone);
    submit_every_block(&mut daemon);
    let directory = daemon.directory.clone();
    daemon.leave();
    let file = directory.join("bitcoin.conf");
    let first_configuration = std::fs::read_to_string(&file).unwrap();

    let other_configuration = first_configuration.replace("challenge=51", "challenge=00");
    std::fs::write(&file, other_configuration).unwrap();
    let mut other =
        Daemon::start_on_in(SIGNET_OF_NOBODY.1, &directory, &["-dnsseed=0", "-listen=1"]);
    assert_eq!(other.expect("getbestblockhash", &json!([])), SIGNET_GENESIS);
    other.leave();

    std::fs::write(&file, first_configuration).unwrap();
    let mut back = Daemon::start_on_in(
        SIGNET_OF_EVERYONE.1,
        &directory,
        &["-dnsseed=0", "-listen=1"],
    );
    assert_eq!(back.expect("getblockcount", &json!([])), 3);
}

/// The peer named is of another signet: the node takes nothing from it, and begins its own chain once it has waited for
/// an answer that means something.
#[test]
fn breaking_two_nodes_of_different_signets_do_not_speak() {
    let port = unused_local_port();
    let mut first = start_on_signet("own-signet-apart", SIGNET_OF_EVERYONE, &listening_on(port));
    submit_every_block(&mut first);

    let lines = format!(
        "{}\nconnect=127.0.0.1:{port}",
        listening_on(unused_local_port())
    );
    let mut stranger = start_on_signet("own-signet-stranger", SIGNET_OF_NOBODY, &lines);
    wait_for_line(&stranger, "the node starts at height 0 on its own");

    assert_eq!(first.greeted_peers(), Vec::<Value>::new());
    assert_eq!(stranger.expect("getblockcount", &json!([])), 0);
}

fn wait_for_line(daemon: &Daemon, line: &str) {
    let started = Instant::now();
    while !daemon.log().contains(line) {
        assert!(started.elapsed() < PATIENCE, "{}", daemon.log());
        std::thread::sleep(Duration::from_millis(100));
    }
}
