//! The options about the connections of the node: how long a call may take, what is held for a peer, and how fast the payments are
//! announced.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::thread;
use std::time::{Duration, Instant};

use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);
const ALONE: &str = "-connect=0";
const BLOCK_COUNT: usize = 5;
const NOBODYS_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";

/// A node that has [`BLOCK_COUNT`] blocks and that others may call, with the option that calls it.
fn node_with_blocks(name: &str, options: &[&str]) -> (Daemon, String) {
    let address = format!("127.0.0.1:{}", unused_local_port());
    let bind = format!("-bind={address}");
    let listening = [&["-listen=1", &bind, ALONE], options].concat();
    let mut node = Daemon::start_with(name, &listening);
    node.expect("generatetoaddress", &json!([BLOCK_COUNT, NOBODYS_ADDRESS]));
    (node, format!("-connect={address}"))
}

fn wait_for_the_blocks(node: &mut Daemon) {
    let started = Instant::now();
    while node.expect("getblockcount", &json!([])) != json!(BLOCK_COUNT) {
        assert!(started.elapsed() < WITHIN, "{}", node.log());
        thread::sleep(POLL);
    }
}

#[cfg(unix)]
mod calls_nobody_takes {
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Duration;

    use socket2::{Domain, Socket, Type};

    /// Longer than the system takes to open a connection on this computer.
    const TAKEN_WITHIN: Duration = Duration::from_millis(500);
    /// More callers than a listener that lets one wait has room for.
    const MOST_CALLERS: usize = 16;

    /// A listener that takes no call, and as many callers as it lets wait: the system leaves the next without an answer.
    pub(super) struct FullListener {
        listener: Socket,
        _waiting: Vec<TcpStream>,
    }

    impl FullListener {
        pub(super) fn open() -> FullListener {
            let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            let anywhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            listener.bind(&anywhere.into()).unwrap();
            listener.listen(1).unwrap();
            let address = listener.local_addr().unwrap().as_socket().unwrap();
            let mut waiting = Vec::new();
            while let Ok(caller) = TcpStream::connect_timeout(&address, TAKEN_WITHIN) {
                waiting.push(caller);
                assert!(waiting.len() < MOST_CALLERS, "the listener is never full");
            }
            FullListener {
                listener,
                _waiting: waiting,
            }
        }

        pub(super) fn address(&self) -> SocketAddr {
            self.listener.local_addr().unwrap().as_socket().unwrap()
        }
    }
}

/// The first node gives a call up, and the second, started before it, still waits.
#[cfg(unix)]
#[test]
fn inverse_a_call_that_nobody_takes_is_given_up_after_the_time_given() {
    const GIVEN_UP: &str = " failed: ";
    let nobody = calls_nobody_takes::FullListener::open();
    let call = format!("-connect={}", nobody.address());
    let patient = Daemon::start_with("patient-calls", &[&call, "-debug=net", "-timeout=600000"]);

    let hurried = Daemon::start_with("hurried-calls", &[&call, "-debug=net", "-timeout=300"]);

    let started = Instant::now();
    while !hurried.log().contains(GIVEN_UP) {
        assert!(started.elapsed() < WITHIN, "{}", hurried.log());
        thread::sleep(POLL);
    }
    assert!(!patient.log().contains(GIVEN_UP), "{}", patient.log());
}

/// 0 or less is the usual time, not one that is over at once.
#[test]
fn breaking_no_time_at_all_for_a_call_is_the_usual_time() {
    let (_whole, call) = node_with_blocks("call-whole", &[]);
    for option in ["-timeout=0", "-timeout=-1", "-notimeout"] {
        let mut node = Daemon::start_with("call-no-time", &[&call, option]);
        wait_for_the_blocks(&mut node);
    }
}

/// With nothing held for a peer, one message is taken, and one answered, at a time.
#[test]
fn breaking_blocks_still_pass_when_nothing_is_held_for_a_peer() {
    for size in ["0", "-1"] {
        let buffers = [
            format!("-maxreceivebuffer={size}"),
            format!("-maxsendbuffer={size}"),
        ];
        let [receiving, sending] = buffers.each_ref().map(String::as_str);
        let (_whole, call) = node_with_blocks("buffers-whole", &[receiving, sending]);
        let mut node = Daemon::start_with("buffers", &[&call, receiving, sending]);
        wait_for_the_blocks(&mut node);
    }
}

#[test]
fn breaking_the_seeds_are_not_both_always_asked_and_never() {
    let never_asked: [&[&str]; 4] = [
        &["-dnsseed=0"],
        &[ALONE],
        &["-maxconnections=0"],
        &["-onlynet=onion", "-proxy=127.0.0.1:9"],
    ];
    for options in never_asked {
        let directory = fresh_directory("seeds-asked-or-not");
        let given = [options, &["-forcednsseed"]].concat();
        let refusal = refusal_to_start(Network::Regtest, &directory, &given);
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(
            refusal.contains("Cannot set -forcednsseed to true when setting -dnsseed to false."),
            "{options:?}: {refusal}"
        );
    }
}

#[test]
fn neutral_the_seeds_are_asked_as_before_when_they_are_not_always() {
    let options = [ALONE, "-forcednsseed=0", "-dnsseed=0"];
    Daemon::start_with("seeds-as-before", &options).leave();
}

fn shown_send_rate(node: &mut Daemon) -> Value {
    node.expect("getnetworkinfo", &json!([]))["tx_send_rate"].clone()
}

/// The buckets hold thirty seconds of the rate, and are full before anything is announced.
#[test]
fn passing_the_payments_are_announced_at_the_rate_given() {
    let mut node = Daemon::start_with("send-rate", &[ALONE, "-txsendrate=25"]);

    let info = node.expect("getnetworkinfo", &json!([]));

    assert_eq!(info["tx_send_rate"], json!(25));
    for side in ["inbound", "outbound"] {
        let tokens = info["inv_buckets"][side]["count_tok"].as_f64().unwrap();
        assert!((tokens - 750.0).abs() < 1.0, "{side}: {tokens}");
    }
}

/// The tokens left to announce payments to the peers that called.
fn tokens_left(node: &mut Daemon) -> f64 {
    let info = node.expect("getnetworkinfo", &json!([]));
    info["inv_buckets"]["inbound"]["count_tok"]
        .as_f64()
        .unwrap()
}

/// What a payment took is earned again with the time that the clock shows.
#[test]
fn neutral_nothing_is_earned_while_the_clock_of_a_test_stands() {
    const STOPPED_AT: u32 = 1_900_000_000;
    let mut node = Daemon::start_with("send-rate-clock", &[ALONE, "-txsendrate=2"]);
    node.expect("setmocktime", &json!([STOPPED_AT]));
    node.expect("createwallet", &json!(["payer"]));
    let own = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([101, own]));
    let full = tokens_left(&mut node);
    node.expect("send", &json!([[{NOBODYS_ADDRESS: 1}], null, "unset", 10]));

    let started = Instant::now();
    while tokens_left(&mut node) > full - 1.0 {
        assert!(
            started.elapsed() < WITHIN,
            "the payment was never announced"
        );
        thread::sleep(POLL);
    }
    thread::sleep(Duration::from_secs(1));
    assert!((tokens_left(&mut node) - (full - 1.0)).abs() < f64::EPSILON);

    node.expect("setmocktime", &json!([STOPPED_AT + 10]));
    while tokens_left(&mut node) < full {
        assert!(started.elapsed() < WITHIN, "nothing is earned any more");
        thread::sleep(POLL);
    }
}

/// Before the first block of the chain, the relay has not started.
#[test]
fn derived_the_rate_is_told_before_the_relay_starts() {
    let options = [ALONE, "-txsendrate=25"];
    let mut node = Daemon::start_on_with(Network::Mainnet, "send-rate-early", &options);
    assert_eq!(shown_send_rate(&mut node), json!(25));
}

/// The first line of the file counts, and the last word of the command line, which goes before the file.
#[test]
fn derived_the_rate_is_said_in_the_file_and_on_the_command_line_as_any_option() {
    let directory = fresh_directory("send-rate-file");
    let lines = "txsendrate=20\ntxsendrate=30\n";
    std::fs::write(directory.join("bitcoin.conf"), lines).unwrap();
    let mut node = Daemon::start_in(&directory, &[ALONE]);
    assert_eq!(shown_send_rate(&mut node), json!(20));

    node.restart(&[ALONE, "-txsendrate=40", "-txsendrate=50"]);

    assert_eq!(shown_send_rate(&mut node), json!(50));
}

#[test]
fn breaking_a_rate_out_of_bounds_is_the_nearest_there_is() {
    let cases = [
        ("-txsendrate=0", 1),
        ("-notxsendrate", 1),
        ("-txsendrate=-5", 1),
        ("-txsendrate=1001", 1_000),
    ];
    let mut node = Daemon::start("send-rate-bounds");
    assert_eq!(shown_send_rate(&mut node), json!(14));
    for (option, rate) in cases {
        node.restart(&[ALONE, option]);
        assert_eq!(shown_send_rate(&mut node), json!(rate), "{option}");
    }
}

#[test]
fn neutral_any_number_of_payments_may_be_kept_for_the_compact_blocks() {
    let mut node = Daemon::start("extra-payments");
    for count in ["0", "-1", "5000000000"] {
        node.restart(&[ALONE, &format!("-blockreconstructionextratxn={count}")]);
        node.expect("getblockcount", &json!([]));
    }
}
