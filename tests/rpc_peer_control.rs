//! What the operator changes of the peers while the node runs: a ping asked for, the bans, the network
//! turned off and on.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use daemon::Daemon;
use serde_json::{Value, json};

/// How long a test waits for what it expects: far more than a loaded machine needs, and twice the minute after which a node calls
/// again one that it was told to add and that was away.
const WITHIN: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(50);
/// Long enough for a node to come back to one it was cut from.
const TIME_TO_COME_BACK: Duration = Duration::from_secs(3);
const INVALID_PARAMETER: i64 = -8;
const ALREADY_BANNED: i64 = -23;
const INVALID_SUBNET: i64 = -30;
const A_DAY: i64 = 86_400;

/// A node that others can reach, and one that keeps to it.
struct Pair {
    listening: Daemon,
    calling: Daemon,
}

impl Pair {
    fn new(name: &str) -> Pair {
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let options = ["-connect=0", "-listen=1", bind.as_str()];
        let listening = Daemon::start_with(&format!("{name}-listening"), &options);
        let calling = Daemon::start_with(name, &["-connect=0"]);
        let mut pair = Pair { listening, calling };
        let address = format!("127.0.0.1:{port}");
        pair.calling.expect("addnode", &json!([address, "add"]));
        wait_for_peers(&mut pair.calling, 1);
        wait_for_peers(&mut pair.listening, 1);
        pair
    }
}

fn wait_for_peers(daemon: &mut Daemon, count: usize) {
    let started = Instant::now();
    while daemon.expect("getconnectioncount", &json!([])) != json!(count) {
        assert!(started.elapsed() < WITHIN, "never {count} peers");
        thread::sleep(POLL);
    }
}

fn bans(daemon: &mut Daemon) -> Vec<Value> {
    let listed = daemon.expect("listbanned", &json!([]));
    listed.as_array().unwrap().clone()
}

fn banned_addresses(daemon: &mut Daemon) -> Vec<Value> {
    bans(daemon)
        .iter()
        .map(|ban| ban["address"].clone())
        .collect()
}

fn bytes_of_pings(peer: &Value) -> u64 {
    peer["bytessent_per_msg"]["ping"].as_u64().unwrap_or(0)
}

fn bytes_of_answers(peer: &Value) -> u64 {
    peer["bytesrecv_per_msg"]["pong"].as_u64().unwrap_or(0)
}

/// The one peer of `daemon`, once `is_reached` holds of what the node says of it.
fn peer_once(daemon: &mut Daemon, what: &str, is_reached: impl Fn(&Value) -> bool) -> Value {
    let started = Instant::now();
    loop {
        let peer = daemon.expect("getpeerinfo", &json!([]))[0].clone();
        if is_reached(&peer) {
            return peer;
        }
        assert!(started.elapsed() < WITHIN, "never {what}: {peer}");
        thread::sleep(POLL);
    }
}

/// Each peer answers a ping of its own, whenever it is asked for.
#[test]
fn passing_a_ping_is_sent_to_every_peer_and_timed() {
    let mut pair = Pair::new("control-ping");
    // The first leaves by itself with the connection. One asked for before its answer would take its place.
    let is_timed = |peer: &Value| peer["pingtime"].is_number();
    let before = peer_once(&mut pair.calling, "a first answer", is_timed);

    assert_eq!(pair.calling.expect("ping", &json!([])), Value::Null);

    let is_answered = |peer: &Value| bytes_of_answers(peer) > bytes_of_answers(&before);
    let after = peer_once(&mut pair.calling, "a second answer", is_answered);
    assert!(bytes_of_pings(&after) > bytes_of_pings(&before));
    assert!(after["pingtime"].as_f64().unwrap() > 0.0);
}

/// A banned address is left at once and refused at the door; its ban ended, it is let in again.
#[test]
fn inverse_a_banned_peer_is_left_and_comes_back_once_the_ban_ends() {
    let mut pair = Pair::new("control-ban");

    pair.listening
        .expect("setban", &json!(["127.0.0.1", "add"]));
    wait_for_peers(&mut pair.listening, 0);
    let address = pair.calling.expect("getaddednodeinfo", &json!([]))[0]["addednode"].clone();
    pair.calling.expect("addnode", &json!([address, "onetry"]));
    thread::sleep(TIME_TO_COME_BACK);
    wait_for_peers(&mut pair.listening, 0);

    pair.listening
        .expect("setban", &json!(["127.0.0.1", "remove"]));
    wait_for_peers(&mut pair.calling, 0);
    pair.calling.expect("addnode", &json!([address, "onetry"]));
    wait_for_peers(&mut pair.listening, 1);
}

/// A ban lasts a day unless the call says otherwise, and is kept on the disk before the answer.
#[test]
fn derived_the_bans_outlive_a_power_cut() {
    let mut daemon = Daemon::start_with("control-power-cut", &["-connect=0"]);
    daemon.expect("setban", &json!(["9.9.0.7/16", "add"]));
    daemon.expect("setban", &json!(["8.8.8.8", "add", 100]));
    daemon.expect(
        "setban",
        &json!(["2001:db8::1", "add", 4_000_000_000_u64, true]),
    );
    let before = bans(&mut daemon);
    assert_eq!(before[0]["address"], json!("8.8.8.8/32"));
    assert_eq!(before[0]["ban_duration"], json!(100));
    assert_eq!(before[1]["address"], json!("9.9.0.0/16"));
    assert_eq!(before[1]["ban_duration"], json!(A_DAY));
    assert_eq!(before[2]["banned_until"], json!(4_000_000_000_u64));

    daemon.restart_after_a_kill(&["-connect=0"]);

    let expected = [
        json!("8.8.8.8/32"),
        json!("9.9.0.0/16"),
        json!("2001:db8::1/128"),
    ];
    assert_eq!(banned_addresses(&mut daemon), expected);
    daemon.expect("clearbanned", &json!([]));
    daemon.restart_after_a_kill(&["-connect=0"]);
    assert_eq!(bans(&mut daemon), Vec::<Value>::new());
}

#[test]
fn breaking_a_ban_that_makes_no_sense_is_refused() {
    let mut daemon = Daemon::start_with("control-refusals", &["-connect=0"]);
    daemon.expect("setban", &json!(["9.9.0.0/16", "add"]));
    let already = "Error: IP/Subnet already banned";
    let past = "Error: Absolute timestamp is in the past";
    let invalid = "Error: Invalid IP/Subnet";
    let cases = [
        (json!(["nobody", "add"]), INVALID_SUBNET, invalid),
        (json!(["1.2.3.4/33", "add"]), INVALID_SUBNET, invalid),
        (json!(["9.9.0.0/16", "add"]), ALREADY_BANNED, already),
        (json!(["9.9.1.1", "add"]), ALREADY_BANNED, already),
        (
            json!(["1.2.3.4", "add", 1_000, true]),
            INVALID_PARAMETER,
            past,
        ),
        (
            json!(["9.9.1.1", "remove"]),
            INVALID_SUBNET,
            "Error: Unban failed. Requested address/subnet was not previously manually banned.",
        ),
    ];
    for (params, code, message) in &cases {
        daemon.assert_refused("setban", params, *code, message);
    }
    let help = daemon
        .call("setban", &json!(["1.2.3.4", "forget"]))
        .unwrap_err();
    assert!(help.to_string().contains("setban \"subnet\" \"command\""));
    // A part of a subnet banned already, written as a subnet, is a ban of its own.
    daemon.expect("setban", &json!(["9.9.1.0/24", "add"]));
    assert_eq!(bans(&mut daemon).len(), 2);
}

/// The addresses and the subnets that nodes ban in their own tests: a mask is written as its length, an address as a subnet of its own.
#[test]
fn derived_each_known_subnet_is_listed_with_the_length_of_its_mask() {
    let mut daemon = Daemon::start_with("control-known-subnets", &["-connect=0"]);
    let known = [
        ("127.0.0.0", "127.0.0.0/32"),
        ("127.0.0.0/24", "127.0.0.0/24"),
        ("127.0.0.0/255.255.0.0", "127.0.0.0/16"),
        (
            "FE80:0000:0000:0000:0202:B3FF:FE1E:8329",
            "fe80::202:b3ff:fe1e:8329/128",
        ),
        ("2001:db8::/ffff:fffc:0:0:0:0:0:0", "2001:db8::/30"),
        (
            "2001:4d48:ac57:400:cacf:e9ff:fe1d:9c63/128",
            "2001:4d48:ac57:400:cacf:e9ff:fe1d:9c63/128",
        ),
    ];
    for (given, listed) in known {
        daemon.expect("setban", &json!([given, "add", 200]));
        assert_eq!(banned_addresses(&mut daemon), [json!(listed)]);
        let ban = bans(&mut daemon).remove(0);
        let [until, created, duration, remaining] = [
            "banned_until",
            "ban_created",
            "ban_duration",
            "time_remaining",
        ]
        .map(|name| ban[name].as_i64().unwrap());
        assert_eq!((until - created, duration), (200, 200));
        assert!((0..=200).contains(&remaining), "{ban}");
        daemon.expect("setban", &json!([given, "remove"]));
        assert_eq!(bans(&mut daemon), Vec::<Value>::new());
    }

    daemon.expect("setban", &json!(["127.0.0.0/255.255.0.0", "add"]));
    let already = "Error: IP/Subnet already banned";
    daemon.assert_refused(
        "setban",
        &json!(["127.0.1.1", "add"]),
        ALREADY_BANNED,
        already,
    );
    let invalid = "Error: Invalid IP/Subnet";
    for wrong in ["127.0.0.0:8334", "test"] {
        daemon.assert_refused("setban", &json!([wrong, "add"]), INVALID_SUBNET, invalid);
    }
}

/// Off, the node has no peer and takes none; on again, it goes back to those it is to keep.
#[test]
fn neutral_the_network_turned_off_and_on_brings_the_peers_back() {
    let mut pair = Pair::new("control-off");

    let answer = pair.calling.expect("setnetworkactive", &json!([false]));

    assert_eq!(answer, json!(false));
    wait_for_peers(&mut pair.calling, 0);
    let info = pair.calling.expect("getnetworkinfo", &json!([]));
    assert_eq!(info["networkactive"], json!(false));
    let mined = json!([1, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]);
    pair.listening.expect("generatetoaddress", &mined);
    // Not even the one that the operator names is called.
    let address = pair.calling.expect("getaddednodeinfo", &json!([]))[0]["addednode"].clone();
    let one_try = json!([address, "onetry"]);
    pair.calling.expect("addnode", &one_try);
    thread::sleep(TIME_TO_COME_BACK);
    assert_eq!(pair.calling.expect("getblockcount", &json!([])), json!(0));

    let turned_on = pair.calling.expect("setnetworkactive", &json!([true]));

    assert_eq!(turned_on, json!(true));
    let started = Instant::now();
    pair.calling.expect("addnode", &one_try);
    while pair.calling.expect("getblockcount", &json!([])) != json!(1) {
        assert!(started.elapsed() < WITHIN, "the chain never came");
        thread::sleep(POLL);
    }
}

/// Cut from the start, a node calls nobody until its operator lets it.
#[test]
fn neutral_a_node_started_cut_off_joins_the_others_when_it_is_told_to() {
    let mut pair = Pair::new("started-off");
    let added = pair.calling.expect("getaddednodeinfo", &json!([]))[0]["addednode"].clone();
    let add = format!("-addnode={}", added.as_str().unwrap());

    pair.calling
        .restart(&["-networkactive=0", "-dnsseed=0", &add]);
    let info = pair.calling.expect("getnetworkinfo", &json!([]));
    assert_eq!(info["networkactive"], json!(false));
    thread::sleep(TIME_TO_COME_BACK);
    assert_eq!(
        pair.calling.expect("getconnectioncount", &json!([])),
        json!(0)
    );

    pair.calling.expect("setnetworkactive", &json!([true]));
    wait_for_peers(&mut pair.calling, 1);
}

/// `-bantime` is how long a ban lasts when the call does not say.
#[test]
fn derived_the_length_of_a_ban_is_the_operators() {
    let options = ["-connect=0", "-bantime=600"];
    let mut daemon = Daemon::start_with("ban-time", &options);

    daemon.expect("setban", &json!(["192.0.2.7", "add"]));
    daemon.expect("setban", &json!(["192.0.2.8", "add", 60]));

    let durations: Vec<Value> = bans(&mut daemon)
        .iter()
        .map(|ban| ban["ban_duration"].clone())
        .collect();
    assert_eq!(durations, [json!(600), json!(60)]);
}

/// Past what it may send in a day, a node says so and keeps its last blocks for others.
#[test]
fn derived_the_limit_of_a_day_is_told_and_leaves_the_relay_alone() {
    let mut pair = Pair::new("upload-limit");
    let bind = pair.calling.expect("getaddednodeinfo", &json!([]))[0]["addednode"].clone();
    let bind = format!("-bind={}", bind.as_str().unwrap());
    pair.listening
        .restart(&["-connect=0", "-listen=1", &bind, "-maxuploadtarget=1M"]);
    let standing = pair.listening.expect("getnettotals", &json!([]))["uploadtarget"].clone();
    assert_eq!(standing["target"], json!(1 << 20));
    assert_eq!(standing["serve_historical_blocks"], json!(false));
    assert_eq!(standing["target_reached"], json!(false));

    let mined = json!([1, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]);
    pair.listening.expect("generatetoaddress", &mined);

    let started = Instant::now();
    while pair.calling.expect("getblockcount", &json!([])) != json!(1) {
        assert!(started.elapsed() < WITHIN, "the new block never came");
        thread::sleep(POLL);
    }
}

fn transport_after_a_call(calling: &mut Daemon, place: &Value, transport: Option<bool>) -> Value {
    let mut call = vec![place.clone(), json!("onetry")];
    call.extend(transport.map(Value::from));
    calling.expect("addnode", &Value::Array(call));
    wait_for_peers(calling, 1);
    let started = Instant::now();
    loop {
        let peers = calling.expect("getpeerinfo", &json!([]));
        if peers[0]["version"]
            .as_u64()
            .is_some_and(|version| version > 0)
        {
            return peers[0]["transport_protocol_type"].clone();
        }
        assert!(started.elapsed() < WITHIN, "the peer never says who it is");
        thread::sleep(POLL);
    }
}

/// A node is called in the transport that the operator asks for, and in v2 when they ask for none.
#[test]
fn passing_a_node_is_called_in_the_transport_asked_for() {
    for (transport, spoken) in [(Some(false), "v1"), (Some(true), "v2"), (None, "v2")] {
        let mut pair = Pair::new("transport-asked");
        let added = pair.calling.expect("getaddednodeinfo", &json!([]))[0].clone();
        let place = added["addednode"].clone();
        pair.calling.expect("addnode", &json!([place, "remove"]));
        pair.calling.expect("disconnectnode", &json!([place]));
        wait_for_peers(&mut pair.calling, 0);

        let transport = transport_after_a_call(&mut pair.calling, &place, transport);

        assert_eq!(transport, spoken);
    }
}

/// A node that does not speak v2 says so rather than call in v1.
#[test]
fn breaking_v2_asked_of_a_node_that_does_not_speak_it_is_refused() {
    let mut daemon = Daemon::start_with("transport-refused", &["-connect=0", "-v2transport=0"]);
    let sentence = "Error: v2transport requested but not enabled (see -v2transport)";
    let call = json!(["192.0.2.7", "add", true]);
    daemon.assert_refused("addnode", &call, INVALID_PARAMETER, sentence);
    assert_eq!(daemon.expect("getaddednodeinfo", &json!([])), json!([]));
}
