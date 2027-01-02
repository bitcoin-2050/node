//! The measures a watching program reads, from a real node: what they say, who gets them, and what they never
//! tell.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

use daemon::Daemon;
use daemon::test_folders;
use serde_json::json;

const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// How long an answer may take: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(30);
const PREFIX: &str = "bitcoin2050_";

/// A port nobody listens on now.
fn free_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// A node alone on regtest, its measures at the address returned.
fn watched_node(name: &str) -> (Daemon, SocketAddr) {
    let address = free_address();
    let bind = format!("-metricsbind={address}");
    let daemon = Daemon::start_with(name, &["-connect=0", &bind]);
    (daemon, address)
}

/// What the node answers to `request`, whole, until it closes the connection.
fn ask(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&address, WITHIN).unwrap();
    stream.set_read_timeout(Some(WITHIN)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

fn measures(address: SocketAddr) -> BTreeMap<String, f64> {
    let answer = ask(address, "GET /metrics HTTP/1.1\r\nHost: node\r\n\r\n");
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"),
        "{head}"
    );
    values_in(body)
}

/// Each value by its name and labels. Every line is a comment of the format, or a name and a number.
fn values_in(body: &str) -> BTreeMap<String, f64> {
    let mut values = BTreeMap::new();
    for line in body.lines() {
        if line.starts_with("# HELP ") || line.starts_with("# TYPE ") {
            continue;
        }
        let (name, value) = line.rsplit_once(' ').unwrap();
        let name = name.strip_prefix(PREFIX).unwrap();
        let earlier = values.insert(name.to_owned(), value.parse().unwrap());
        assert_eq!(earlier, None, "{name} is said twice");
    }
    values
}

#[test]
fn passing_the_measures_follow_the_node() {
    let (mut daemon, address) = watched_node("metrics-follow");
    daemon.expect("generatetoaddress", &json!([3, ANY_ADDRESS]));

    let measures = measures(address);

    assert_eq!(measures["blocks"], 3.0);
    assert_eq!(measures["headers"], 3.0);
    assert_eq!(measures["peers{direction=\"inbound\"}"], 0.0);
    assert_eq!(measures["peers{direction=\"outbound\"}"], 0.0);
    assert_eq!(measures["mempool_transactions"], 0.0);
    assert_eq!(measures["received_bytes_total"], 0.0);
    assert!(measures["memory_held_bytes{owner=\"block_index\"}"] >= 0.0);
    let version = env!("CARGO_PKG_VERSION");
    let build = format!("build_info{{version=\"{version}\",chain=\"regtest\"}}");
    assert_eq!(measures[&build], 1.0);
}

#[test]
fn breaking_anything_but_the_one_question_is_refused() {
    let (_daemon, address) = watched_node("metrics-refusals");
    for (request, status) in [
        ("GET / HTTP/1.1\r\n\r\n", "404 Not Found"),
        ("GET /metrics/x HTTP/1.1\r\n\r\n", "404 Not Found"),
        ("HEAD /metrics HTTP/1.1\r\n\r\n", "405 Method Not Allowed"),
        (
            "POST /metrics HTTP/1.1\r\nContent-Length: 9\r\n\r\n",
            "400 Bad Request",
        ),
        ("no request at all\r\n\r\n", "400 Bad Request"),
    ] {
        let answer = ask(address, request);
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}\r\n")),
            "{request:?}: {answer}"
        );
    }
}

/// The whole of its message leaves before it reads anything, as with most clients.
#[test]
fn breaking_a_client_that_sends_a_file_reads_why_it_is_refused() {
    let (_daemon, address) = watched_node("metrics-file-sent");
    let file = " ".repeat(4 * 1024 * 1024);
    let request = format!(
        "POST /metrics HTTP/1.1\r\nContent-Length: {}\r\n\r\n{file}",
        file.len()
    );

    let answer = ask(address, &request);

    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
}

/// The measures have no password: the node does not start rather than give them to everyone.
#[test]
fn breaking_an_address_open_to_everyone_stops_the_start() {
    let directory =
        test_folders::own_folder().join(format!("metrics-public-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg(format!("-datadir={}", directory.display()))
        .args([
            "-regtest",
            "-listen=0",
            "-connect=0",
            "-metricsbind=0.0.0.0:9332",
        ])
        .arg(format!("-rpcport={}", free_address().port()))
        .output()
        .unwrap();
    std::fs::remove_dir_all(&directory).ok();

    assert!(!output.status.success());
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains(
            "Invalid -metricsbind address '0.0.0.0:9332': the measures are given without a password, on this computer (127.0.0.1) or on a private network only"
        ),
        "{errors}"
    );
}

/// A client that says nothing holds its place for five seconds at most: the next is answered.
#[test]
fn neutral_a_silent_client_does_not_keep_the_others_out() {
    let (_daemon, address) = watched_node("metrics-silent");
    let _silent = TcpStream::connect_timeout(&address, WITHIN).unwrap();
    let started = Instant::now();

    let measures = measures(address);

    assert_eq!(measures["blocks"], 0.0);
    assert!(started.elapsed() < WITHIN);
}

#[test]
fn inverse_the_port_closes_with_the_node() {
    let (daemon, address) = watched_node("metrics-stop");
    assert_eq!(measures(address)["blocks"], 0.0);

    drop(daemon);

    let refused = TcpStream::connect_timeout(&address, WITHIN).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
}

/// Numbers, under words of the node's own: no address, no path, no hash, nothing of a wallet.
#[test]
fn derived_the_answer_tells_nothing_of_who_runs_the_node() {
    let (mut daemon, address) = watched_node("metrics-discreet");
    daemon.expect("createwallet", &json!(["savings"]));
    let own = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, own]));
    let tip = daemon.expect("getbestblockhash", &json!([]));

    let answer = ask(address, "GET /metrics HTTP/1.1\r\n\r\n");
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();

    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(values_in(body).contains_key("blocks"), "{body}");
    for told in ["savings", own.as_str().unwrap(), tip.as_str().unwrap()] {
        assert!(!body.contains(told), "{told}");
    }
    for name in values_in(body).keys() {
        let is_plain = |character: char| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || "_={}\",.".contains(character)
        };
        assert!(name.chars().all(is_plain), "{name}");
        assert!(!name.contains("wallet"), "{name}");
    }
}
