//! What each user of the JSON-RPC interface may call: `-rpcwhitelist` and `-rpcwhitelistdefault`, on
//! the node itself.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

use daemon::{Daemon, fresh_directory};
use rpc_client::encode_base64;
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(10);
/// The user `reader`, whose password is below.
const READER: &str =
    "-rpcauth=reader:5a17$7b40ce8eb611985fd3193664efc74db37e34ed7f64308f4410c7932ca818f737";
const READER_LOGIN: &str = "reader:open sesame";
/// What the tests themselves need.
const TEST_USER: &str = "-rpcwhitelist=__cookie__:getpeerinfo,getblockcount,stop";

/// The log is written beside the answers: a line may come after the one that it is about.
fn wait_until_logged(daemon: &Daemon, text: &str) {
    let started = Instant::now();
    while !daemon.log().contains(text) {
        assert!(started.elapsed() < PATIENCE, "`{text}` was never logged");
        thread::sleep(POLL);
    }
}

/// What the node answers to `body` sent by the reader: its status line, and what follows its headers.
fn answer_to_the_reader(daemon: &Daemon, body: &Value) -> (String, String) {
    let body = body.to_string();
    let login = encode_base64(READER_LOGIN.as_bytes());
    let request = format!(
        "POST / HTTP/1.1\r\nHost: node\r\nAuthorization: Basic {login}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(daemon.rpc_address).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let (headers, content) = answer.split_once("\r\n\r\n").unwrap();
    let status = headers.lines().next().unwrap().to_owned();
    (status, content.to_owned())
}

fn call(method: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": []})
}

#[test]
fn passing_a_user_calls_what_the_list_names_and_nothing_else() {
    let options = [
        "-connect=0",
        READER,
        TEST_USER,
        "-rpcwhitelist=reader:getblockcount",
    ];
    let mut daemon = Daemon::start_with("allowed-methods", &options);

    let (status, content) = answer_to_the_reader(&daemon, &call("getblockcount"));
    assert_eq!(status, "HTTP/1.1 200 OK");
    let answer: Value = serde_json::from_str(&content).unwrap();
    assert_eq!(answer["result"], 0);

    let refused = answer_to_the_reader(&daemon, &call("stop"));
    assert_eq!(
        refused,
        ("HTTP/1.1 403 Forbidden".to_owned(), String::new())
    );
    wait_until_logged(&daemon, "RPC User reader not allowed to call method stop");
    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
}

/// Nothing of a batch runs when one of its calls is not allowed.
#[test]
fn breaking_a_batch_with_a_call_outside_the_list_runs_none_of_it() {
    let options = [
        "-connect=0",
        READER,
        TEST_USER,
        "-rpcwhitelist=reader:getblockcount,setmocktime",
    ];
    let mut daemon = Daemon::start_with("allowed-batch", &options);
    let set_clock = json!({"id": 1, "method": "setmocktime", "params": [1_900_000_000]});

    let refused = answer_to_the_reader(&daemon, &json!([set_clock, call("getpeerinfo")]));

    assert_eq!(refused.0, "HTTP/1.1 403 Forbidden");
    assert_eq!(refused.1, "");
    wait_until_logged(&daemon, "not allowed to call method getpeerinfo");
    assert!(!daemon.log().contains("(mocktime: "));
    let (status, _) = answer_to_the_reader(&daemon, &json!([set_clock, call("getblockcount")]));
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
    wait_until_logged(&daemon, "(mocktime: ");
}

/// One list, whoever it is for, leaves nothing to a user without one.
#[test]
fn breaking_a_user_without_a_list_calls_nothing_once_there_is_one() {
    let mut daemon = Daemon::start_with("allowed-one-list", &["-connect=0", READER, TEST_USER]);

    let (status, _) = answer_to_the_reader(&daemon, &call("getblockcount"));

    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
}

/// A list for one user, given with `-rpcwhitelistdefault=0`, leaves the others as they were.
#[test]
fn neutral_the_users_without_a_list_call_anything_when_told_so() {
    let options = [
        "-connect=0",
        READER,
        "-rpcwhitelist=reader:uptime",
        "-rpcwhitelistdefault=0",
    ];
    let mut daemon = Daemon::start_with("allowed-others", &options);

    let (status, _) = answer_to_the_reader(&daemon, &call("getblockcount"));

    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
}

/// Without a list, `-rpcwhitelistdefault=1` alone shuts the interface to everyone.
#[test]
fn inverse_no_list_and_the_default_on_leaves_nothing_to_anyone_unlisted() {
    let options = ["-connect=0", READER, TEST_USER, "-rpcwhitelistdefault=1"];
    let daemon = Daemon::start_with("allowed-nobody", &options);

    let refused = answer_to_the_reader(&daemon, &call("uptime"));

    assert_eq!(
        refused,
        ("HTTP/1.1 403 Forbidden".to_owned(), String::new())
    );
    wait_until_logged(&daemon, "-rpcwhitelist gives no command to reader");
}

/// The lists are read from `bitcoin.conf` as from the command line, two of one user leaving what is in
/// both.
#[test]
fn derived_the_lists_of_the_file_and_of_the_command_line_meet() {
    let directory = fresh_directory("allowed-file");
    let lines = "[regtest]\nrpcwhitelist=reader:uptime,getblockcount\n";
    std::fs::write(directory.join("bitcoin.conf"), lines).unwrap();
    let options = [
        "-connect=0",
        READER,
        TEST_USER,
        "-rpcwhitelist=reader:getblockcount,getpeerinfo",
    ];
    let daemon = Daemon::start_in(&directory, &options);
    let status_of = |method: &str| answer_to_the_reader(&daemon, &call(method)).0;

    assert_eq!(status_of("getblockcount"), "HTTP/1.1 200 OK");
    assert_eq!(status_of("uptime"), "HTTP/1.1 403 Forbidden");
    assert_eq!(status_of("getpeerinfo"), "HTTP/1.1 403 Forbidden");
}
