//! The options that take a number, with the numbers that nobody expects: 0, less, and far too many.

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

use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use serde_json::json;

const WITHIN: Duration = Duration::from_secs(60);
/// The shortest limit there is on the silence of a client, and more than that.
const ONE_SECOND_OF_SILENCE: &str = "-rpcservertimeout=1";
const LONGER_THAN_ONE_SECOND: Duration = Duration::from_millis(1_500);
const POLL: Duration = Duration::from_millis(50);
const BLOCK_COUNT: usize = 5;
const NOBODYS_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";

/// A node that has [`BLOCK_COUNT`] blocks and that others may call, with the option that calls it.
fn node_with_blocks(name: &str) -> (Daemon, String) {
    let address = format!("127.0.0.1:{}", unused_local_port());
    let mut node = Daemon::start_with(name, &["-listen=1", &format!("-bind={address}")]);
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

/// What a client is answered when it stops in the middle of its request for more than a second: nothing, if the
/// connection was closed meanwhile.
fn answer_after_a_silence(node: &Daemon) -> Vec<u8> {
    let mut client = TcpStream::connect(node.rpc_address).unwrap();
    client.set_read_timeout(Some(WITHIN)).unwrap();
    client.write_all(b"POST / HTTP/1.1\r\n").unwrap();
    thread::sleep(LONGER_THAN_ONE_SECOND);
    client.write_all(b"Content-Length: 2\r\n\r\n{}").ok();
    let mut answer = vec![0; b"HTTP/1.1 401".len()];
    let size = client.read(&mut answer).unwrap_or(0);
    answer.truncate(size);
    answer
}

/// 0 or less is no limit at all, not one that is over at once.
#[test]
fn breaking_no_limit_on_the_silence_of_a_client_is_no_limit() {
    for option in ["-rpcservertimeout=0", "-rpcservertimeout=-1"] {
        let node = Daemon::start_with("no-silence-limit", &["-connect=0", option]);
        assert_eq!(answer_after_a_silence(&node), b"HTTP/1.1 401", "{option}");
    }
}

#[test]
fn inverse_a_client_silent_for_longer_than_the_limit_is_left() {
    let node = Daemon::start_with("silence-limit", &["-connect=0", ONE_SECOND_OF_SILENCE]);
    assert_eq!(answer_after_a_silence(&node), b"");
}

/// Two thousand threads for a few cores: the blocks are validated all the same, on fewer.
#[test]
fn breaking_more_threads_than_can_be_used_still_validate_blocks() {
    let (_whole, call) = node_with_blocks("threads-whole");
    let mut node = Daemon::start_with("threads-asked", &[&call, "-par=2000"]);

    wait_for_the_blocks(&mut node);

    assert!(node.log().contains("par=2000: blocks are validated on "));
}

/// The largest number there is would be after the end of the clock: the longest wait that the option takes counts.
#[test]
fn breaking_a_peer_is_greeted_however_long_it_is_given() {
    let (_whole, call) = node_with_blocks("patience-whole");
    let longest = format!("-peertimeout={}", i64::MAX);
    let mut node = Daemon::start_with("patience", &[&call, &longest]);

    wait_for_the_blocks(&mut node);

    let told = format!("peertimeout={} means {} here", i64::MAX, i32::MAX);
    assert!(node.log().contains(&told));
}
