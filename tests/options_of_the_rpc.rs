//! `-rpcmaxconnections`: how many programs may be connected to the RPC server at once.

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
use std::net::TcpStream;
use std::time::{Duration, Instant};

use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use serde_json::json;

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);
const ALONE: &str = "-connect=0";

fn stranger(node: &Daemon) -> TcpStream {
    TcpStream::connect(node.rpc_address).unwrap()
}

fn is_closed(program: &mut TcpStream) -> bool {
    program.set_read_timeout(Some(POLL)).unwrap();
    matches!(program.read(&mut [0; 1]), Ok(0))
}

/// One of the three leaves: the first to be given a place, which is not always the first that called.
#[test]
fn passing_as_many_programs_are_connected_as_the_operator_says() {
    // Nobody is left for his silence: only a newcomer takes his place.
    let options = [ALONE, "-rpcmaxconnections=2", "-rpcservertimeout=0"];
    let node = Daemon::start_with("rpc-connections", &options);
    let mut programs = [stranger(&node), stranger(&node), stranger(&node)];

    let started = Instant::now();
    while !programs.iter_mut().any(is_closed) {
        assert!(started.elapsed() < WITHIN, "three programs have two places");
    }
}

/// The one place there is goes from one program to the next.
#[test]
fn inverse_every_program_has_its_answer_with_a_single_place() {
    let mut node = Daemon::start_with("rpc-one-connection", &[ALONE, "-rpcmaxconnections=1"]);
    let mut other = node.another_caller();

    for _ in 0..5 {
        node.expect("getblockcount", &json!([]));
        other.call("getblockcount", &json!([]), WITHIN).unwrap();
    }
}

#[test]
fn breaking_a_server_that_nobody_could_call_is_refused() {
    let nobody = "-rpcmaxconnections must be greater than zero. Use -server=0 to disable HTTP.";
    let countless = "Too many connections for this machine. Lower -rpcmaxconnections";
    let cases = [
        ("-rpcmaxconnections=0", nobody),
        ("-rpcmaxconnections=-1", nobody),
        ("-norpcmaxconnections", nobody),
        ("-rpcmaxconnections=18446744073709551616", countless),
    ];
    for (option, reason) in cases {
        let directory = fresh_directory("rpc-no-connection");
        let refusal = refusal_to_start(Network::Regtest, &directory, &[ALONE, option]);
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(refusal.contains(reason), "{option}: {refusal}");
    }
}
