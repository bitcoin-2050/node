//! The clocks of the peers that the node calls, as its commands show them, and the warning once most of them say that its own is wrong.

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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use serde_json::{Value, json};

const HOUR: i64 = 3_600;
/// The peers that must be heard before their clocks count.
const MIN_CLOCK_COUNT: usize = 5;
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const DEADLINE: Duration = Duration::from_secs(120);
/// What the clocks of two nodes of one computer may differ by, a connection being made meanwhile.
const TOLERANCE_SECONDS: i64 = 5;
const WARNING_START: &str =
    "The clock of this machine is more than 10 minutes away from those of its peers";

/// A node that calls, and one that is called, whose clock is set by hand.
struct Pair {
    caller: Daemon,
    called: Daemon,
    called_at: String,
}

impl Pair {
    fn start(name: &str, offset_seconds: i64) -> Pair {
        let called_at = format!("127.0.0.1:{}", unused_local_port());
        let mut called = Daemon::start_with(
            &format!("{name}-called"),
            &["-connect=0", "-listen=1", &format!("-bind={called_at}")],
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let its_time = now.checked_add_signed(offset_seconds).unwrap();
        called.expect("setmocktime", &json!([its_time]));
        Pair {
            caller: Daemon::start_with(&format!("{name}-caller"), &["-connect=0"]),
            called,
            called_at,
        }
    }

    fn wait_for_peers(&mut self, count: usize) {
        let start = Instant::now();
        while self.caller.greeted_peers().len() != count {
            assert!(start.elapsed() < DEADLINE, "never {count} peers");
            thread::sleep(POLL_INTERVAL);
        }
    }

    /// Calls the other node `times` times, one after the other, and stays connected to it at last.
    fn call(&mut self, times: usize) {
        for turn in 0..times {
            if turn > 0 {
                self.caller
                    .expect("disconnectnode", &json!([self.called_at]));
                self.wait_for_peers(0);
            }
            self.caller
                .expect("addnode", &json!([self.called_at, "onetry"]));
            self.wait_for_peers(1);
        }
    }
}

fn assert_close_to(offset: &Value, expected_seconds: i64) {
    let difference = offset.as_i64().unwrap() - expected_seconds;
    assert!(difference.abs() <= TOLERANCE_SECONDS, "{offset}");
}

fn warnings_of(node: &mut Daemon, method: &str) -> Vec<String> {
    let answer = node.expect(method, &json!([]));
    let warnings = answer["warnings"].as_array().unwrap().iter();
    warnings
        .map(|warning| warning.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn passing_five_clocks_an_hour_ahead_are_told_to_the_operator() {
    let mut pair = Pair::start("clocks-ahead", HOUR);

    pair.call(MIN_CLOCK_COUNT - 1);
    let with_too_few = pair.caller.expect("getnetworkinfo", &json!([]));
    assert_eq!(
        (&with_too_few["timeoffset"], &with_too_few["warnings"]),
        (&json!(0), &json!([]))
    );

    pair.caller
        .expect("disconnectnode", &json!([pair.called_at]));
    pair.wait_for_peers(0);
    pair.call(1);

    let network = pair.caller.expect("getnetworkinfo", &json!([]));
    assert_close_to(&network["timeoffset"], HOUR);
    for method in ["getnetworkinfo", "getblockchaininfo", "getmininginfo"] {
        let warnings = warnings_of(&mut pair.caller, method);
        assert_eq!(warnings.len(), 1, "{method}");
        assert!(warnings[0].starts_with(WARNING_START), "{method}");
    }
    assert!(pair.caller.log().contains(WARNING_START));
    let peers = pair.caller.expect("getpeerinfo", &json!([]));
    assert_close_to(&peers[0]["timeoffset"], HOUR);
}

/// Whoever calls the node cannot raise the warning: its clock is shown beside its name, and counts for nothing.
#[test]
fn neutral_the_clocks_of_those_who_call_the_node_count_for_nothing() {
    let mut pair = Pair::start("clocks-of-callers", HOUR);

    pair.call(MIN_CLOCK_COUNT);

    let peers = pair.called.expect("getpeerinfo", &json!([]));
    assert_close_to(&peers[0]["timeoffset"], -HOUR);
    let network = pair.called.expect("getnetworkinfo", &json!([]));
    assert_eq!(
        (&network["timeoffset"], &network["warnings"]),
        (&json!(0), &json!([]))
    );
}
