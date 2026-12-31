//! The time of the day set by hand on regtest, and what follows it: the blocks, the wallet, the rules.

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
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use daemon::{Daemon, Network, local_ports::unused_local_port};
use serde_json::{Value, json};

const SECONDS_PER_DAY: u64 = 86_400;
/// How long a node that refuses to start takes to say so, at most.
const PATIENCE: Duration = Duration::from_secs(30);
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const MISC_ERROR: i64 = -1;
const TYPE_ERROR: i64 = -3;
const INVALID_PARAMETER: i64 = -8;

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn set_clock(daemon: &mut Daemon, seconds: u64) {
    let answer = daemon.expect("setmocktime", &json!([seconds]));
    assert_eq!(answer, Value::Null);
}

/// Mines one block and gives its time.
fn time_of_a_new_block(daemon: &mut Daemon) -> u64 {
    let mined = daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    let header = daemon.expect("getblockheader", &json!([mined[0]]));
    header["time"].as_u64().unwrap()
}

#[test]
fn passing_a_day_goes_by_in_one_call() {
    let mut daemon = Daemon::start_with("clock-day", &["-connect=0"]);
    let tomorrow = seconds_now() + SECONDS_PER_DAY;

    set_clock(&mut daemon, tomorrow);

    assert_eq!(time_of_a_new_block(&mut daemon), tomorrow);
    assert!(daemon.log().contains(" (mocktime: "));
}

/// Two answers of `getnettotals` measure a rate: they say the time that really passed.
#[test]
fn neutral_the_time_that_measures_a_rate_is_not_the_one_set() {
    let mut daemon = Daemon::start_with("clock-rate", &["-connect=0"]);
    let before = seconds_now();
    set_clock(&mut daemon, before + SECONDS_PER_DAY);

    let shown = daemon.expect("getnettotals", &json!([]));

    let shown_seconds = shown["timemillis"].as_u64().unwrap() / 1_000;
    assert!((before..=seconds_now()).contains(&shown_seconds));
}

/// A wallet dates its payments by the same clock.
#[test]
fn derived_a_payment_has_the_date_that_was_set() {
    let mut daemon = Daemon::start_with("clock-wallet", &["-connect=0", "-fallbackfee=0.0002"]);
    daemon.expect("createwallet", &json!(["owner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([101, address]));
    let tomorrow = seconds_now() + SECONDS_PER_DAY;
    set_clock(&mut daemon, tomorrow);

    let txid = daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));

    let payment = daemon.expect("gettransaction", &json!([txid]));
    assert_eq!(payment["time"], json!(tomorrow));
    assert_eq!(payment["timereceived"], json!(tomorrow));
}

/// Zero gives the clock back. The blocks of tomorrow stay, and the next one cannot be older than the
/// middle of the last eleven.
#[test]
fn inverse_zero_goes_back_to_the_time_of_the_system() {
    let mut daemon = Daemon::start_with("clock-back", &["-connect=0"]);
    let before = seconds_now();
    set_clock(&mut daemon, before + SECONDS_PER_DAY);

    set_clock(&mut daemon, 0);

    let mined_at = time_of_a_new_block(&mut daemon);
    assert!((before..=seconds_now()).contains(&mined_at));
}

/// A block of tomorrow is refused while the clock says today, and taken once it says tomorrow.
#[test]
fn breaking_a_block_ahead_of_the_clock_is_refused_until_the_clock_reaches_it() {
    let mut daemon = Daemon::start_with("clock-ahead", &["-connect=0"]);
    let today = seconds_now();
    let tomorrow = today + SECONDS_PER_DAY;
    let mut ahead = Daemon::start_with("clock-ahead-miner", &["-connect=0"]);
    set_clock(&mut ahead, tomorrow);
    let mined = ahead.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    let block = ahead.expect("getblock", &json!([mined[0], 0]));

    set_clock(&mut daemon, today);
    let refused = daemon.expect("submitblock", &json!([block]));
    set_clock(&mut daemon, tomorrow);
    let taken = daemon.expect("submitblock", &json!([block]));

    assert_eq!(refused, json!("time-too-new"));
    assert_eq!(taken, Value::Null);
    assert_eq!(daemon.expect("getblockcount", &json!([])), json!(1));
}

#[test]
fn breaking_a_time_that_no_block_can_say_is_refused() {
    let mut daemon = Daemon::start_with("clock-refusals", &["-connect=0"]);
    let set_time = seconds_now() + SECONDS_PER_DAY;
    set_clock(&mut daemon, set_time);

    for (given, shown) in [(-1_i64, "-1"), (4_294_967_296, "4294967296")] {
        let expected = format!("Mocktime must be in the range [0, 4294967295], not {shown}.");
        daemon.assert_refused("setmocktime", &json!([given]), INVALID_PARAMETER, &expected);
    }
    daemon.assert_refused(
        "setmocktime",
        &json!(["1"]),
        TYPE_ERROR,
        "Wrong type passed:\n{\n    \"Position 1 (timestamp)\": \"JSON value of type string is not of expected type number\"\n}",
    );

    // A refusal leaves the clock where it was.
    assert_eq!(time_of_a_new_block(&mut daemon), set_time);
}

/// On a chain that others follow, the clock is not to be touched.
#[test]
fn neutral_the_clock_of_another_chain_cannot_be_set() {
    let mut daemon = Daemon::start_on_with(Network::Testnet4, "clock-testnet4", &["-connect=0"]);

    daemon.assert_refused(
        "setmocktime",
        &json!([seconds_now() + SECONDS_PER_DAY]),
        MISC_ERROR,
        "setmocktime is for regression testing (-regtest mode) only",
    );
}

/// Past it, a node asks its peer whether it is still there.
const SECONDS_BETWEEN_PINGS: u64 = 120;
/// Far less than what the clock is moved by.
const SOON: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(20);

/// The bytes of the pings that the node sent to its only peer.
fn ping_bytes(daemon: &mut Daemon) -> u64 {
    let peers = daemon.expect("getpeerinfo", &json!([]));
    peers[0]["bytessent_per_msg"]["ping"].as_u64().unwrap_or(0)
}

fn wait_until(what: &str, mut is_there: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_there() {
        assert!(started.elapsed() < SOON, "{what} never came");
        thread::sleep(POLL);
    }
}

/// A delay of two minutes is over once the clock is moved by three.
#[test]
fn derived_a_delay_of_the_node_ends_when_the_clock_passes_it() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let call = format!("-connect=127.0.0.1:{port}");
    let mut called = Daemon::start_with("clock-delay-called", &["-listen=1", &bind]);
    let _caller = Daemon::start_with("clock-delay-caller", &[&call]);
    wait_until("the first ping", || ping_bytes(&mut called) > 0);
    let first_ping_bytes = ping_bytes(&mut called);

    set_clock(&mut called, seconds_now() + SECONDS_BETWEEN_PINGS + 60);

    wait_until("the next ping", || {
        ping_bytes(&mut called) > first_ping_bytes
    });
}

/// Moved back, the clock makes no delay longer, and none shorter.
#[test]
fn neutral_a_clock_moved_back_ends_no_delay() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let call = format!("-connect=127.0.0.1:{port}");
    let mut called = Daemon::start_with("clock-back-called", &["-listen=1", &bind]);
    let _caller = Daemon::start_with("clock-back-caller", &[&call]);
    wait_until("the first ping", || ping_bytes(&mut called) > 0);
    let first_ping_bytes = ping_bytes(&mut called);

    set_clock(&mut called, seconds_now() - SECONDS_PER_DAY);

    let still_there = called.expect("getconnectioncount", &json!([]));
    assert_eq!(still_there, json!(1));
    assert_eq!(ping_bytes(&mut called), first_ping_bytes);
}

/// The node is no older for it.
#[test]
fn neutral_the_clock_set_by_hand_does_not_age_the_node() {
    let mut daemon = Daemon::start_with("clock-uptime", &["-connect=0"]);

    set_clock(&mut daemon, seconds_now() + SECONDS_PER_DAY);

    let uptime = daemon.expect("uptime", &json!([])).as_u64().unwrap();
    assert!(uptime < SECONDS_PER_DAY, "{uptime}");
}

/// Started with its clock far behind its last block, the node would refuse the blocks that everybody takes: it says that the
/// clock is wrong rather than follow nobody. Its clock right again, it goes on where it was.
#[test]
fn breaking_a_node_whose_clock_is_far_behind_its_last_block_does_not_start() {
    let mut daemon = Daemon::start_with("clock-behind", &["-connect=0"]);
    let tomorrow = seconds_now() + SECONDS_PER_DAY;
    set_clock(&mut daemon, tomorrow);
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    let right = format!("-mocktime={tomorrow}");
    let directory = daemon.directory.clone();
    let late = format!("-mocktime={}", tomorrow - 3 * 3_600);

    daemon.restart_after(&["-connect=0", &right], || {
        let mut late_node = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
            .args(["-regtest", "-connect=0", "-listen=0", "-server=0", &late])
            .arg(format!("-datadir={}", directory.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        while late_node.try_wait().unwrap().is_none() {
            if started.elapsed() > PATIENCE {
                late_node.kill().unwrap();
                panic!("the node started all the same");
            }
            thread::sleep(Duration::from_millis(50));
        }
        let mut told = String::new();
        let mut errors = late_node.stderr.take().unwrap();
        errors.read_to_string(&mut told).unwrap();
        assert!(
            told.contains("a block which appears to be from the future"),
            "{told}"
        );
        let question = "The block database contains a block which appears to be from the future. This may be due to your computer's date and time being set incorrectly. Only rebuild the block database if you are sure that your computer's date and time are correct.\nPlease restart with -reindex or -reindex-chainstate to recover.\n";
        assert_eq!(told, question);
    });

    assert_eq!(daemon.expect("getblockcount", &json!([])), json!(1));
}
