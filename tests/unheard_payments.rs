//! A payment given to a node that is alone: the peers it has later hear of it all the same, even after a cut. One that a peer has asked for, and that a
//! wallet gives back to a node that starts, is told to nobody by itself: that would say whose it is.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::thread;
use std::time::{Duration, Instant};

use daemon::{Daemon, local_ports::unused_local_port};
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(50);
/// Far more than two nodes of this computer need to give each other a payment.
const LONG_ENOUGH_FOR_A_PAYMENT: Duration = Duration::from_secs(5);
/// The longest time before the node says again what nobody asked for.
const LONGEST_REPEAT_INTERVAL_SECONDS: u32 = 15 * 60;

/// How many times in a row the node has the time to say it again.
const REPEATS: usize = 8;
const FEES: &str = "-fallbackfee=0.0002";
const WITH_THE_WALLET: [&str; 2] = [FEES, "-wallet=payer"];
/// What the log says of the payments that a wallet gives back to a mempool without them.
const PUT_BACK: &str =
    "Unconfirmed payments put back in the mempool, which did not have them any more: 1.";

/// A node alone, whose wallet has just made a payment; the payment.
fn alone_with_a_payment(name: &str) -> (Daemon, Value) {
    let mut alone = Daemon::start_with(&format!("{name}-alone"), &[FEES]);
    alone.expect("createwallet", &json!(["payer"]));
    let own = alone.expect("getnewaddress", &json!([]));
    alone.expect("generatetoaddress", &json!([101, own]));
    // Its chain is on the disk, whatever cuts it from now on.
    alone.restart(&WITH_THE_WALLET);
    let payment = alone.expect("sendtoaddress", &json!([own, 1]));
    (alone, payment)
}

/// The same, once another node has had the payment; that one is gone.
fn alone_whose_payment_was_heard(name: &str) -> (Daemon, Value) {
    let mut pair = Pair::new(name);
    let interval = json!([LONGEST_REPEAT_INTERVAL_SECONDS]);
    pair.alone.expect("mockscheduler", &interval);
    wait_until_the_disk_says(&pair.alone, "");
    (pair.alone, pair.payment)
}

/// A node with a payment that it could tell nobody of, and one that joins it afterwards.
struct Pair {
    alone: Daemon,
    late: Daemon,
    payment: Value,
}

impl Pair {
    fn new(name: &str) -> Pair {
        let (alone, payment) = alone_with_a_payment(name);
        Pair::joined(name, alone, payment)
    }

    /// `alone`, once it has its `payment` in its mempool, and the one that joins it.
    fn joined(name: &str, mut alone: Daemon, payment: Value) -> Pair {
        wait_until_it_has(&mut alone, &payment);
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let mut late = Daemon::start_with(&format!("{name}-late"), &["-listen=1", &bind]);
        let address = format!("127.0.0.1:{port}");
        alone.expect("addnode", &json!([address, "onetry"]));
        wait_for("the chain", || {
            late.expect("getblockcount", &json!([])) == json!(101)
        });
        Pair {
            alone,
            late,
            payment,
        }
    }

    fn payments_of_the_late_one(&mut self) -> Value {
        self.late.expect("getrawmempool", &json!([]))
    }

    fn payments_nobody_asked_for(&mut self) -> Value {
        self.alone.expect("getmempoolinfo", &json!([]))["unbroadcastcount"].clone()
    }
}

/// Waits until the file of the payments that nobody asked for says `expected`.
fn wait_until_the_disk_says(node: &Daemon, expected: &str) {
    let file = node.directory.join("regtest/unheard.txt");
    wait_for("what the disk says", || {
        std::fs::read_to_string(&file).is_ok_and(|text| text == expected)
    });
}

fn wait_until_it_has(alone: &mut Daemon, payment: &Value) {
    let held = json!([payment]);
    wait_for("its own payment", || {
        alone.expect("getrawmempool", &json!([])) == held
    });
}

fn wait_for(what: &str, mut is_there: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_there() {
        assert!(started.elapsed() < WITHIN, "{what} never came");
        thread::sleep(POLL);
    }
}

#[test]
fn passing_a_payment_that_nobody_asked_for_is_told_again() {
    let mut pair = Pair::new("unheard");
    assert_eq!(pair.payments_nobody_asked_for(), json!(1));

    let interval = json!([LONGEST_REPEAT_INTERVAL_SECONDS]);
    pair.alone.expect("mockscheduler", &interval);

    let expected = json!([pair.payment]);
    wait_for("the payment", || {
        pair.payments_of_the_late_one() == expected
    });
    assert_eq!(pair.payments_nobody_asked_for(), json!(0));
}

/// Told at once, it would show whoever joins which payments were made here.
#[test]
fn neutral_who_joins_is_not_told_of_it_before_its_time() {
    let mut pair = Pair::new("unheard-early");

    thread::sleep(LONG_ENOUGH_FOR_A_PAYMENT);

    assert_eq!(pair.payments_of_the_late_one(), json!([]));
    assert_eq!(pair.payments_nobody_asked_for(), json!(1));
}

/// The mempool of the last run is lost, and the wallet gives its payment back. Nobody had asked for it before the cut, which is on the disk: it is told
/// again as if there had been none.
#[test]
fn inverse_after_a_cut_a_payment_that_nobody_asked_for_is_still_told_again() {
    let (mut alone, payment) = alone_with_a_payment("unheard-cut");
    wait_until_the_disk_says(&alone, &format!("{}\n", payment.as_str().unwrap()));
    alone.restart_after_a_kill(&WITH_THE_WALLET);
    let mut pair = Pair::joined("unheard-cut", alone, payment);
    wait_for("the mark", || pair.payments_nobody_asked_for() == json!(1));

    let interval = json!([LONGEST_REPEAT_INTERVAL_SECONDS]);
    pair.alone.expect("mockscheduler", &interval);

    let expected = json!([pair.payment]);
    wait_for("the payment", || {
        pair.payments_of_the_late_one() == expected
    });
    wait_until_the_disk_says(&pair.alone, "");
    assert_eq!(pair.alone.log().matches(PUT_BACK).count(), 0);
}

/// Another node had the payment before the cut. Told again alone, among all those that wait, it would be known for a payment made here. Its owner gives it
/// again while there is nobody to tell, which is answered as ever and tells nobody, then once the node has a peer, as the log says.
#[test]
fn breaking_after_a_cut_a_payment_that_was_heard_is_told_to_nobody_until_its_owner_asks() {
    let interval = json!([LONGEST_REPEAT_INTERVAL_SECONDS]);
    let (mut alone, payment) = alone_whose_payment_was_heard("heard-cut");
    alone.restart_after_a_kill(&WITH_THE_WALLET);
    wait_until_it_has(&mut alone, &payment);
    let raw = alone.expect("getrawtransaction", &json!([payment]));
    assert_eq!(alone.expect("sendrawtransaction", &json!([raw])), payment);
    let mut pair = Pair::joined("heard-cut-again", alone, payment);

    for _repeat in 0..REPEATS {
        pair.alone.expect("mockscheduler", &interval);
        thread::sleep(LONG_ENOUGH_FOR_A_PAYMENT / 4);
    }

    assert_eq!(pair.payments_of_the_late_one(), json!([]));
    assert_eq!(pair.payments_nobody_asked_for(), json!(0));
    assert_eq!(pair.alone.log().matches(PUT_BACK).count(), 1);

    assert_ne!(
        pair.alone.expect("getconnectioncount", &json!([])),
        json!(0)
    );
    pair.alone.expect("sendrawtransaction", &json!([raw]));
    let expected = json!([pair.payment]);
    wait_for("the payment given again", || {
        pair.payments_of_the_late_one() == expected
    });
}

/// Its file says that nobody has asked for the payment yet.
#[test]
fn inverse_after_a_stop_a_payment_that_nobody_asked_for_is_still_told_again() {
    let (mut alone, payment) = alone_with_a_payment("unheard-stop");
    alone.restart(&WITH_THE_WALLET);
    let mut pair = Pair::joined("unheard-stop", alone, payment);
    assert_eq!(pair.payments_nobody_asked_for(), json!(1));

    let interval = json!([LONGEST_REPEAT_INTERVAL_SECONDS]);
    pair.alone.expect("mockscheduler", &interval);

    let expected = json!([pair.payment]);
    wait_for("the payment", || {
        pair.payments_of_the_late_one() == expected
    });
    assert_eq!(pair.alone.log().matches(PUT_BACK).count(), 0);
}
