//! The options that say which payments a node keeps, mines and makes, on the node itself.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/free_coins.rs"]
mod free_coins;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::fs::File;
use std::process::Command;
use std::time::{Duration, SystemTime};

use bitcoin::Transaction;
use bitcoin::consensus::encode::serialize_hex;
use daemon::{Daemon, fresh_directory};
use free_coins::{COIN_SATS, FreeCoins, free_output, output_of, payment, simple};
use serde_json::{Value, json};

const VERSION: i32 = 2;
const FEE_SATS: u64 = 10_000;
/// Less than an output must hold to be worth spending.
const DUST_SATS: u64 = 100;
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

/// What the program says before it gives up starting with `options`.
fn refusal_of(options: &[&str]) -> String {
    let directory = fresh_directory("payment-options-refused");
    let output = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-natpmp=0")
        .arg(format!("-datadir={}", directory.display()))
        .args(options)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap().trim().to_owned()
}

fn judge(free: &mut FreeCoins, transaction: &Transaction) -> Value {
    let given = json!([[serialize_hex(transaction)]]);
    free.daemon.expect("testmempoolaccept", &given)[0].clone()
}

/// A payment that leaves an output too small to be worth spending.
fn dusty_payment(free: &FreeCoins) -> Transaction {
    let outputs = vec![
        free_output(COIN_SATS - FEE_SATS - DUST_SATS),
        free_output(DUST_SATS),
    ];
    payment(VERSION, &[(free.coins[0], false)], 1, outputs)
}

#[test]
fn passing_the_limits_asked_for_are_those_of_the_node() {
    let mut node = Daemon::start_with(
        "payment-limits",
        &[
            "-connect=0",
            "-incrementalrelayfee=0.00002",
            "-limitclustercount=10",
            "-limitclustersize=50",
        ],
    );

    let kept = node.expect("getmempoolinfo", &json!([]));

    assert_eq!(kept["incrementalrelayfee"], json!(0.000_02));
    // Given alone, what a replacement adds is also the least a payment pays.
    assert_eq!(kept["minrelaytxfee"], json!(0.000_02));
    assert_eq!(kept["limitclustercount"], json!(10));
    assert_eq!(kept["limitclustersize"], json!(50_000));
}

/// The estimates of three days ago say nothing of today, unless the operator wants them all the same.
#[test]
fn derived_old_estimates_are_read_on_demand_alone() {
    const THREE_DAYS: Duration = Duration::from_hours(72);
    const TOO_OLD: &str = " too old ";
    let mut node = Daemon::start_with("old-estimates", &["-connect=0"]);
    let file = node
        .directory
        .join("regtest/fees/block_policy_estimates.dat");
    let make_old = || {
        let file = File::options().append(true).open(&file).unwrap();
        file.set_modified(SystemTime::now() - THREE_DAYS).unwrap();
    };
    let count_of_refusals = |daemon: &Daemon| {
        let log = daemon.log();
        let told = log.lines().filter(|line| line.contains("estimatefee:"));
        told.filter(|line| line.contains(TOO_OLD)).count()
    };

    node.restart_after(&["-connect=0"], make_old);
    assert_eq!(count_of_refusals(&node), 1);
    node.restart_after(&["-connect=0", "-acceptstalefeeestimates"], make_old);

    assert_eq!(count_of_refusals(&node), 1);
}

#[test]
fn breaking_each_limit_out_of_reason_stops_the_start() {
    for (options, reason) in [
        (
            &["-chain=main", "-acceptnonstdtxn=1"][..],
            "Error: acceptnonstdtxn is not currently supported for main chain",
        ),
        (
            &["-chain=main", "-acceptstalefeeestimates"],
            "Error: acceptstalefeeestimates is not supported on main chain.",
        ),
        (
            &["-regtest", "-limitclustercount=65"],
            "Error: limitclustercount must be less than or equal to 64",
        ),
        (
            &["-regtest", "-dustrelayfee=moon"],
            "Error: Invalid amount for -dustrelayfee=<amount>: 'moon'",
        ),
    ] {
        let refusal = refusal_of(options);
        assert!(refusal.starts_with(reason), "{options:?}: {refusal}");
    }
}

#[test]
fn neutral_dust_is_refused_unless_the_operator_takes_it() {
    let mut usual = FreeCoins::start("dust-usual");
    let dusty = dusty_payment(&usual);
    let judged = judge(&mut usual, &dusty);
    assert_eq!(judged["allowed"], false);
    assert_eq!(judged["reject-reason"], "dust");

    for option in ["-dustrelayfee=0", "-acceptnonstdtxn=1"] {
        usual.daemon.restart(&["-connect=0", option]);
        assert_eq!(judge(&mut usual, &dusty)["allowed"], true, "{option}");
    }
}

#[test]
fn inverse_a_block_made_here_keeps_to_the_weight_and_to_the_version_asked() {
    let mut free = FreeCoins::start("block-options");
    let parent = simple(VERSION, free.coins[0], COIN_SATS, FEE_SATS);
    let child = simple(
        VERSION,
        output_of(&parent, 0),
        COIN_SATS - FEE_SATS,
        FEE_SATS,
    );
    for transaction in [&parent, &child] {
        let given = json!([serialize_hex(transaction)]);
        free.daemon.expect("sendrawtransaction", &given);
    }
    // Room for the header, the coinbase and one of the two.
    let reserved_weight = 8_000;
    let max_weight = format!(
        "-blockmaxweight={}",
        reserved_weight + parent.weight().to_wu() + 4
    );
    let options = ["-connect=0", &max_weight, "-blockversion=1610612736"];
    free.daemon.restart(&options);

    let hashes = free
        .daemon
        .expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    let block = free.daemon.expect("getblock", &json!([hashes[0]]));
    let paid = json!(parent.compute_txid().to_string());
    assert_eq!(block["tx"].as_array().unwrap()[1..], [paid]);
    assert_eq!(block["version"], json!(0x6000_0000));
    // The other one waits for the next block.
    assert_eq!(free.waiting_count(), 1);
}

/// The log says what each payment of a block pays, for the operator who asks.
#[test]
fn derived_the_fee_rate_of_each_payment_mined_is_told_on_demand() {
    let mut free = FreeCoins::start("fee-rates-told");
    let paid = simple(VERSION, free.coins[0], COIN_SATS, FEE_SATS);
    let given = json!([serialize_hex(&paid)]);
    free.daemon.expect("sendrawtransaction", &given);
    let mine = json!([1, FOREIGN_ADDRESS]);
    let line_of_the_payment = format!("txid {}", paid.compute_txid());
    let is_told = |log: &str| {
        let mut lines = log.lines();
        lines.any(|line| line.contains("fee rate ") && line.contains(&line_of_the_payment))
    };

    free.daemon
        .expect("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    assert!(!is_told(&free.daemon.log()));
    free.daemon.restart(&["-connect=0", "-printpriority"]);
    free.daemon.expect("generatetoaddress", &mine);

    assert!(is_told(&free.daemon.log()));
}
