//! The options for those who measure a node and try to break it, on the node itself: what each changes shows, and nothing else does.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ALONE: &str = "-connect=0";
const ON_THE_DISK: &str = "-utxo-state=disk";
const MATURE: u32 = 101;

/// A node whose wallet holds a coin and sent a payment that a block has.
fn paid(name: &str, options: &[&str]) -> Daemon {
    let mut arguments = vec![ALONE, ON_THE_DISK, "-fallbackfee=0.0002", "-txindex=1"];
    arguments.extend(options);
    let mut node = Daemon::start_with(name, &arguments);
    node.expect(
        "createwallet",
        &json!(["payer", false, false, "", false, true, true]),
    );
    let own = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([MATURE, own]));
    node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));
    node.expect("generatetoaddress", &json!([1, own]));
    node
}

/// What the coins are, whatever way they are kept in.
fn coins(node: &mut Daemon) -> Value {
    let statistics = node.expect("gettxoutsetinfo", &json!(["muhash"]));
    json!([
        statistics["height"],
        statistics["txouts"],
        statistics["muhash"]
    ])
}

/// The size asked for is shared as other nodes share it: this one has a half of it, for the scripts.
#[test]
fn passing_the_room_for_the_scripts_is_the_one_asked_for() {
    for (option, line) in [
        (
            "-maxsigcachesize=8",
            "Using 4 MiB for the script execution cache",
        ),
        (
            "-maxsigcachesize=0",
            "Using 0 MiB for the script execution cache, able to store 0 elements",
        ),
    ] {
        let node = Daemon::start_with("script-cache", &[ALONE, option]);
        assert!(node.log().contains(line), "{option}: {line}");
    }
}

#[test]
fn breaking_fewer_threads_than_none_is_refused() {
    let directory = fresh_directory("threads-refused");
    let refusal = refusal_to_start(
        Network::Regtest,
        &directory,
        &[ALONE, "-prevoutfetchthreads=-1"],
    );
    std::fs::remove_dir_all(&directory).unwrap();
    let expected = "-prevoutfetchthreads must be non-negative (got -1). Use 0 to disable parallel input fetching.";
    assert!(refusal.contains(expected), "{refusal}");
}

/// Nobody is asked for addresses: those written in the program are taken at once, and none when they are turned off. The network is off: nobody
/// is called.
#[test]
fn passing_the_addresses_of_the_program_are_taken_when_nobody_gives_any() {
    let alone = ["-dnsseed=0", "-networkactive=0"];
    let mut node = Daemon::start_on_with(Network::Mainnet, "fixed-seeds", &alone);
    let known = node.expect("getaddrmaninfo", &json!([]));
    assert!(known["ipv4"]["new"].as_u64().unwrap() > 100, "{known}");
    assert!(node.log().contains("Adding fixed seeds as -dnsseed=0"));
    drop(node);

    let without = [alone[0], alone[1], "-fixedseeds=0"];
    let mut node_without = Daemon::start_on_with(Network::Mainnet, "no-fixed-seeds", &without);
    let known_without = node_without.expect("getaddrmaninfo", &json!([]));
    assert_eq!(known_without["all_networks"]["total"], 0);
    assert!(node_without.log().contains("Fixed seeds are disabled"));
}

/// None of them changes the coins: they are a matter of time and of room.
#[test]
fn neutral_the_coins_are_the_same_with_each_option() {
    let mut node = paid("same-coins", &[]);
    let expected = coins(&mut node);
    for option in [
        "-prevoutfetchthreads=0",
        "-prevoutfetchthreads=2",
        "-forcecompactdb",
        "-maxsigcachesize=0",
        "-checkmempool=0",
        "-checkblockindex=0",
        "-checkaddrman=1",
    ] {
        node.restart(&[ALONE, ON_THE_DISK, "-txindex=1", option]);
        assert_eq!(coins(&mut node), expected, "{option}");
    }
}

/// The files of the last run are put together before the node goes on, and only when it is asked.
#[test]
fn inverse_the_files_are_put_together_when_it_is_asked() {
    const DONE: &str = "Finished database compaction of the coins";
    let mut node = paid("compacted", &[]);
    assert!(!node.log().contains(DONE));

    node.restart(&[ALONE, ON_THE_DISK, "-txindex=1", "-forcecompactdb"]);

    assert!(node.log().contains(DONE));
}

/// A wallet that does not wait for the disk says so each time it is opened, and has its payments after a stop all the same.
#[test]
fn derived_a_wallet_that_waits_for_no_disk_says_it_and_keeps_its_payments() {
    const WARNING: &str = "The wallets do not wait for the disk (-unsafesqlitesync)";
    let options = [ALONE, ON_THE_DISK, "-txindex=1", "-unsafesqlitesync"];
    let mut node = paid("no-disk-wait", &["-unsafesqlitesync"]);
    assert!(node.log().contains(WARNING));
    let paid = node.expect("getwalletinfo", &json!([]));

    node.restart(&options);

    let after = node.expect("getwalletinfo", &json!([]));
    assert_eq!(after["txcount"], paid["txcount"]);
}
