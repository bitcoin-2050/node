//! The small commands of the wallet and of the node, on a real daemon: what each says, what it changes, and what it
//! refuses.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::Daemon;
use serde_json::{Value, json};

/// Two coinbases can be spent.
const BLOCK_COUNT: u32 = 102;
const COINBASE_COINS: f64 = 50.0;

#[expect(
    clippy::cast_possible_truncation,
    reason = "an amount of a test, far below 2^53 satoshis"
)]
fn sats_of(bitcoins: &Value) -> i64 {
    const SATS_PER_BITCOIN: f64 = 100_000_000.0;
    (bitcoins.as_f64().unwrap() * SATS_PER_BITCOIN).round() as i64
}

/// A daemon alone, with a wallet that has two coins to spend.
struct Owner {
    daemon: Daemon,
    address: Value,
}

impl Owner {
    fn start(name: &str) -> Owner {
        let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0001"]);
        daemon.expect("createwallet", &json!(["savings"]));
        let address = daemon.expect("getnewaddress", &json!([]));
        daemon.expect("generatetoaddress", &json!([BLOCK_COUNT, address]));
        Owner { daemon, address }
    }

    fn ask(&mut self, method: &str, params: &Value) -> Value {
        self.daemon.expect(method, params)
    }

    fn assert_refused(&mut self, method: &str, params: &Value, code: i64, message: &str) {
        self.daemon.assert_refused(method, params, code, message);
    }

    /// The coins that can be spent, as `lockunspent` names them.
    fn spendable(&mut self) -> Vec<Value> {
        let coins = self.ask("listunspent", &json!([]));
        coins
            .as_array()
            .unwrap()
            .iter()
            .map(|coin| json!({"txid": coin["txid"], "vout": coin["vout"]}))
            .collect()
    }
}

#[test]
fn passing_an_address_is_described_as_the_wallet_knows_it() {
    let mut owner = Owner::start("wallet-address");
    let address = owner.address.clone();
    let known = owner.ask("getaddressinfo", &json!([address]));
    let valid = owner.ask("validateaddress", &json!([address]));
    assert_eq!(known["ismine"], true);
    assert_eq!(valid["isvalid"], true);
    for field in ["address", "scriptPubKey", "iswitness", "witness_program"] {
        assert_eq!(known[field], valid[field], "{field}");
    }
    let change = owner.ask("getrawchangeaddress", &json!([]));
    let of_change = owner.ask("getaddressinfo", &json!([change]));
    assert_eq!(
        (&of_change["ismine"], &of_change["ischange"]),
        (&json!(true), &json!(true))
    );
    let not_one = owner.ask("validateaddress", &json!(["bcrt1qnothing"]));
    assert_eq!(not_one["isvalid"], false);
    owner.assert_refused(
        "getaddressinfo",
        &json!(["bcrt1qnothing"]),
        -5,
        not_one["error"].as_str().unwrap(),
    );
}

/// A coin set aside is not spent, until it is given back.
#[test]
fn inverse_a_coin_locked_leaves_the_balance_to_spend_and_comes_back() {
    let mut owner = Owner::start("wallet-locks");
    assert_eq!(owner.ask("getbalance", &json!([])), 2.0 * COINBASE_COINS);
    let coins = owner.spendable();
    assert_eq!(coins.len(), 2);
    let first = json!([coins[0]]);
    assert_eq!(owner.ask("lockunspent", &json!([false, first])), true);
    assert_eq!(owner.ask("listlockunspent", &json!([])), first);
    assert_eq!(owner.spendable(), [coins[1].clone()]);
    let already = "Invalid parameter, output already locked";
    owner.assert_refused("lockunspent", &json!([false, first]), -8, already);
    let too_much = json!([owner.address, 60]);
    let refusal = owner.daemon.call("sendtoaddress", &too_much).unwrap_err();
    assert!(
        refusal.to_string().contains("Insufficient funds"),
        "{refusal}"
    );
    assert_eq!(owner.ask("lockunspent", &json!([true])), true);
    assert_eq!(owner.ask("listlockunspent", &json!([])), json!([]));
    assert_eq!(owner.spendable().len(), 2);
    let not_locked = "Invalid parameter, expected locked output";
    owner.assert_refused("lockunspent", &json!([true, first]), -8, not_locked);
}

#[test]
fn passing_one_payment_goes_to_several_people() {
    let mut owner = Owner::start("wallet-sendmany");
    let others = [1.25, 2.5].map(|coins| (owner.ask("getnewaddress", &json!([])), coins));
    let mut amounts = serde_json::Map::new();
    for (address, coins) in &others {
        amounts.insert(address.as_str().unwrap().to_owned(), json!(coins));
    }
    let txid = owner.ask("sendmany", &json!(["", amounts]));
    let payment = owner.ask("getrawtransaction", &json!([txid, true]));
    for (address, coins) in &others {
        let paid = payment["vout"]
            .as_array()
            .unwrap()
            .iter()
            .find(|output| output["scriptPubKey"]["address"] == *address);
        assert_eq!(paid.unwrap()["value"], *coins);
    }
    let kept = "Transaction not eligible for abandonment";
    owner.assert_refused("abandontransaction", &json!([txid]), -5, kept);
}

/// A copy of the wallet, put in a directory of its own, is the wallet: the same keys and the same coins.
#[test]
fn inverse_a_wallet_saved_is_the_same_wallet_once_loaded() {
    let mut owner = Owner::start("wallet-backup");
    let copy = owner.daemon.directory.join("copy.dat");
    owner.ask("keypoolrefill", &json!([20]));
    owner.ask("backupwallet", &json!([copy]));
    let before = owner.ask("listdescriptors", &json!([true]));
    let balance = owner.ask("getbalance", &json!([]));
    let listed = owner.ask("listwalletdir", &json!([]));
    assert_eq!(listed["wallets"][0]["name"], "savings");
    owner.ask("unloadwallet", &json!(["savings"]));
    assert_eq!(owner.ask("listwallets", &json!([])), json!([]));

    let wallets = owner.daemon.directory.join("regtest").join("wallets");
    // By its path, a file is no wallet, in the words of other nodes. By its name among the wallets, whoever put a backup there is told what to do with it.
    let no_place = format!(
        "Wallet file verification failed. Invalid -wallet path '{}'. -wallet path should point to a directory where wallet.dat and database/log.?????????? files can be stored, a location where such a directory could be created, or (for backwards compatibility) the name of an existing data file in -walletdir (\"{}\")",
        copy.display(),
        wallets.display()
    );
    owner.assert_refused("loadwallet", &json!([copy]), -4, &no_place);
    owner.assert_refused("createwallet", &json!([copy]), -4, &no_place);
    let among_the_wallets = wallets.join("copy.dat");
    std::fs::copy(&copy, &among_the_wallets).unwrap();
    let a_backup = format!(
        "Wallet file verification failed. '{}' is a file, and a wallet is a directory: to open a backup, put it in a new directory under the name wallet.dat, then load that directory.",
        among_the_wallets.display()
    );
    owner.assert_refused("loadwallet", &json!(["copy.dat"]), -4, &a_backup);
    owner.assert_refused("createwallet", &json!(["copy.dat"]), -4, &a_backup);
    std::fs::remove_file(&among_the_wallets).unwrap();
    let restored = owner.daemon.directory.join("restored");
    std::fs::create_dir(&restored).unwrap();
    std::fs::rename(&copy, restored.join("wallet.dat")).unwrap();
    owner.ask("loadwallet", &json!([restored]));
    assert_eq!(owner.ask("listwallets", &json!([])), json!([restored]));
    assert_eq!(owner.ask("getbalance", &json!([])), balance);
    let after = owner.ask("listdescriptors", &json!([true]));
    assert_eq!(after["descriptors"], before["descriptors"]);
}

/// Nothing to lock without a passphrase; with one, nothing is spent until it is given.
#[test]
fn breaking_a_locked_wallet_pays_nobody() {
    let mut owner = Owner::start("wallet-passphrase");
    for (method, params) in [
        ("walletlock", json!([])),
        ("walletpassphrasechange", json!(["old", "new"])),
        ("walletpassphrase", json!(["old", 10])),
    ] {
        let message =
            format!("Error: running with an unencrypted wallet, but {method} was called.");
        owner.assert_refused(method, &params, -15, &message);
    }
    owner.ask("encryptwallet", &json!(["first words"]));
    let payment = json!([owner.address, 1]);
    let locked = "Error: Please enter the wallet passphrase with walletpassphrase first.";
    owner.assert_refused("sendtoaddress", &payment, -13, locked);
    let wrong = "Error: The wallet passphrase entered was incorrect.";
    owner.assert_refused("walletpassphrase", &json!(["other words", 60]), -14, wrong);
    let change = json!(["first words", "second words"]);
    owner.ask("walletpassphrasechange", &change);
    owner.assert_refused("walletpassphrase", &json!(["first words", 60]), -14, wrong);
    owner.ask("walletpassphrase", &json!(["second words", 60]));
    owner.ask("sendtoaddress", &payment);
    owner.ask("walletlock", &json!([]));
    owner.assert_refused("sendtoaddress", &payment, -13, locked);
}

/// Alone and young, the node has nobody to leave, no fee to advise, and says so.
#[test]
fn neutral_a_node_alone_says_that_it_knows_nothing_yet() {
    let mut owner = Owner::start("node-alone");
    let tip = owner.ask("getbestblockhash", &json!([]));
    let states = owner.ask("getchainstates", &json!([]));
    assert_eq!(states["headers"], BLOCK_COUNT);
    let state = &states["chainstates"][0];
    assert_eq!(
        (&state["bestblockhash"], &state["validated"]),
        (&tip, &json!(true))
    );
    assert_eq!(state["difficulty"], owner.ask("getdifficulty", &json!([])));
    let advice = owner.ask("estimatesmartfee", &json!([6]));
    assert_eq!(
        advice["errors"],
        json!(["Insufficient data or no feerate found"])
    );
    let raw_advice = owner.ask("estimaterawfee", &json!([6]));
    assert_eq!(raw_advice["short"]["fail"]["totalconfirmed"], 0.0);
    assert_eq!(owner.ask("getzmqnotifications", &json!([])), json!([]));
    let addresses = owner.ask("getaddrmaninfo", &json!([]));
    assert_eq!(addresses["all_networks"]["total"], 0);
    let nobody = "Node not found in connected nodes";
    owner.assert_refused("disconnectnode", &json!(["127.0.0.1:1"]), -29, nobody);
    let keeps_all = "Cannot prune blocks because node is not in prune mode.";
    owner.assert_refused("pruneblockchain", &json!([50]), -1, keeps_all);
}

/// A wallet that avoids reuse and mined every block to one address, which it then spent from.
fn miner_of_one_address(name: &str, more_options: &[&str]) -> Owner {
    let mut options = vec!["-connect=0", "-fallbackfee=0.0001"];
    options.extend(more_options);
    let mut daemon = Daemon::start_with(name, &options);
    let avoids_reuse = json!(["careful", false, false, "", true]);
    daemon.expect("createwallet", &avoids_reuse);
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([BLOCK_COUNT, address]));
    let elsewhere = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("sendtoaddress", &json!([elsewhere, 20]));
    Owner { daemon, address }
}

/// The coins of an address already spent from are set apart, those that cannot be spent yet among them: each coin
/// of the wallet is in one member of the answer.
#[test]
fn breaking_the_immature_coins_of_a_used_address_are_still_in_the_balances() {
    let mut owner = miner_of_one_address("wallet-used-immature", &[]);
    let address = owner.address.clone();
    owner.ask("generatetoaddress", &json!([1, address]));

    let mine = owner.ask("getbalances", &json!([]))["mine"].clone();

    // The fee of the payment came back with the last block.
    let mined_sats = i64::from(BLOCK_COUNT + 1) * sats_of(&json!(COINBASE_COINS));
    let members = ["trusted", "untrusted_pending", "immature", "used"];
    let counted_sats: i64 = members.iter().map(|name| sats_of(&mine[name])).sum();
    assert_eq!(counted_sats, mined_sats, "{mine}");
    assert_eq!(mine["immature"], 0.0);
}

/// A payment that no node holds took the two mature coins of the address, together: `nonmempool` says so.
#[test]
fn derived_a_used_coin_spent_outside_the_mempool_is_told() {
    let mut owner = miner_of_one_address("wallet-used-held", &["-walletbroadcast=0"]);

    let mine = owner.ask("getbalances", &json!([]))["mine"].clone();

    assert_eq!(mine["nonmempool"], -2.0 * COINBASE_COINS, "{mine}");
}

/// The help lists the commands by theme, and explains one asked by its name.
#[test]
fn derived_the_help_names_every_command_it_explains() {
    let mut owner = Owner::start("node-help");
    let list = owner.ask("help", &json!([]));
    let list = list.as_str().unwrap();
    assert!(list.starts_with("== "), "a theme first");
    let names: Vec<&str> = list
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("== "))
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert!(names.len() > 70, "{}", names.len());
    for name in &names {
        let explained = owner.ask("help", &json!([name]));
        assert!(explained.as_str().unwrap().starts_with(name), "{name}");
    }
    let unknown = owner.ask("help", &json!(["nothing"]));
    assert_eq!(unknown, "help: unknown command: nothing");
}
