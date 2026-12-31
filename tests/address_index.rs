//! The address index on real daemons: a node that deletes its old blocks still finds any transaction by
//! its identifier, and what an address holds, received and spent.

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
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const MATURE_HEIGHT: u32 = 101;
/// Enough blocks for the first files of them to be deleted.
const BLOCK_COUNT: u32 = 1_000;
const PRUNED_HEIGHT: u32 = 700;
const PRUNED_WITH_THE_INDEX: [&str; 4] =
    ["-connect=0", "-prune=1", "-fastprune", "-addressindex=1"];
const NOBODYS_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const OTHER_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const MISC_ERROR: i64 = -1;
const INVALID_PARAMETER: i64 = -8;
const INVALID_ADDRESS_OR_KEY: i64 = -5;

fn wait_for(what: &str, mut is_there: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_there() {
        assert!(started.elapsed() < PATIENCE, "waited for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// An address of each kind that received two payments, in two blocks, then spent them in one.
struct UsedAddress {
    address: String,
    /// The transactions that paid it, then those that spent from it.
    transactions: Vec<Value>,
}

/// A node with every block, whose wallet made some payments, and one that keeps the address index and
/// deleted the first blocks, connected to it.
struct WholeAndIndexed {
    whole: Daemon,
    indexed: Daemon,
    connect: String,
    used: Vec<UsedAddress>,
}

impl WholeAndIndexed {
    fn start(name: &str) -> WholeAndIndexed {
        let whole_address = format!("127.0.0.1:{}", unused_local_port());
        let bind = format!("-bind={whole_address}");
        let listening = [
            "-listen=1",
            "-connect=0",
            "-prune=0",
            "-fallbackfee=0.0001",
            "-txindex=1",
            &bind,
        ];
        let mut whole = Daemon::start_with(&format!("{name}-whole"), &listening);
        let used = use_an_address_of_each_kind(&mut whole);
        let height = whole.expect("getblockcount", &json!([])).as_u64().unwrap();
        let more = u64::from(BLOCK_COUNT).saturating_sub(height);
        whole.expect("generatetoaddress", &json!([more, NOBODYS_ADDRESS]));

        let connect = format!("-connect={whole_address}");
        let arguments = [
            connect.as_str(),
            "-prune=1",
            "-fastprune",
            "-addressindex=1",
            "-rest=1",
        ];
        let indexed = Daemon::start_with(&format!("{name}-indexed"), &arguments);
        let mut nodes = WholeAndIndexed {
            whole,
            indexed,
            connect,
            used,
        };
        wait_for("the same tip", || {
            nodes.indexed.expect("getblockcount", &json!([])) == BLOCK_COUNT
        });
        wait_for("the end of the first blocks", || {
            let pruned = nodes
                .indexed
                .call("pruneblockchain", &json!([PRUNED_HEIGHT]));
            pruned.is_ok_and(|deleted| deleted.as_u64() > Some(u64::from(MATURE_HEIGHT) + 25))
        });
        nodes
    }
}

fn use_an_address_of_each_kind(node: &mut Daemon) -> Vec<UsedAddress> {
    node.expect("createwallet", &json!(["payer"]));
    let mining = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([5, mining]));
    node.expect(
        "generatetoaddress",
        &json!([MATURE_HEIGHT, NOBODYS_ADDRESS]),
    );
    let mut used = Vec::new();
    for kind in ["legacy", "p2sh-segwit", "bech32", "bech32m"] {
        used.extend(use_twin_addresses(node, kind));
    }
    used.extend(use_twin_addresses_with_moved_keys(node));
    used
}

/// Two addresses paid the same in the same blocks and spent in the same one, some of the inputs being written as no wallet
/// does: the key, the signature, then a swap. The rules of the chain take them, and the last value they push is no key.
fn use_twin_addresses_with_moved_keys(node: &mut Daemon) -> [UsedAddress; 2] {
    const KEYS: [&str; 2] = [
        "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW",
        "cTpB4YiyKiBcPxnefsDpbnDxFDffjqJob8wGCEDXxgQ7zQoMXJdH",
    ];
    let twins = KEYS.map(|key| {
        let described = node.expect("getdescriptorinfo", &json!([format!("pkh({key})")]));
        node.expect("deriveaddresses", &json!([described["descriptor"]]))[0].clone()
    });
    let mut transactions = Vec::new();
    let mut spends = Vec::new();
    for (amount, which_move) in [(1.5, [true, false]), (0.5, [false, true])] {
        for ((address, key), moves_the_key) in twins.iter().zip(KEYS).zip(which_move) {
            let paid = node.expect("sendtoaddress", &json!([address, amount]));
            let spend = signed_spend(node, &paid, address, key);
            spends.push(if moves_the_key {
                with_the_key_moved(node, &spend)
            } else {
                spend
            });
            transactions.push(paid);
        }
        node.expect("generatetoaddress", &json!([1, NOBODYS_ADDRESS]));
    }
    for spend in &spends {
        let decoded = node.expect("decoderawtransaction", &json!([spend]));
        transactions.push(decoded["txid"].clone());
    }
    node.expect("generateblock", &json!([NOBODYS_ADDRESS, spends]));
    twins.map(|address| UsedAddress {
        address: address.as_str().unwrap().to_owned(),
        transactions: transactions.clone(),
    })
}

/// A payment of all that `paid` gave to `address`, less a fee, signed with its `key`.
fn signed_spend(node: &mut Daemon, paid: &Value, address: &Value, key: &str) -> String {
    let transaction = node.expect("getrawtransaction", &json!([paid, 1]));
    let mut outputs = transaction["vout"].as_array().unwrap().iter();
    let output = outputs.find(|output| output["scriptPubKey"]["address"] == *address);
    let coin = json!({"txid": paid, "vout": output.unwrap()["n"]});
    let raw = node.expect(
        "createrawtransaction",
        &json!([[coin], [{NOBODYS_ADDRESS: 0.4}]]),
    );
    let signed = node.expect("signrawtransactionwithkey", &json!([raw, [key]]));
    signed["hex"].as_str().unwrap().to_owned()
}

/// `spend`, its only input showing the key first and the signature after it, put back in their order by the script itself.
fn with_the_key_moved(node: &mut Daemon, spend: &str) -> String {
    const OP_SWAP: &str = "7c";
    const PUSHED_KEY_DIGITS: usize = 2 * 34;
    let decoded = node.expect("decoderawtransaction", &json!([spend]));
    let script = decoded["vin"][0]["scriptSig"]["hex"].as_str().unwrap();
    let (signature, key) = script.split_at(script.len() - PUSHED_KEY_DIGITS);
    let moved = format!("{key}{signature}{OP_SWAP}");
    let with_length = |words: &str| format!("{:02x}{words}", words.len() / 2);
    spend.replace(&with_length(script), &with_length(&moved))
}

/// Two addresses of the same kind, paid the same in the same blocks and spent in the same one: only the
/// coins tell what was spent from the one or the other.
fn use_twin_addresses(node: &mut Daemon, kind: &str) -> [UsedAddress; 2] {
    node.expect("createwallet", &json!([kind]));
    node.expect("unloadwallet", &json!(["payer"]));
    let twins = [(); 2].map(|()| node.expect("getnewaddress", &json!(["", kind])));
    node.expect("unloadwallet", &json!([kind]));
    node.expect("loadwallet", &json!(["payer"]));
    let mut transactions = Vec::new();
    for amount in [1.5, 0.5] {
        for address in &twins {
            transactions.push(node.expect("sendtoaddress", &json!([address, amount])));
        }
        node.expect("generatetoaddress", &json!([1, NOBODYS_ADDRESS]));
    }
    node.expect("unloadwallet", &json!(["payer"]));
    node.expect("loadwallet", &json!([kind]));
    for amount in [1.4, 0.4, 1.4, 0.4] {
        let away = json!([NOBODYS_ADDRESS, amount]);
        transactions.push(node.expect("sendtoaddress", &away));
    }
    node.expect("generatetoaddress", &json!([1, NOBODYS_ADDRESS]));
    node.expect("unloadwallet", &json!([kind]));
    node.expect("loadwallet", &json!(["payer"]));
    twins.map(|address| UsedAddress {
        address: address.as_str().unwrap().to_owned(),
        transactions: transactions.clone(),
    })
}

/// What a transaction did for an address.
#[derive(Debug, Default, PartialEq, Eq)]
struct Share {
    txid: String,
    received_sats: u64,
    sent_sats: u64,
    inputs: u64,
}

/// What each transaction did for `address`, block by block, read in every block of a node that has them
/// all.
fn read_in_every_block(node: &mut Daemon, address: &str) -> BTreeMap<u32, Vec<Share>> {
    let mut by_height = BTreeMap::new();
    // The blocks after have no other payment.
    for height in 1..=MATURE_HEIGHT + 22 {
        let block_hash = node.expect("getblockhash", &json!([height]));
        let block = node.expect("getblock", &json!([block_hash, 3]));
        let mut shares = Vec::new();
        for transaction in block["tx"].as_array().unwrap() {
            let share = share_of(transaction, address);
            if share.inputs > 0 || share.received_sats > 0 {
                shares.push(share);
            }
        }
        if !shares.is_empty() {
            by_height.insert(height, shares);
        }
    }
    by_height
}

fn share_of(transaction: &Value, address: &str) -> Share {
    let mut share = Share {
        txid: transaction["txid"].as_str().unwrap().to_owned(),
        ..Share::default()
    };
    for output in transaction["vout"].as_array().unwrap() {
        if output["scriptPubKey"]["address"] == address {
            share.received_sats += sats_of(&output["value"]);
        }
    }
    for input in transaction["vin"].as_array().unwrap() {
        let taken = &input["prevout"];
        if taken["scriptPubKey"]["address"] == address {
            share.sent_sats += sats_of(&taken["value"]);
            share.inputs += 1;
        }
    }
    share
}

fn sats_of(amount: &Value) -> u64 {
    let text = amount.to_string();
    let (bitcoins, rest) = text.split_once('.').unwrap_or((&text, ""));
    format!("{bitcoins}{rest:0<8}").parse().unwrap()
}

/// A transaction of a deleted block is found by its identifier alone, as a node with every block finds
/// it, and so are the outputs it took.
#[test]
fn passing_a_transaction_of_a_deleted_block_is_found_by_its_identifier() {
    let mut nodes = WholeAndIndexed::start("transactions");
    for txid in nodes.used.iter().flat_map(|used| &used.transactions) {
        for verbosity in [0, 1, 2] {
            let asked = json!([txid, verbosity]);
            assert_eq!(
                nodes.indexed.expect("getrawtransaction", &asked),
                nodes.whole.expect("getrawtransaction", &asked),
                "verbosity {verbosity}"
            );
        }
        let proof = json!([[txid]]);
        assert_eq!(
            nodes.indexed.expect("gettxoutproof", &proof),
            nodes.whole.expect("gettxoutproof", &proof)
        );
    }
    let unknown = json!(["ab".repeat(32)]);
    nodes.indexed.assert_refused(
        "getrawtransaction",
        &unknown,
        INVALID_ADDRESS_OR_KEY,
        "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
    );
}

/// Where a transaction and a block are is told before anything is asked of a peer.
#[test]
fn neutral_asking_where_a_transaction_is_brings_no_block_back() {
    let mut nodes = WholeAndIndexed::start("places");
    let txid = nodes.used[0].transactions[0].clone();
    let paid = nodes.whole.expect("getrawtransaction", &json!([txid, 2]));
    let block_hash = paid["blockhash"].clone();
    let header = nodes.whole.expect("getblockheader", &json!([block_hash]));
    let node = &mut nodes.indexed;

    let told = node.expect("gettransactionheights", &json!([txid]));
    let expected = json!({"txid": txid, "heights": [header["height"]], "fees": [paid["fee"]]});
    assert_eq!(told, expected);
    let unknown = node.expect("gettransactionheights", &json!(["ab".repeat(32)]));
    assert_eq!(unknown["heights"], json!([]));
    let place = node.expect("getblockplace", &json!([block_hash]));
    assert_eq!(
        place,
        json!({"height": header["height"], "place": "absent"})
    );

    node.expect("getrawtransaction", &json!([txid]));
    let brought_back = node.expect("getblockplace", &json!([block_hash]));
    assert_eq!(brought_back["place"], "asked_again");
    let tip = node.expect("getbestblockhash", &json!([]));
    let last = node.expect("getblockplace", &json!([tip]));
    assert_eq!(last, json!({"height": BLOCK_COUNT, "place": "kept"}));
    let nowhere = json!(["cd".repeat(32)]);
    node.assert_refused(
        "getblockplace",
        &nowhere,
        INVALID_ADDRESS_OR_KEY,
        "Block not found",
    );
}

/// The REST interface finds the same transaction, its block named.
#[test]
fn inverse_the_rest_interface_finds_a_transaction_of_a_deleted_block_too() {
    let mut nodes = WholeAndIndexed::start("rest");
    let txid = nodes.used[0].transactions[0].as_str().unwrap().to_owned();
    let expected = nodes.whole.expect("getrawtransaction", &json!([txid, 1]));
    let answer = rest_answer(nodes.indexed.rpc_address, &format!("/rest/tx/{txid}.json"));
    assert_eq!(answer["hex"], expected["hex"]);
    assert_eq!(answer["blockhash"], expected["blockhash"]);
}

fn rest_answer(address: SocketAddr, path: &str) -> Value {
    let mut stream = TcpStream::connect(address).unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let (_head, body) = answer.split_once("\r\n\r\n").unwrap();
    rpc_client::with_plain_numbers(serde_json::from_str(body).unwrap())
}

/// For each kind of address, its balance, its blocks a page at a time, and its transactions in each: all
/// that a reading of every block finds, on a node that has deleted those blocks.
#[test]
fn passing_the_history_of_an_address_is_told_without_its_blocks() {
    let mut nodes = WholeAndIndexed::start("history");
    for used in &nodes.used {
        let expected = read_in_every_block(&mut nodes.whole, &used.address);
        assert_eq!(expected.len(), 3, "{}", used.address);
        assert_balance_of(&mut nodes.indexed, &used.address, &expected);
        assert_pages_of(&mut nodes.indexed, &used.address, &expected);
        assert_transactions_of(&mut nodes.indexed, &used.address, &expected);
    }
}

type History = BTreeMap<u32, Vec<Share>>;

fn sums_of(shares: &[Share]) -> (u64, u64) {
    let received = shares.iter().map(|share| share.received_sats).sum();
    (received, shares.iter().map(|share| share.sent_sats).sum())
}

fn assert_balance_of(node: &mut Daemon, address: &str, expected: &History) {
    let balance = node.expect("getaddressbalance", &json!([address]));
    let sums = expected.values().map(|shares| sums_of(shares));
    let (received, sent) = sums.fold((0, 0), |(received, sent), (more, less)| {
        (received + more, sent + less)
    });
    assert_eq!(received, 200_000_000);
    assert_eq!(sats_of(&balance["received"]), received, "{address}");
    assert_eq!(sats_of(&balance["sent"]), sent);
    assert_eq!(sats_of(&balance["balance"]), received - sent);
    assert_eq!(balance["block_count"], expected.len());
    assert_eq!(balance["first_height"], *expected.keys().next().unwrap());
    assert_eq!(balance["last_height"], *expected.keys().last().unwrap());
}

fn assert_pages_of(node: &mut Daemon, address: &str, expected: &History) {
    let mut before_height = Value::Null;
    for (height, shares) in expected.iter().rev() {
        let page = node.expect("getaddresshistory", &json!([address, 1, before_height]));
        let block = &page["blocks"][0];
        assert_eq!(block["height"], *height);
        let (received, sent) = sums_of(shares);
        assert_eq!(sats_of(&block["received"]), received);
        assert_eq!(sats_of(&block["sent"]), sent);
        before_height = page["next_before_height"].clone();
    }
    assert_eq!(before_height, Value::Null, "nothing after the first block");
}

fn assert_transactions_of(node: &mut Daemon, address: &str, expected: &History) {
    for (height, shares) in expected {
        let answer = node.expect("getaddresstransactions", &json!([address, height]));
        let told = answer["transactions"].as_array().unwrap();
        assert_eq!(told.len(), shares.len());
        for (transaction, share) in told.iter().zip(shares) {
            assert_eq!(transaction["txid"], share.txid, "{address}");
            assert_eq!(sats_of(&transaction["received"]), share.received_sats);
            assert_eq!(transaction["inputs"], share.inputs);
            assert_eq!(sats_of(&transaction["sent"]), share.sent_sats, "{address}");
        }
    }
}

/// Stopped, then started again without the blocks it has deleted: the index was on the disk with the
/// state, and goes on from there.
#[test]
fn derived_the_index_goes_on_after_a_restart() {
    let mut nodes = WholeAndIndexed::start("restart");
    let address = json!([nodes.used[0].address]);
    let before = nodes.indexed.expect("getaddressbalance", &address);
    let pruning = [
        nodes.connect.as_str(),
        "-prune=1",
        "-fastprune",
        "-addressindex=1",
    ];
    nodes.indexed.restart(&pruning);
    assert_eq!(nodes.indexed.expect("getaddressbalance", &address), before);
    nodes
        .whole
        .expect("generatetoaddress", &json!([1, NOBODYS_ADDRESS]));
    wait_for("the next block", || {
        let balance = nodes
            .indexed
            .expect("getaddressbalance", &json!([NOBODYS_ADDRESS]));
        balance["last_height"] == BLOCK_COUNT + 1
    });
}

/// An address that nobody spends from: its balance is what the unspent coins say.
#[test]
fn derived_the_balance_is_the_sum_of_the_unspent_coins() {
    let mut nodes = WholeAndIndexed::start("coins");
    let scripts = json!([format!("addr({NOBODYS_ADDRESS})")]);
    let coins = nodes
        .indexed
        .expect("scantxoutset", &json!(["start", scripts]));
    let balance = nodes
        .indexed
        .expect("getaddressbalance", &json!([NOBODYS_ADDRESS]));
    assert_eq!(balance["balance"], coins["total_amount"]);
    assert_eq!(balance["bestblock"], coins["bestblock"]);

    let mut heights = Vec::new();
    let mut before_height = Value::Null;
    loop {
        let asked = json!([NOBODYS_ADDRESS, 300, before_height]);
        let page = nodes.indexed.expect("getaddresshistory", &asked);
        for block in page["blocks"].as_array().unwrap() {
            heights.push(block["height"].as_u64().unwrap());
        }
        before_height = page["next_before_height"].clone();
        if before_height.is_null() {
            break;
        }
    }
    assert!(heights.is_sorted_by(|newer, older| newer > older));
    assert_eq!(balance["block_count"], heights.len());
}

/// The node leaves its branch for a longer one: what the first one paid goes with it, and what the
/// second paid takes its place.
#[test]
fn inverse_the_blocks_of_a_branch_left_are_no_longer_in_the_history() {
    let other_address = format!("127.0.0.1:{}", unused_local_port());
    let bind = format!("-bind={other_address}");
    let listening = ["-listen=1", "-connect=0", "-prune=0", &bind];
    let mut other = Daemon::start_with("index-other-branch", &listening);
    let arguments = ["-connect=0", "-prune=0", "-addressindex=1"];
    let mut node = Daemon::start_with("index-left-branch", &arguments);
    node.expect("generatetoaddress", &json!([3, NOBODYS_ADDRESS]));
    let paid = node.expect("getaddressbalance", &json!([NOBODYS_ADDRESS]));
    assert_eq!(paid["balance"], 150.0);
    other.expect("generatetoaddress", &json!([5, OTHER_ADDRESS]));

    node.expect("addnode", &json!([other_address, "onetry"]));
    wait_for("the longer branch", || {
        node.expect("getblockcount", &json!([])) == 5
    });

    let left = node.expect("getaddressbalance", &json!([NOBODYS_ADDRESS]));
    assert_eq!(left["balance"], 0.0);
    assert_eq!(left["block_count"], 0);
    let taken = node.expect("getaddressbalance", &json!([OTHER_ADDRESS]));
    assert_eq!(taken["balance"], 250.0);
    assert_eq!(taken["last_height"], 5);
}

/// Asked for on a node that has every block: they are read behind it, and the answers are the same.
#[test]
fn passing_a_node_with_every_block_makes_the_index_afterwards() {
    let mut node = Daemon::start_with("index-afterwards", &["-connect=0", "-prune=0"]);
    node.expect("generatetoaddress", &json!([1_200, NOBODYS_ADDRESS]));
    node.restart(&["-connect=0", "-prune=0", "-addressindex=1"]);
    wait_for("the old blocks", || {
        node.expect("getindexinfo", &json!([]))["addressindex"]["synced"] == true
    });
    let coins = json!(["start", [format!("addr({NOBODYS_ADDRESS})")]]);
    let coins = node.expect("scantxoutset", &coins);
    let balance = node.expect("getaddressbalance", &json!([NOBODYS_ADDRESS]));
    assert_eq!(balance["balance"], coins["total_amount"]);
    assert_eq!(balance["block_count"], 1_200);
}

/// One of the old blocks is damaged on the disk: the index says which, and never passes for whole.
#[test]
fn breaking_an_old_block_that_does_not_read_is_named() {
    let mut node = Daemon::start_with("index-damaged-block", &["-connect=0", "-prune=0"]);
    node.expect("generatetoaddress", &json!([1_200, NOBODYS_ADDRESS]));
    let blocks = node.directory.join("regtest/blocks/blocks-00000.dat");
    let arguments = ["-connect=0", "-prune=0", "-addressindex=1"];
    node.restart_after(&arguments, || {
        let mut bytes = std::fs::read(&blocks).unwrap();
        let written = bytes.iter().rposition(|byte| *byte != 0).unwrap();
        for byte in &mut bytes[written / 3..written / 3 + 200] {
            *byte ^= 0x55;
        }
        std::fs::write(&blocks, bytes).unwrap();
    });
    wait_for("the reason", || {
        node.log()
            .contains("does not read: the old blocks stay out")
    });
    let refusal = node
        .call("getaddressbalance", &json!([NOBODYS_ADDRESS]))
        .unwrap_err();
    assert!(refusal.to_string().contains("is being built"), "{refusal}");
    assert_eq!(node.expect("getblockcount", &json!([])), 1_200);
}

/// Asked for on a node that has deleted its first blocks: it does not start, says what to do, and
/// touches nothing.
#[test]
fn breaking_a_node_without_its_old_blocks_does_not_start_and_erases_nothing() {
    let mut nodes = WholeAndIndexed::start("deleted");
    let arguments = [nodes.connect.as_str(), "-prune=1", "-fastprune"];
    nodes.indexed.restart_after(&arguments, || {});
    let index = nodes.indexed.directory.join("regtest/indexes/address");
    assert!(index.is_dir(), "{}", index.display());
    let directory = nodes.indexed.directory.clone();
    nodes.indexed.leave();
    std::fs::remove_dir_all(&index).unwrap();
    let blocks = directory.join("regtest").join("blocks");
    let files_before = files_in(&blocks);

    let said = refusal_to_go_on(Network::Regtest, &directory, &PRUNED_WITH_THE_INDEX);

    assert!(said.contains("Nothing has been removed"), "{said}");
    let command = format!("\"{}\"", blocks.display());
    assert!(said.contains(&command), "{said}");
    assert!(said.contains("a little over two hours"), "{said}");
    assert_eq!(files_in(&blocks), files_before);
    // The node without the option starts as before.
    let mut node = Daemon::start_in(&directory, &["-connect=0", "-prune=1", "-fastprune"]);
    assert_eq!(node.expect("getblockcount", &json!([])), BLOCK_COUNT);
}

/// The command given by the refusal, run as it is written: the node starts again from nothing, with the
/// index, and has the whole history.
#[test]
fn inverse_the_command_of_the_refusal_starts_the_chain_again() {
    let mut nodes = WholeAndIndexed::start("again");
    let address = json!([nodes.used[0].address]);
    let expected = nodes.indexed.expect("getaddressbalance", &address);
    let directory = nodes.indexed.directory.clone();
    nodes.indexed.leave();
    std::fs::remove_dir_all(directory.join("regtest/indexes")).unwrap();
    let said = refusal_to_go_on(Network::Regtest, &directory, &PRUNED_WITH_THE_INDEX);
    let (shell, option, start) = if cfg!(windows) {
        ("powershell", "-Command", "Remove-Item")
    } else {
        ("sh", "-c", "rm -r")
    };
    let command = said
        .lines()
        .find(|line| line.trim_start().starts_with(start));

    let removed = std::process::Command::new(shell)
        .args([option, command.unwrap()])
        .status()
        .unwrap();
    assert!(removed.success());
    let arguments = [
        nodes.connect.as_str(),
        "-prune=1",
        "-fastprune",
        "-addressindex=1",
    ];
    let mut node = Daemon::start_in(&directory, &arguments);
    wait_for("the same tip", || {
        node.expect("getblockcount", &json!([])) == BLOCK_COUNT
    });
    assert_eq!(node.expect("getaddressbalance", &address), expected);
}

/// The chain started again beside an index that was left there: what it had is forgotten, and made again.
#[test]
fn neutral_an_index_left_beside_a_chain_that_starts_again_is_made_again() {
    let mut nodes = WholeAndIndexed::start("left-there");
    let address = json!([nodes.used[1].address]);
    let expected = nodes.indexed.expect("getaddressbalance", &address);
    let arguments = [
        nodes.connect.as_str(),
        "-prune=1",
        "-fastprune",
        "-addressindex=1",
    ];
    let network = nodes.indexed.directory.join("regtest");
    nodes.indexed.restart_after(&arguments, || {
        std::fs::remove_dir_all(network.join("blocks")).unwrap();
        std::fs::remove_file(network.join("utxo-set.bin")).unwrap();
    });
    wait_for("the same tip", || {
        nodes.indexed.expect("getblockcount", &json!([])) == BLOCK_COUNT
    });
    let balance = nodes.indexed.expect("getaddressbalance", &address);
    assert_eq!(balance, expected);
}

/// The coins are away for one start, as on a disk that is not there yet, and the blocks that made the index are deleted: the node does not start, keeps the
/// index as it is, and goes on with it once the coins are back.
#[test]
fn breaking_a_start_without_its_coins_keeps_an_index_that_nothing_can_make_again() {
    let mut nodes = WholeAndIndexed::start("coins-away");
    let address = json!([nodes.used[0].address]);
    let arguments = [
        nodes.connect.as_str(),
        "-prune=1",
        "-fastprune",
        "-addressindex=1",
    ];
    nodes.indexed.restart_after(&arguments, || {});
    let expected = nodes.indexed.expect("getaddressbalance", &address);
    let directory = nodes.indexed.directory.clone();
    nodes.indexed.leave();
    let coins = directory.join("regtest/utxo-set.bin");
    let coins_away = directory.join("coins-away");
    std::fs::rename(&coins, &coins_away).unwrap();

    let said = refusal_to_go_on(Network::Regtest, &directory, &PRUNED_WITH_THE_INDEX);

    assert!(
        said.contains("the coins of this node are not where it looks for them"),
        "{said}"
    );
    assert!(said.contains("Nothing has been removed"), "{said}");
    std::fs::rename(&coins_away, &coins).unwrap();
    let mut node = Daemon::start_in(&directory, &PRUNED_WITH_THE_INDEX);
    assert_eq!(node.expect("getblockcount", &json!([])), BLOCK_COUNT);
    let balance = node.expect("getaddressbalance", &address);
    assert_eq!(balance["received"], expected["received"]);
    assert_eq!(balance["sent"], expected["sent"]);
}

fn files_in(directory: &std::path::Path) -> Vec<(std::ffi::OsString, u64)> {
    let mut files: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), entry.metadata().unwrap().len())
        })
        .filter(|(name, _bytes)| name.to_string_lossy().ends_with(".dat"))
        .collect();
    files.sort();
    files
}

/// Without the option: no directory, no line of the index anywhere, and its commands say what they need.
#[test]
fn neutral_without_the_option_nothing_is_written() {
    let mut node = Daemon::start_with("index-off", &["-connect=0", "-prune=0"]);
    node.expect("generatetoaddress", &json!([5, NOBODYS_ADDRESS]));
    let needed = "This node keeps no address index. Start it with -addressindex=1.";
    for (method, params) in [
        ("getaddressbalance", json!([NOBODYS_ADDRESS])),
        ("getaddresshistory", json!([NOBODYS_ADDRESS])),
        ("getaddresstransactions", json!([NOBODYS_ADDRESS, 1])),
    ] {
        node.assert_refused(method, &params, MISC_ERROR, needed);
    }
    assert_eq!(node.expect("getindexinfo", &json!([])), json!({}));
    assert!(!node.directory.join("regtest/indexes").exists());
    assert!(!node.log().contains("address index"), "{}", node.log());
}

/// A node that answers nobody keeps the index all the same: blocks missed would be missed for good.
#[test]
fn derived_a_node_without_its_server_keeps_the_index() {
    let mut node = Daemon::start_with("index-without-server", &["-connect=0", "-prune=0"]);
    node.expect("generatetoaddress", &json!([3, NOBODYS_ADDRESS]));
    let directory = node.directory.clone();
    node.leave();
    let mut mute = std::process::Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-regtest")
        .arg(format!("-datadir={}", directory.display()))
        .args(["-connect=0", "-prune=0", "-server=0", "-addressindex=1"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let index = directory.join("regtest/indexes/address");
    wait_for("the index", || index.join("secret").is_file());
    mute.kill().unwrap();
    mute.wait().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn breaking_what_is_not_an_address_nor_a_page_is_refused() {
    let arguments = ["-connect=0", "-prune=0", "-addressindex=1"];
    let mut node = Daemon::start_with("index-refusals", &arguments);
    node.expect("generatetoaddress", &json!([1, NOBODYS_ADDRESS]));
    let refusals = [
        (
            "getaddressbalance",
            json!(["nobody"]),
            INVALID_ADDRESS_OR_KEY,
            "Invalid checksum or length of Base58 address (P2PKH or P2SH)",
        ),
        (
            "getaddresshistory",
            json!([NOBODYS_ADDRESS, 0]),
            INVALID_PARAMETER,
            "count must be from 1 to 1000",
        ),
        (
            "getaddresshistory",
            json!([NOBODYS_ADDRESS, 10, -1]),
            INVALID_PARAMETER,
            "Negative block height",
        ),
        (
            "getaddresstransactions",
            json!([NOBODYS_ADDRESS, 2]),
            INVALID_PARAMETER,
            "Block height out of range",
        ),
    ];
    for (method, params, code, message) in refusals {
        node.assert_refused(method, &params, code, message);
    }
    let never_seen = node.expect("getaddressbalance", &json!(["51"]));
    assert_eq!(never_seen["balance"], 0.0);
    assert_eq!(never_seen["block_count"], 0);
}
