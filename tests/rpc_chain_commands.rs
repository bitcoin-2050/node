//! The commands about blocks, coins and templates, on real daemons: a block is judged the same whether it is
//! proposed or given, a coin is found where it is, and a miner that waits is told of the next block.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/crafted_blocks.rs"]
mod crafted_blocks;
#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::str::FromStr;
use std::time::Duration;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{BlockHash, OutPoint};
use crafted_blocks::{Mutation, Spendable, SpendableCoin, Template, craft_block};
use daemon::Daemon;
use rpc_client::{RpcClient, RpcCookie};
use serde_json::{Value, json};

const SUBSIDY_SATS: u64 = 5_000_000_000;
const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const SEGWIT: &str = r#"{"rules": ["segwit"]}"#;
const LONG_WAIT: Duration = Duration::from_secs(60);

fn segwit() -> Value {
    serde_json::from_str(SEGWIT).unwrap()
}

/// What the daemon gives to mine on, as the crafted blocks take it.
fn template_of(daemon: &mut Daemon) -> Template {
    let given = daemon.expect("getblocktemplate", &json!([segwit()]));
    let number = |name: &str| u32::try_from(given[name].as_u64().unwrap()).unwrap();
    Template {
        version: i32::try_from(given["version"].as_i64().unwrap()).unwrap(),
        previous_block_hash: BlockHash::from_str(given["previousblockhash"].as_str().unwrap())
            .unwrap(),
        current_time: number("curtime"),
        minimum_time: number("mintime"),
        bits: u32::from_str_radix(given["bits"].as_str().unwrap(), 16).unwrap(),
        height: number("height"),
        coinbase_value_sats: given["coinbasevalue"].as_u64().unwrap(),
    }
}

fn any_coin() -> SpendableCoin {
    SpendableCoin {
        outpoint: OutPoint::null(),
        value_sats: SUBSIDY_SATS,
    }
}

/// Mines one block whose coinbase anyone can spend, and gives that coin.
fn mine_a_free_coin(daemon: &mut Daemon) -> SpendableCoin {
    let nothing_to_spend = Spendable {
        mature: any_coin(),
        immature: any_coin(),
    };
    let block = craft_block(Mutation::None, &template_of(daemon), &nothing_to_spend).unwrap();
    let verdict = daemon.expect("submitblock", &json!([serialize_hex(&block)]));
    assert_eq!(verdict, Value::Null);
    SpendableCoin {
        outpoint: OutPoint {
            txid: block.txdata[0].compute_txid(),
            vout: 0,
        },
        value_sats: SUBSIDY_SATS,
    }
}

/// A daemon at the height 102, with a coin a hundred blocks deep and a young one.
fn daemon_with_coins(name: &str) -> (Daemon, Spendable) {
    let mut daemon = Daemon::start(name);
    let mature = mine_a_free_coin(&mut daemon);
    daemon.expect("generatetoaddress", &json!([100, ANY_ADDRESS]));
    let immature = mine_a_free_coin(&mut daemon);
    (daemon, Spendable { mature, immature })
}

/// Each defect a block may have gets the same answer proposed, then given; proposing changes
/// nothing. Only a proof of work is not asked of a proposal: it has none yet (BIP23).
#[test]
fn breaking_a_faulty_block_is_judged_the_same_proposed_or_given() {
    let (mut daemon, spendable) = daemon_with_coins("faulty-blocks");
    let tip = daemon.expect("getbestblockhash", &json!([]));
    let template = template_of(&mut daemon);

    for mutation in Mutation::ALL {
        let block = craft_block(mutation, &template, &spendable).unwrap();
        let block_hex = serialize_hex(&block);
        let expected = json!(mutation.expected_reason());

        let proposal = json!([{"mode": "proposal", "data": block_hex}]);
        let proposed = daemon.expect("getblocktemplate", &proposal);
        if mutation == Mutation::HighHash {
            assert_eq!(proposed, Value::Null);
        } else {
            assert_eq!(proposed, expected, "{mutation:?} proposed");
        }
        if mutation.expected_reason().is_some() {
            let given = daemon.expect("submitblock", &json!([block_hex]));
            assert_eq!(given, expected, "{mutation:?} given");
        }
        assert_eq!(daemon.expect("getbestblockhash", &json!([])), tip);
    }
}

/// A block the node knows is told apart from a new one, proposed as given.
#[test]
fn neutral_a_block_already_there_is_a_duplicate() {
    let (mut daemon, spendable) = daemon_with_coins("known-blocks");
    let tip = daemon.expect("getbestblockhash", &json!([]));
    let known = daemon.expect("getblock", &json!([tip, 0]));
    let template = template_of(&mut daemon);
    let refused = craft_block(Mutation::CoinbaseOverpays, &template, &spendable).unwrap();
    let refused = serialize_hex(&refused);
    daemon.expect("submitblock", &json!([refused]));

    for (block, answer) in [
        (json!(known), "duplicate"),
        (json!(refused), "duplicate-invalid"),
    ] {
        let proposal = json!([{"mode": "proposal", "data": block}]);
        assert_eq!(daemon.expect("getblocktemplate", &proposal), answer);
        assert_eq!(daemon.expect("submitblock", &json!([block])), answer);
    }
    let tips = daemon.expect("getchaintips", &json!([]));
    let statuses: Vec<&Value> = tips
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| &entry["status"])
        .collect();
    assert_eq!(statuses, ["invalid", "active"]);
}

/// The questions of a miner, each wrong in its turn.
#[test]
fn breaking_each_wrong_question_of_a_miner_is_named() {
    let mut daemon = Daemon::start("wrong-templates");
    let no_segwit = "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})";
    for (request, code, message) in [
        (json!([{}]), -8, no_segwit),
        (json!([{"rules": ["taproot"]}]), -8, no_segwit),
        (json!([{"mode": 5}]), -8, "Invalid mode"),
        (
            json!([{"mode": "other", "rules": ["segwit"]}]),
            -8,
            "Invalid mode",
        ),
        (
            json!([{"mode": "proposal"}]),
            -3,
            "Missing data String key for proposal",
        ),
        (
            json!([{"mode": "proposal", "data": "00"}]),
            -22,
            "Block decode failed",
        ),
        (
            json!([{"rules": [5]}]),
            -3,
            "JSON value of type number is not of expected type string",
        ),
        (
            json!([{"rules": ["segwit"], "longpollid": "aa"}]),
            -8,
            "longpollid must be of length 64 (not 2, for 'aa')",
        ),
    ] {
        daemon.assert_refused("getblocktemplate", &request, code, message);
    }
    daemon.assert_refused("submitblock", &json!(["00"]), -22, "Block decode failed");
}

/// A miner that waits with the identifier of its template is answered when the next block comes.
#[test]
fn passing_a_miner_that_waits_is_told_of_the_next_block() {
    let mut daemon = Daemon::start("long-poll");
    daemon.expect("generatetoaddress", &json!([1, ANY_ADDRESS]));
    let template = daemon.expect("getblocktemplate", &json!([segwit()]));
    let request = json!([{"rules": ["segwit"], "longpollid": template["longpollid"]}]);
    let cookie = RpcCookie::read_from_file(&daemon.directory.join("regtest/.cookie")).unwrap();
    let address = daemon.rpc_address;

    let waiting = std::thread::spawn(move || {
        let mut miner = RpcClient::new(address, cookie);
        miner.call("getblocktemplate", &request, LONG_WAIT).unwrap()
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(!waiting.is_finished(), "it waits for a change");
    let mined = daemon.expect("generatetoaddress", &json!([1, ANY_ADDRESS]));
    let answered = waiting.join().unwrap();

    assert_eq!(answered["previousblockhash"], mined[0]);
    assert_eq!(answered["height"], 3);
}

/// A coin of a block, then spent by a payment that waits, then the coin this payment makes.
#[test]
fn passing_a_coin_is_found_where_it_is() {
    let mut daemon = Daemon::start_with("coins", &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.expect("createwallet", &json!(["savings"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([101, address]));
    let coin = daemon.expect("listunspent", &json!([]))[0].clone();
    let tip = daemon.expect("getbestblockhash", &json!([]));

    let in_a_block = daemon.expect("gettxout", &json!([coin["txid"], 0]));
    assert_eq!(in_a_block["bestblock"], tip);
    assert_eq!(in_a_block["confirmations"], 101);
    assert_eq!(in_a_block["value"], 50.0);
    assert_eq!(in_a_block["coinbase"], true);
    assert_eq!(in_a_block["scriptPubKey"]["address"], address);

    let payment = daemon.expect("sendtoaddress", &json!([address, 50, "", "", true]));
    let spent = daemon.expect("gettxout", &json!([coin["txid"], 0]));
    let without_what_waits = daemon.expect("gettxout", &json!([coin["txid"], 0, false]));
    let made = daemon.expect("gettxout", &json!([payment, 0]));
    assert_eq!(spent, Value::Null);
    assert_eq!(without_what_waits, in_a_block);
    assert_eq!(made["confirmations"], 0);
    assert_eq!(made["coinbase"], false);
    assert_eq!(
        daemon.expect("gettxout", &json!([payment, 0, false])),
        Value::Null
    );
    assert_eq!(daemon.expect("gettxout", &json!([payment, 9])), Value::Null);
    daemon.assert_refused(
        "gettxout",
        &json!([payment, 4_294_967_296_i64]),
        -1,
        "JSON integer out of range",
    );
}

/// The set of coins, counted under each hash: the same counts, one hash at most.
#[test]
fn derived_the_coins_count_the_same_under_every_hash() {
    let (mut daemon, _) = daemon_with_coins("coin-set");
    let default = daemon.expect("gettxoutsetinfo", &json!([]));
    assert_eq!(default["height"], 102);
    assert_eq!(default["txouts"], 102);
    assert_eq!(default["total_amount"], 5_100.0);

    let serialized = daemon.expect("gettxoutsetinfo", &json!(["hash_serialized_3"]));
    let by_product = daemon.expect("gettxoutsetinfo", &json!(["muhash"]));
    let without_hash = daemon.expect("gettxoutsetinfo", &json!(["none"]));

    assert_eq!(serialized, default);
    assert_eq!(by_product["muhash"].as_str().unwrap().len(), 64);
    for (counted, hash_name) in [(serialized, "hash_serialized_3"), (by_product, "muhash")] {
        let mut without = counted;
        without.as_object_mut().unwrap().remove(hash_name).unwrap();
        assert_eq!(without, without_hash);
    }
    let by_height = "Querying specific block heights requires coinstatsindex";
    daemon.assert_refused("gettxoutsetinfo", &json!(["none", 5]), -8, by_height);
}

/// Two branches from the first block: the shorter is known and not followed, the longer replaces
/// the active one, which then stays as a branch once valid.
#[test]
fn inverse_a_longer_branch_takes_the_place_of_the_active_one() {
    let mut first = Daemon::start("branch-first");
    let mut second = Daemon::start("branch-second");
    let shared = first.expect("generatetoaddress", &json!([1, ANY_ADDRESS]));
    let shared_block = first.expect("getblock", &json!([shared[0], 0]));
    second.expect("submitblock", &json!([shared_block]));
    let mut mine_on_second = |block_count: u32| -> Vec<Value> {
        let other_address = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
        let hashes = second.expect("generatetoaddress", &json!([block_count, other_address]));
        hashes
            .as_array()
            .unwrap()
            .iter()
            .map(|hash| second.expect("getblock", &json!([hash, 0])))
            .collect()
    };
    let old_tip = first.expect("generatetoaddress", &json!([2, ANY_ADDRESS]))[1].clone();
    let statuses = |daemon: &mut Daemon| -> Vec<(u64, u64, String)> {
        let tips = daemon.expect("getchaintips", &json!([]));
        tips.as_array()
            .unwrap()
            .iter()
            .map(|tip| {
                let number = |name: &str| tip[name].as_u64().unwrap();
                let status = tip["status"].as_str().unwrap().to_owned();
                (number("height"), number("branchlen"), status)
            })
            .collect()
    };

    let shorter = mine_on_second(1);
    let answer = first.expect("submitblock", &json!([shorter[0]]));
    assert_eq!(answer, "inconclusive");
    assert_eq!(
        statuses(&mut first),
        [
            (3, 0, "active".to_owned()),
            (2, 1, "valid-headers".to_owned())
        ]
    );
    for block in mine_on_second(2) {
        first.expect("submitblock", &json!([block]));
    }

    assert_eq!(
        statuses(&mut first),
        [(4, 0, "active".to_owned()), (3, 2, "valid-fork".to_owned())]
    );
    let old_block = first.expect("getblockheader", &json!([old_tip]));
    assert_eq!(old_block["confirmations"], -1);
}

/// A package tried without being sent: a child is judged with its parent, and what a package may
/// not be is said for each of its payments.
#[test]
fn passing_payments_that_depend_on_each_other_are_tried_together() {
    let mut payer = Daemon::start_with("package-payer", &["-connect=0", "-fallbackfee=0.0001"]);
    let mut judge = Daemon::start("package-judge");
    payer.expect("createwallet", &json!(["savings"]));
    let address = payer.expect("getnewaddress", &json!([]));
    for hash in payer
        .expect("generatetoaddress", &json!([101, address]))
        .as_array()
        .unwrap()
    {
        let block = payer.expect("getblock", &json!([hash, 0]));
        judge.expect("submitblock", &json!([block]));
    }
    let mut bytes_of_a_payment = || {
        let sent = payer.expect("sendtoaddress", &json!([address, 20, "", "", true]));
        payer.expect("gettransaction", &json!([sent]))["hex"].clone()
    };
    let (parent, child) = (bytes_of_a_payment(), bytes_of_a_payment());

    let alone = judge.expect("testmempoolaccept", &json!([[child]]));
    let together = judge.expect("testmempoolaccept", &json!([[parent, child]]));
    let backwards = judge.expect("testmempoolaccept", &json!([[child, parent]]));
    let too_dear = judge.expect("testmempoolaccept", &json!([[parent, child], 0.000_01]));

    assert_eq!(alone[0]["reject-reason"], "missing-inputs");
    assert_eq!(
        (&together[0]["allowed"], &together[1]["allowed"]),
        (&json!(true), &json!(true))
    );
    for answer in backwards.as_array().unwrap() {
        assert_eq!(answer["package-error"], "package-not-sorted");
        assert_eq!(answer.get("allowed"), None);
    }
    assert_eq!(too_dear[0]["reject-reason"], "max-fee-exceeded");
    assert_eq!(too_dear[1].get("allowed"), None);
    assert_eq!(judge.expect("getrawmempool", &json!([])), json!([]));
    let wrong_kind = "JSON value of type number is not of expected type string";
    judge.assert_refused("testmempoolaccept", &json!([[5]]), -3, wrong_kind);
    let count = "Array must contain between 1 and 25 transactions.";
    judge.assert_refused("testmempoolaccept", &json!([[]]), -8, count);
    let not_read = "TX decode failed: 00 Make sure the tx has at least one input.";
    judge.assert_refused("testmempoolaccept", &json!([["00"]]), -22, not_read);
}
