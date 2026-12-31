//! `generateblock` and `generatetodescriptor`: the blocks a test asks for, with the transactions it
//! names, on the node itself.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::Duration;

use daemon::Daemon;
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// A descriptor of one public key, and the address it pays.
const ONE_KEY: &str = "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
const EXTENDED_KEY: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
/// A reward matures once a hundred blocks follow it.
const BLOCKS_BEFORE_A_REWARD_IS_SPENT: u32 = 101;
const REWARD_BITCOINS: f64 = 50.0;
const INVALID_ADDRESS_OR_KEY: i64 = -5;
const INVALID_PARAMETER: i64 = -8;
const DESERIALIZATION_ERROR: i64 = -22;
const VERIFY_ERROR: i64 = -25;
/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);

/// A node whose wallet has one reward to spend.
fn node_with_a_coin(name: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0002"]);
    daemon.expect("createwallet", &json!(["miner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    let params = json!([BLOCKS_BEFORE_A_REWARD_IS_SPENT, address]);
    daemon.expect("generatetoaddress", &params);
    daemon
}

fn pay(daemon: &mut Daemon, bitcoins: f64) -> Value {
    daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, bitcoins]))
}

fn block_of(daemon: &mut Daemon, generated: &Value) -> Value {
    daemon.expect("getblock", &json!([generated["hash"], 2]))
}

fn txids_of(block: &Value) -> Vec<Value> {
    let transactions = block["tx"].as_array().unwrap();
    transactions
        .iter()
        .skip(1)
        .map(|transaction| transaction["txid"].clone())
        .collect()
}

/// The payments come in the order asked for, and the reward leaves their fees to nobody.
#[test]
fn passing_a_block_holds_the_payments_it_is_told_in_their_order() {
    let mut daemon = node_with_a_coin("generate-order");
    let first = pay(&mut daemon, 1.0);
    let second = pay(&mut daemon, 2.0);
    let raw_second = daemon.expect("getrawtransaction", &json!([second]));

    let generated = daemon.expect(
        "generateblock",
        &json!([FOREIGN_ADDRESS, [first, raw_second]]),
    );

    let block = block_of(&mut daemon, &generated);
    assert_eq!(txids_of(&block), [first, second]);
    let reward = &block["tx"][0]["vout"][0];
    assert_eq!(reward["value"].as_f64().unwrap(), REWARD_BITCOINS);
    assert_eq!(reward["scriptPubKey"]["address"], FOREIGN_ADDRESS);
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
    assert_eq!(
        daemon.expect("getbestblockhash", &json!([])),
        generated["hash"]
    );
}

#[test]
fn breaking_what_no_block_can_hold_is_refused() {
    let mut daemon = node_with_a_coin("generate-refusals");
    let first = pay(&mut daemon, 1.0);
    let raw_first = daemon.expect("getrawtransaction", &json!([first]));
    let missing = "0".repeat(64);
    let height = daemon.expect("getblockcount", &json!([]));
    let refused = [
        (
            json!(["moon", []]),
            INVALID_ADDRESS_OR_KEY,
            "Error: Invalid address or descriptor".to_owned(),
        ),
        (
            json!([format!("wpkh({EXTENDED_KEY}/0/*)"), []]),
            INVALID_PARAMETER,
            "Ranged descriptor not accepted. Maybe pass through deriveaddresses first?".to_owned(),
        ),
        (
            json!([format!("wpkh({EXTENDED_KEY}/0'/0)"), []]),
            INVALID_ADDRESS_OR_KEY,
            "Cannot derive script without private keys".to_owned(),
        ),
        (
            json!([FOREIGN_ADDRESS, [missing]]),
            INVALID_ADDRESS_OR_KEY,
            format!("Transaction {missing} not in mempool."),
        ),
        (
            json!([FOREIGN_ADDRESS, ["0102"]]),
            DESERIALIZATION_ERROR,
            "Transaction decode failed for 0102. Make sure the tx has at least one input."
                .to_owned(),
        ),
        (
            json!([FOREIGN_ADDRESS, [raw_first, raw_first]]),
            VERIFY_ERROR,
            "TestBlockValidity failed: bad-txns-inputs-missingorspent, CheckTxInputs: inputs missing/spent in transaction "
                .to_owned()
                + first.as_str().unwrap(),
        ),
    ];

    for (params, code, message) in refused {
        daemon.assert_refused("generateblock", &params, code, &message);
    }
    assert_eq!(daemon.expect("getblockcount", &json!([])), height);
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([first]));
}

/// A block only shown changes nothing, and is one the node takes once it is given.
#[test]
fn inverse_a_block_that_is_only_shown_is_taken_when_it_is_given() {
    let mut daemon = node_with_a_coin("generate-shown");
    let payment = pay(&mut daemon, 1.0);
    let height = daemon.expect("getblockcount", &json!([])).as_u64().unwrap();

    let shown = daemon.expect("generateblock", &json!([FOREIGN_ADDRESS, [payment], false]));
    assert_eq!(daemon.expect("getblockcount", &json!([])), height);
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([payment]));

    assert_eq!(
        daemon.expect("submitblock", &json!([shown["hex"]])),
        Value::Null
    );
    assert_eq!(daemon.expect("getblockcount", &json!([])), height + 1);
    assert_eq!(daemon.expect("getbestblockhash", &json!([])), shown["hash"]);
}

/// A block asked for without a payment leaves the mempool as it is.
#[test]
fn neutral_the_payments_not_named_stay_in_the_mempool() {
    let mut daemon = node_with_a_coin("generate-empty");
    let payment = pay(&mut daemon, 1.0);

    let generated = daemon.expect("generateblock", &json!([FOREIGN_ADDRESS, []]));

    assert_eq!(
        txids_of(&block_of(&mut daemon, &generated)),
        Vec::<Value>::new()
    );
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([payment]));
    assert!(generated.get("hex").is_none());
}

/// A descriptor pays what its address pays.
#[test]
fn derived_a_descriptor_pays_the_address_it_gives() {
    let mut daemon = Daemon::start("generate-descriptor");
    let described = daemon.expect("getdescriptorinfo", &json!([ONE_KEY]));
    let addresses = daemon.expect("deriveaddresses", &json!([described["descriptor"]]));

    let hashes = daemon.expect("generatetodescriptor", &json!([2, ONE_KEY]));

    assert_eq!(hashes.as_array().unwrap().len(), 2);
    let block = daemon.expect("getblock", &json!([hashes[1], 2]));
    let paid = &block["tx"][0]["vout"][0]["scriptPubKey"]["address"];
    assert_eq!(paid, &addresses[0]);
    daemon.assert_refused(
        "generatetodescriptor",
        &json!([1, "moon()"]),
        INVALID_ADDRESS_OR_KEY,
        "'moon()' is not a valid descriptor function",
    );
}

/// Asked for by several at once, empty blocks for the same address in the same second are often the same block: whoever
/// comes second has it too.
#[test]
fn breaking_a_block_found_by_two_calls_at_once_is_given_to_both() {
    const CALLERS: usize = 4;
    const BLOCKS_OF_EACH: usize = 25;
    let mut daemon = Daemon::start("generate-at-once");
    let mut callers = Vec::new();
    for _ in 0..CALLERS {
        let mut caller = daemon.another_caller();
        callers.push(std::thread::spawn(move || {
            for _ in 0..BLOCKS_OF_EACH {
                let made = caller.call("generateblock", &json!([FOREIGN_ADDRESS, []]), WITHIN);
                made.unwrap();
            }
        }));
    }

    for caller in callers {
        caller.join().unwrap();
    }

    let height = daemon.expect("getblockcount", &json!([])).as_u64().unwrap();
    assert!(height >= u64::try_from(BLOCKS_OF_EACH).unwrap());
}
