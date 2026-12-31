//! What a shop asks its wallet: the label of each address, what each received, what happened since the last block it saw,
//! and a text signed with one of its keys.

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

/// An address of nobody here.
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// One coinbase can be spent.
const BLOCK_COUNT: u32 = 101;
const WALLET_ERROR: i64 = -4;
const INVALID_ADDRESS: i64 = -5;
const INVALID_PARAMETER: i64 = -8;
const INVALID_LABEL: i64 = -11;
const TYPE_ERROR: i64 = -3;

/// A daemon whose wallet has one coin to spend, and three addresses with a label.
struct Shop {
    daemon: Daemon,
    /// Two addresses of the label `rent`.
    rent: [Value; 2],
    /// A legacy address of the label `cafe`.
    cafe: Value,
}

impl Shop {
    fn open(name: &str) -> Shop {
        let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0001"]);
        daemon.expect("createwallet", &json!(["shop"]));
        let mined = daemon.expect("getnewaddress", &json!(["mined"]));
        daemon.expect("generatetoaddress", &json!([BLOCK_COUNT, mined]));
        let mut address = |params: Value| daemon.expect("getnewaddress", &params);
        let rent = [address(json!(["rent"])), address(json!(["rent"]))];
        let cafe = address(json!(["cafe", "legacy"]));
        Shop { daemon, rent, cafe }
    }

    fn ask(&mut self, method: &str, params: &Value) -> Value {
        self.daemon.expect(method, params)
    }

    fn pay(&mut self, address: &Value, amount: f64) -> Value {
        self.ask("sendtoaddress", &json!([address, amount]))
    }

    fn mine(&mut self) -> Value {
        self.ask("generatetoaddress", &json!([1, FOREIGN_ADDRESS]))[0].clone()
    }
}

/// Each address adds up what it was paid, spent or not, once it has the confirmations asked.
#[test]
fn passing_what_an_address_and_a_label_received_adds_up() {
    let mut shop = Shop::open("received");
    let [first, second] = shop.rent.clone();
    shop.pay(&first, 1.0);
    shop.pay(&first, 2.0);
    shop.mine();
    let late = shop.pay(&second, 0.5);

    assert_eq!(shop.ask("getreceivedbyaddress", &json!([first])), 3.0);
    assert_eq!(shop.ask("getreceivedbylabel", &json!(["rent"])), 3.0);
    assert_eq!(shop.ask("getreceivedbylabel", &json!(["rent", 0])), 3.5);
    let listed = shop.ask("listreceivedbyaddress", &json!([0, false, false, second]));
    assert_eq!(
        listed,
        json!([{"address": second, "amount": 0.5, "confirmations": 0, "label": "rent", "txids": [late]}])
    );
    let by_label = shop.ask("listreceivedbylabel", &json!([1, true]));
    let rent = by_label
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["label"] == "rent")
        .unwrap();
    assert_eq!(
        rent,
        &json!({"amount": 3.0, "confirmations": 1, "label": "rent"})
    );
}

/// The reward of a block is not money received until it can be spent, unless it is asked.
#[test]
fn neutral_a_reward_too_young_counts_only_when_asked() {
    let mut shop = Shop::open("received-young");
    let labels = json!(["mined"]);

    let ripe = shop.ask("getreceivedbylabel", &labels);
    let all = shop.ask("getreceivedbylabel", &json!(["mined", 1, true]));

    assert_eq!(ripe, 50.0);
    assert_eq!(all, 50.0 * f64::from(BLOCK_COUNT));
}

/// The reward of a block that left the chain is no money received, even for who counts what no block holds.
#[test]
fn breaking_the_reward_of_a_block_that_left_is_not_received() {
    let mut shop = Shop::open("received-left");
    let with_what_waits = json!(["mined", 0, true]);
    let before = shop.ask("getreceivedbylabel", &with_what_waits);
    assert_eq!(before, 50.0 * f64::from(BLOCK_COUNT));

    let last = shop.ask("getbestblockhash", &json!([]));
    shop.ask("invalidateblock", &json!([last]));

    let after = shop.ask("getreceivedbylabel", &with_what_waits);
    assert_eq!(after, 50.0 * f64::from(BLOCK_COUNT - 1));
}

#[test]
fn breaking_an_address_or_a_label_of_someone_else_is_refused() {
    let mut shop = Shop::open("received-refused");
    let daemon = &mut shop.daemon;
    for (method, params, code, message) in [
        (
            "getreceivedbyaddress",
            json!([FOREIGN_ADDRESS]),
            WALLET_ERROR,
            "Address not found in wallet",
        ),
        (
            "getreceivedbyaddress",
            json!(["nothing"]),
            INVALID_ADDRESS,
            "Invalid Bitcoin address",
        ),
        (
            "getreceivedbylabel",
            json!(["nobody"]),
            WALLET_ERROR,
            "Label not found in wallet",
        ),
        (
            "getreceivedbylabel",
            json!(["*"]),
            INVALID_LABEL,
            "Invalid label name",
        ),
        (
            "listreceivedbyaddress",
            json!([1, false, false, "nothing"]),
            WALLET_ERROR,
            "address_filter parameter was invalid",
        ),
        (
            "setlabel",
            json!(["nothing", "x"]),
            INVALID_ADDRESS,
            "Invalid Bitcoin address",
        ),
        (
            "setlabel",
            json!([FOREIGN_ADDRESS, "*"]),
            INVALID_LABEL,
            "Invalid label name",
        ),
        (
            "getaddressesbylabel",
            json!(["nobody"]),
            INVALID_LABEL,
            "No addresses with label nobody",
        ),
        (
            "listlabels",
            json!(["lent"]),
            INVALID_PARAMETER,
            "Invalid 'purpose' argument, must be a known purpose string, typically 'send', or 'receive'.",
        ),
    ] {
        daemon.assert_refused(method, &params, code, message);
    }
}

/// A label moves with its address, and is still there after a power cut.
#[test]
fn inverse_a_label_changed_is_found_again_after_a_kill() {
    let arguments = ["-connect=0", "-wallet=shop"];
    let mut shop = Shop::open("labels");
    let [first, second] = shop.rent.clone();
    let mut both_addresses = serde_json::Map::new();
    for address in [&first, &second] {
        both_addresses.insert(
            address.as_str().unwrap().into(),
            json!({"purpose": "receive"}),
        );
    }
    assert_eq!(
        shop.ask("getaddressesbylabel", &json!(["rent"])),
        Value::Object(both_addresses)
    );

    shop.ask("setlabel", &json!([second, "flat"]));
    shop.ask("setlabel", &json!([FOREIGN_ADDRESS, "baker"]));
    shop.daemon.restart_after_a_kill(&arguments);

    assert_eq!(
        shop.ask("listlabels", &json!([])),
        json!(["baker", "cafe", "flat", "mined", "rent"])
    );
    assert_eq!(shop.ask("listlabels", &json!(["send"])), json!(["baker"]));
    assert_eq!(
        shop.ask("getaddressesbylabel", &json!(["flat"])),
        json!({second.as_str().unwrap(): {"purpose": "receive"}})
    );
}

/// Who polls gives back `lastblock`: nothing is missed, and a payment taken back by another chain is told.
#[test]
fn passing_what_happened_since_a_block_misses_nothing_a_chain_took_back() {
    let mut shop = Shop::open("since-block");
    let mut other = Daemon::start("since-block-other");
    for height in 1..=BLOCK_COUNT {
        let hash = shop.ask("getblockhash", &json!([height]));
        let block = shop.ask("getblock", &json!([hash, 0]));
        other.expect("submitblock", &json!([block]));
    }
    let start = shop.ask("listsinceblock", &json!([]))["lastblock"].clone();
    let first = shop.rent[0].clone();
    let paid = shop.pay(&first, 1.0);
    let lost_block = shop.mine();

    let since = shop.ask("listsinceblock", &json!([start]));
    let received = since["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["category"] == "receive")
        .unwrap();
    assert_eq!(
        (&received["txid"], &received["label"]),
        (&paid, &json!("rent"))
    );
    assert_eq!(since["lastblock"], lost_block);
    assert_eq!(since["removed"], json!([]));
    let told = since["transactions"].as_array().unwrap();
    assert!(
        told.iter().all(|entry| entry["txid"] == paid),
        "what came before is not told again: {told:?}"
    );
    let nothing_new = shop.ask("listsinceblock", &json!([lost_block]));
    assert_eq!(nothing_new["transactions"], json!([]));

    // Two blocks elsewhere outweigh the one that held the payment.
    for hash in other
        .expect("generatetoaddress", &json!([2, FOREIGN_ADDRESS]))
        .as_array()
        .unwrap()
    {
        let block = other.expect("getblock", &json!([hash, 0]));
        shop.ask("submitblock", &json!([block]));
    }
    let after = shop.ask("listsinceblock", &json!([lost_block]));
    let removed = after["removed"].as_array().unwrap();
    assert!(removed.iter().all(|entry| entry["txid"] == paid));
    assert_eq!(removed.len(), 2, "sent and received: {removed:?}");
    shop.daemon.assert_refused(
        "listsinceblock",
        &json!(["00".repeat(32)]),
        INVALID_ADDRESS,
        "Block not found",
    );
    shop.daemon.assert_refused(
        "listsinceblock",
        &json!([start, 0]),
        INVALID_PARAMETER,
        "Invalid parameter",
    );
}

/// Two coins spent together say they have one owner, and so does the change.
#[test]
fn derived_addresses_spent_together_make_one_group() {
    let mut shop = Shop::open("groupings");
    let [first, second] = shop.rent.clone();
    // One payment to both: a second one could spend what the first gave, and join the addresses at once.
    let mut both_payments = serde_json::Map::new();
    both_payments.insert(first.as_str().unwrap().into(), json!(1.0));
    both_payments.insert(second.as_str().unwrap().into(), json!(2.0));
    let named = json!({"amounts": both_payments, "fee_rate": 2});
    shop.daemon.expect("sendmany", &named);
    shop.mine();
    let group_of = |groups: &Value, address: &Value| {
        let groups = groups.as_array().unwrap();
        let has_it = |group: &&Value| {
            let members = group.as_array().unwrap();
            members.iter().any(|member| member[0] == *address)
        };
        groups.iter().find(has_it).unwrap().clone()
    };
    let apart = shop.ask("listaddressgroupings", &json!([]));
    assert_eq!(group_of(&apart, &first), json!([[first, 1.0, "rent"]]));

    let coins = shop.ask("listunspent", &json!([1, 9_999_999, [first, second]]));
    let inputs: Vec<Value> = coins
        .as_array()
        .unwrap()
        .iter()
        .map(|coin| json!({"txid": coin["txid"], "vout": coin["vout"]}))
        .collect();
    let all = json!([[FOREIGN_ADDRESS], null, "unset", 1, {"inputs": inputs}]);
    shop.ask("sendall", &all);

    let together = shop.ask("listaddressgroupings", &json!([]));
    let group = group_of(&together, &first);
    assert_eq!(group, group_of(&together, &second));
    assert_eq!(group.as_array().unwrap().len(), 2);
    assert_eq!(group[0][1], 0.0, "spent");
}

/// The owner of an address signs a text; anyone checks it, and nothing else passes.
#[test]
fn passing_a_text_is_signed_by_the_owner_of_an_address() {
    let mut shop = Shop::open("messages");
    let cafe = shop.cafe.clone();
    let text = "opened on the first of May";

    let signature = shop.ask("signmessage", &json!([cafe, text]));

    let verdict = |verifier: &mut Shop, said: &str| {
        verifier.ask("verifymessage", &json!([cafe, signature, said]))
    };
    assert_eq!(verdict(&mut shop, text), true);
    assert_eq!(verdict(&mut shop, "opened on the second of May"), false);
    let segwit = shop.rent[0].clone();
    let daemon = &mut shop.daemon;
    daemon.assert_refused(
        "signmessage",
        &json!([segwit, text]),
        TYPE_ERROR,
        "Address does not refer to key",
    );
    daemon.assert_refused(
        "signmessage",
        &json!(["mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", text]),
        WALLET_ERROR,
        "Private key not available",
    );
    daemon.assert_refused(
        "verifymessage",
        &json!([cafe, "no signature", text]),
        TYPE_ERROR,
        "Malformed base64 encoding",
    );
    daemon.expect("encryptwallet", &json!(["secret"]));
    daemon.assert_refused(
        "signmessage",
        &json!([cafe, text]),
        -13,
        "Error: Please enter the wallet passphrase with walletpassphrase first.",
    );
}
