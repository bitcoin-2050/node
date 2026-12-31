//! A wallet given old keys finds their coins: the daemon itself, alone on regtest, mines the blocks,
//! then reads them again for another wallet.

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::{Duration, UNIX_EPOCH};

use daemon::Daemon;
use rpc_client::RpcError;
use serde_json::{Value, json};

/// One coinbase matures, and the others do not.
const BLOCK_COUNT: u32 = 101;
/// What one mature coinbase of regtest pays.
const MATURE_COINS: f64 = 50.0;

impl Daemon {
    /// Mines [`BLOCK_COUNT`] blocks to a new wallet, and gives its descriptors, private keys
    /// included; the wallet is then unloaded.
    fn mine_to_a_wallet_then_leave_it(&mut self) -> Vec<Value> {
        self.expect("createwallet", &json!(["first"]));
        let address = self.expect("getnewaddress", &json!([]));
        self.expect("generatetoaddress", &json!([BLOCK_COUNT, address]));
        assert_eq!(self.mature_coins(), MATURE_COINS);
        let listed = self.expect("listdescriptors", &json!([true]));
        self.expect("unloadwallet", &json!(["first"]));
        listed["descriptors"].as_array().unwrap().clone()
    }

    fn mature_coins(&mut self) -> f64 {
        let balances = self.expect("getbalances", &json!([]));
        balances["mine"]["trusted"].as_f64().unwrap()
    }

    /// Each payment's transaction, amount and block.
    fn payments(&mut self) -> Vec<(Value, Value, Value)> {
        let listed = self.expect("listtransactions", &json!(["*", 500]));
        let payments = listed.as_array().unwrap().iter();
        payments
            .map(|paid| {
                (
                    paid["txid"].clone(),
                    paid["amount"].clone(),
                    paid["blockhash"].clone(),
                )
            })
            .collect()
    }

    /// Blocks mined at once are dated a little ahead of the clock: waits until it is past them.
    fn wait_past_the_last_block(&mut self) {
        let tip = self.expect("getbestblockhash", &json!([]));
        let header = self.expect("getblockheader", &json!([tip]));
        let last_block_time = Duration::from_secs(header["time"].as_u64().unwrap() + 1);
        while UNIX_EPOCH.elapsed().unwrap() <= last_block_time {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn transaction_count(&mut self) -> u64 {
        let info = self.expect("getwalletinfo", &json!([]));
        info["txcount"].as_u64().unwrap()
    }
}

/// The requests that import `descriptors`, for coins as old as the chain.
fn requests_since_the_first_block(descriptors: &[Value]) -> Value {
    let requests = descriptors.iter().map(|listed| {
        json!({
            "desc": listed["desc"],
            "timestamp": 0,
            "active": listed["active"],
            "internal": listed["internal"],
            "range": listed["range"],
        })
    });
    json!([requests.collect::<Vec<_>>()])
}

fn remote_error(answer: Result<Value, RpcError>) -> (i64, String) {
    match answer {
        Err(RpcError::Remote { code, message }) => (code, message),
        other => panic!("the call was not refused: {other:?}"),
    }
}

#[test]
fn passing_a_wallet_made_from_descriptors_finds_the_coins_they_were_paid() {
    let mut daemon = Daemon::start("restored");
    let descriptors = daemon.mine_to_a_wallet_then_leave_it();
    daemon.expect("createwallet", &json!(["second", false, true]));
    assert_eq!(daemon.transaction_count(), 0);

    let imported = daemon.expect(
        "importdescriptors",
        &requests_since_the_first_block(&descriptors),
    );

    for result in imported.as_array().unwrap() {
        assert_eq!(result["success"], json!(true), "{result}");
    }
    assert_eq!(daemon.mature_coins(), MATURE_COINS);
    assert_eq!(daemon.transaction_count(), u64::from(BLOCK_COUNT));
}

/// A payment to the first address of a wallet waits in the mempool. Its descriptors are imported, or its blocks read again: at once, the wallet knows
/// that the address is paid, and gives another one.
#[test]
fn breaking_a_wallet_just_read_again_gives_no_address_already_paid() {
    let mut daemon = Daemon::start_with("read-again", &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.mine_to_a_wallet_then_leave_it();
    daemon.expect("createwallet", &json!(["payee"]));
    let listed = daemon.expect("listdescriptors", &json!([true]));
    let descriptors = listed["descriptors"].as_array().unwrap().clone();
    let paid = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("unloadwallet", &json!(["payee"]));
    daemon.expect("loadwallet", &json!(["first"]));
    daemon.expect("sendtoaddress", &json!([paid, 1]));
    daemon.expect("unloadwallet", &json!(["first"]));

    daemon.expect("createwallet", &json!(["copy", false, true]));
    daemon.expect(
        "importdescriptors",
        &requests_since_the_first_block(&descriptors),
    );

    let known = daemon.expect("getaddressinfo", &json!([paid]));
    assert_eq!(known["ischange"], json!(false), "{known}");
    assert_ne!(daemon.expect("getnewaddress", &json!([])), paid);
}

#[test]
fn breaking_heights_outside_the_chain_are_refused() {
    let mut daemon = Daemon::start("heights");
    daemon.mine_to_a_wallet_then_leave_it();
    daemon.expect("createwallet", &json!(["second"]));

    let below = remote_error(daemon.call("rescanblockchain", &json!([-1])));
    let above = remote_error(daemon.call("rescanblockchain", &json!([0, BLOCK_COUNT + 1])));
    let backwards = remote_error(daemon.call("rescanblockchain", &json!([20, 10])));

    assert_eq!(below, (-8, "Invalid start_height".to_owned()));
    assert_eq!(above, (-8, "Invalid stop_height".to_owned()));
    assert_eq!(
        backwards,
        (
            -8,
            "stop_height must be greater than start_height".to_owned()
        )
    );
}

/// Reading the chain again teaches a wallet nothing it knows already.
#[test]
fn neutral_a_rescan_changes_nothing_a_wallet_knows() {
    let mut daemon = Daemon::start("again");
    daemon.mine_to_a_wallet_then_leave_it();
    daemon.expect("loadwallet", &json!(["first"]));
    let before = daemon.expect("listtransactions", &json!(["*", 500]));

    let rescanned = daemon.expect("rescanblockchain", &json!([]));

    assert_eq!(
        rescanned,
        json!({"start_height": 0, "stop_height": BLOCK_COUNT})
    );
    assert_eq!(
        daemon.expect("listtransactions", &json!(["*", 500])),
        before
    );
    assert_eq!(daemon.mature_coins(), MATURE_COINS);
}

/// What a wallet given a part of a range says: its mature coins, whether each of `addresses` is its own, and its payments.
fn told_of(
    daemon: &mut Daemon,
    addresses: &[Value],
) -> (f64, Vec<Value>, Vec<(Value, Value, Value)>) {
    let mut are_its_own = Vec::new();
    for address in addresses {
        let info = daemon.expect("getaddressinfo", &json!([address]));
        are_its_own.push(info["ismine"].clone());
    }
    (daemon.mature_coins(), are_its_own, daemon.payments())
}

/// A range need not start from zero: the wallet follows its positions and no other. Were those before it followed until the next start, a balance would
/// go down by itself.
#[test]
fn neutral_a_range_that_starts_later_says_the_same_after_a_restart_and_a_rescan() {
    const OPTIONS: [&str; 2] = ["-connect=0", "-fallbackfee=0.0001"];
    let mut daemon = Daemon::start_with("later-range", &OPTIONS);
    daemon.expect("createwallet", &json!(["payee"]));
    let listed = daemon.expect("listdescriptors", &json!([true]));
    let descriptors = listed["descriptors"].as_array().unwrap();
    let is_given_out = |one: &&Value| {
        let text = one["desc"].as_str().unwrap();
        text.starts_with("wpkh(") && one["internal"] == json!(false)
    };
    let descriptor = descriptors.iter().find(is_given_out).unwrap()["desc"].clone();
    let derived = daemon.expect("deriveaddresses", &json!([descriptor, [0, 110]]));
    let [before, inside] = [5, 105].map(|position: usize| derived[position].clone());
    daemon.expect("unloadwallet", &json!(["payee"]));
    daemon.mine_to_a_wallet_then_leave_it();
    daemon.expect("loadwallet", &json!(["first"]));
    daemon.expect("sendtoaddress", &json!([before, 1]));
    let paid_inside = daemon.expect("sendtoaddress", &json!([inside, 4]));
    let elsewhere = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, elsewhere]));
    daemon.expect("unloadwallet", &json!(["first"]));
    let addresses = [before, inside];

    for is_active in [true, false] {
        let name = format!("active {is_active}");
        daemon.expect("createwallet", &json!([name, false, true]));
        let request = json!([{
            "desc": descriptor, "timestamp": 0, "active": is_active, "range": [100, 110],
        }]);
        let imported = daemon.expect("importdescriptors", &json!([request]));
        assert_eq!(imported[0]["success"], json!(true), "{imported}");

        let at_once = told_of(&mut daemon, &addresses);
        daemon.restart(&OPTIONS);
        daemon.expect("loadwallet", &json!([name]));
        let after_a_restart = told_of(&mut daemon, &addresses);
        daemon.expect("rescanblockchain", &json!([]));
        let after_a_rescan = told_of(&mut daemon, &addresses);

        let (coins, are_its_own, payments) = &at_once;
        assert_eq!(
            (*coins, are_its_own),
            (4.0, &vec![json!(false), json!(true)])
        );
        let [(txid, _, _)] = payments.as_slice() else {
            unreachable!("one payment was made to the range: {payments:?}");
        };
        assert_eq!(txid, &paid_inside);
        assert_eq!(after_a_restart, at_once, "{name}");
        assert_eq!(after_a_rescan, at_once, "{name}");
        daemon.expect("unloadwallet", &json!([name]));
    }
}

/// The first wallet and the one made from its descriptors tell the same story.
#[test]
fn inverse_both_wallets_list_the_same_payments() {
    let mut daemon = Daemon::start("twins");
    let descriptors = daemon.mine_to_a_wallet_then_leave_it();
    daemon.expect("createwallet", &json!(["second", false, true]));
    daemon.expect(
        "importdescriptors",
        &requests_since_the_first_block(&descriptors),
    );
    let restored = daemon.payments();
    daemon.expect("unloadwallet", &json!(["second"]));
    daemon.expect("loadwallet", &json!(["first"]));

    assert_eq!(daemon.payments(), restored);
}

/// The history of a restored wallet shows when each payment was made, not when it was found.
#[test]
fn derived_a_payment_found_by_a_rescan_is_dated_by_its_block() {
    let mut daemon = Daemon::start("dates");
    let descriptors = daemon.mine_to_a_wallet_then_leave_it();
    daemon.expect("createwallet", &json!(["second", false, true]));
    daemon.wait_past_the_last_block();

    daemon.expect(
        "importdescriptors",
        &requests_since_the_first_block(&descriptors),
    );

    let listed = daemon.expect("listtransactions", &json!(["*", 500]));
    let payments = listed.as_array().unwrap();
    assert_eq!(payments.len(), usize::try_from(BLOCK_COUNT).unwrap());
    for paid in payments {
        assert_eq!(paid["time"], paid["blocktime"], "{paid}");
        assert!(paid["timereceived"].as_u64() > paid["blocktime"].as_u64());
    }
}

#[test]
fn derived_without_a_rescan_there_is_none_to_abort_nor_to_show() {
    let mut daemon = Daemon::start("idle");
    daemon.expect("createwallet", &json!(["alone"]));

    let aborted = daemon.expect("abortrescan", &json!([]));
    let info = daemon.expect("getwalletinfo", &json!([]));

    assert_eq!(aborted, json!(false));
    assert_eq!(info["scanning"], json!(false));
}

#[test]
fn breaking_a_reward_to_no_address_mines_nothing() {
    let mut daemon = Daemon::start("reward");

    let refused = remote_error(daemon.call("generatetoaddress", &json!([1, "nowhere"])));

    assert_eq!(refused, (-5, "Error: Invalid address".to_owned()));
    assert_eq!(daemon.expect("getblockcount", &json!([])), json!(0));
}
