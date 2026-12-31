//! A wallet whose keys are in a device. The device of these tests is a node of its own, that has the
//! keys and knows nothing of the chain; its program is a shell script that asks it to sign.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use daemon::Daemon;
use rpc_client::{RpcClient, RpcCookie, RpcError};
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The key that BIP341 gives for an output that no key spends.
const NOBODYS_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const NOBODYS_OTHER_KEY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const MISC_ERROR: i64 = -1;
const WALLET_ERROR: i64 = -4;
const VERIFY_ERROR: i64 = -25;
/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);

/// The device: the node that has the keys, and the directory of its program.
struct Device {
    node: Daemon,
    directory: PathBuf,
}

/// What the program does when it is asked to sign.
const SIGNS: &str = r#"read verb psbt
"$cli" -regtest -datadir="$node" -rpcport="$port" walletprocesspsbt "$psbt" true ALL true false | tr -d '\n'"#;

impl Device {
    /// A device with `on_signing` to do when it is asked to sign.
    fn new(name: &str, on_signing: &str) -> Device {
        let mut node = Daemon::start_with(&format!("{name}-device"), &["-connect=0"]);
        node.expect("createwallet", &json!(["keys"]));
        let directory = node.directory.join("program");
        fs::create_dir_all(&directory).unwrap();
        let listed = node.expect("listdescriptors", &json!([]));
        let listed = listed["descriptors"].as_array().unwrap();
        let descriptors_of = |is_internal: bool| {
            let of_the_side = listed
                .iter()
                .filter(|one| one["internal"] == json!(is_internal));
            of_the_side
                .map(|one| one["desc"].clone())
                .collect::<Vec<_>>()
        };
        let given = json!({"receive": descriptors_of(false), "internal": descriptors_of(true)});
        fs::write(directory.join("descriptors"), given.to_string()).unwrap();
        // The master key is named by the origin of every descriptor: `wpkh([1234abcd/84h/...`.
        let first = listed[0]["desc"].as_str().unwrap();
        let fingerprint = first.split_once('[').unwrap().1[..8].to_owned();
        let script = format!(
            r#"#!/bin/sh
cli='{cli}'; node='{node}'; port='{port}'; here='{here}'
signed_before=$(grep -c -e --stdin "$here/told" 2>/dev/null)
printf '%s\n' "$*" >> "$here/told"
case "$*" in
  *enumerate) echo '[{{"fingerprint": "{fingerprint}", "model": "a_model"}}]' ;;
  *getdescriptors*) cat "$here/descriptors" ;;
  *displayaddress*) cat "$here/shown" ;;
  *--stdin*) {on_signing} ;;
esac
"#,
            cli = env!("CARGO_BIN_EXE_bitcoin2050-cli"),
            node = node.directory.display(),
            port = node.rpc_address.port(),
            here = directory.display(),
        );
        fs::write(directory.join("program.sh"), script).unwrap();
        Device { node, directory }
    }

    fn option(&self) -> String {
        format!(
            "-signer=/bin/sh {}",
            self.directory.join("program.sh").display()
        )
    }

    fn told(&self) -> String {
        fs::read_to_string(self.directory.join("told")).unwrap()
    }
}

/// The parameters of `createwallet` for a wallet of a device.
fn of_a_device(name: &str) -> Value {
    json!([name, true, false, null, false, true, null, true])
}

/// A node whose only wallet is that of `device`, with a coin to spend.
fn owner(name: &str, device: &Device) -> Daemon {
    let options = [
        &device.option() as &str,
        "-connect=0",
        "-fallbackfee=0.0002",
    ];
    let mut daemon = Daemon::start_with(name, &options);
    daemon.expect("createwallet", &of_a_device("cold"));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, address]));
    daemon.expect("generatetoaddress", &json!([100, FOREIGN_ADDRESS]));
    daemon
}

fn mempool_size(daemon: &mut Daemon) -> Value {
    daemon.expect("getmempoolinfo", &json!([]))["size"].clone()
}

#[test]
fn passing_the_device_signs_what_the_wallet_sends() {
    let mut device = Device::new("signer-sends", SIGNS);
    let mut daemon = owner("signer-sends", &device);

    let sent = daemon.expect("send", &json!([{FOREIGN_ADDRESS: 1}]));

    assert_eq!(sent["complete"], json!(true));
    assert_eq!(mempool_size(&mut daemon), json!(1));
    let info = daemon.expect("getwalletinfo", &json!([]));
    assert_eq!(info["external_signer"], json!(true));
    assert_eq!(info["private_keys_enabled"], json!(false));
    let listed = daemon.expect("enumeratesigners", &json!([]));
    assert_eq!(listed["signers"][0]["name"], json!("a_model"));
    // The two give the same addresses, in the same order.
    let next = daemon.expect("getnewaddress", &json!([]));
    device.node.expect("getnewaddress", &json!([]));
    assert_eq!(next, device.node.expect("getnewaddress", &json!([])));
}

/// A PSBT that the wallet describes is signed by the device as well, and its fee can be raised.
#[test]
fn inverse_the_device_signs_a_psbt_and_the_payment_that_replaces_another() {
    let device = Device::new("signer-psbt", SIGNS);
    let mut daemon = owner("signer-psbt", &device);
    let params = json!([[], [{FOREIGN_ADDRESS: 2}], 0, {"fee_rate": 2}]);
    let funded = daemon.expect("walletcreatefundedpsbt", &params);
    let signed = daemon.expect("walletprocesspsbt", &json!([funded["psbt"]]));
    assert_eq!(signed["complete"], json!(true));
    let txid = daemon.expect("sendrawtransaction", &json!([signed["hex"]]));

    let replacement = daemon.expect("bumpfee", &json!([txid, {"fee_rate": 20}]));

    let waiting = daemon.expect("getrawmempool", &json!([]));
    assert_eq!(waiting, json!([replacement["txid"]]));
}

/// The address is told to the device as a descriptor with the way to its key, and must come back.
#[test]
fn derived_the_device_shows_the_address_that_the_wallet_gives() {
    let device = Device::new("signer-shows", SIGNS);
    let mut daemon = owner("signer-shows", &device);
    let address = daemon.expect("getnewaddress", &json!([]));
    let shown = device.directory.join("shown");
    fs::write(&shown, json!({"address": address}).to_string()).unwrap();

    let answer = daemon.expect("walletdisplayaddress", &json!([address]));

    assert_eq!(answer, json!({"address": address}));
    let descriptor = daemon.expect("getaddressinfo", &json!([address]))["desc"].clone();
    let told = format!("displayaddress --desc {}\n", descriptor.as_str().unwrap());
    assert!(device.told().ends_with(&told));

    fs::write(&shown, json!({"address": FOREIGN_ADDRESS}).to_string()).unwrap();
    daemon.assert_refused(
        "walletdisplayaddress",
        &json!([address]),
        MISC_ERROR,
        &format!("Signer echoed unexpected address {FOREIGN_ADDRESS}"),
    );
    daemon.assert_refused(
        "walletdisplayaddress",
        &json!([FOREIGN_ADDRESS]),
        MISC_ERROR,
        "There is no ScriptPubKeyManager for this address",
    );
}

/// A program that signs something else than what it was asked pays nobody.
#[test]
fn breaking_another_payment_than_the_one_asked_is_not_sent() {
    let signs_another = r#"read verb psbt; cat "$here/another""#;
    let mut device = Device::new("signer-another", signs_another);
    let mut daemon = owner("signer-another", &device);
    let coin = daemon.expect("listunspent", &json!([]))[0].clone();
    // The same coin, all of it to somebody else, signed by the right key.
    let spent = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
    let theft = daemon.expect("createpsbt", &json!([spent, [{FOREIGN_ADDRESS: 49.99}]]));
    let described = daemon.expect("walletprocesspsbt", &json!([theft, false]));
    let signed = device
        .node
        .expect("walletprocesspsbt", &json!([described["psbt"]]));
    assert_eq!(signed["complete"], json!(true));
    let answer = json!({"psbt": signed["psbt"]}).to_string();
    fs::write(device.directory.join("another"), answer).unwrap();

    daemon.assert_refused(
        "send",
        &json!([{FOREIGN_ADDRESS: 1}]),
        VERIFY_ERROR,
        "External signer failed to sign",
    );

    assert_eq!(mempool_size(&mut daemon), json!(0));
    assert_eq!(daemon.expect("listunspent", &json!([])), json!([coin]));
}

/// What the program does to sign the right payment with `hash_type`: `is_finished` when it makes the final scripts too.
fn signs_with(hash_type: &str, is_finished: bool) -> String {
    format!(
        r#"read verb psbt
"$cli" -regtest -datadir="$node" -rpcport="$port" walletprocesspsbt "$psbt" true {hash_type} true {is_finished} | tr -d '\n'"#
    )
}

/// One without the outputs, which anybody may then change.
fn signs_no_output(is_finished: bool) -> String {
    signs_with("NONE", is_finished)
}

/// The right payment, signed so that whoever sees it can have the coin paid to himself, is no payment either, whatever the coin and the form of the answer.
#[test]
fn breaking_a_signature_that_lets_others_change_the_payment_is_not_sent() {
    for (name, address_type, is_finished) in [
        ("signer-free-parts", "bech32", false),
        ("signer-free", "bech32", true),
        ("signer-free-old", "legacy", true),
        ("signer-free-taproot", "bech32m", true),
    ] {
        let device = Device::new(name, &signs_no_output(is_finished));
        let mut daemon = owner(name, &device);
        let address = daemon.expect("getnewaddress", &json!(["", address_type]));
        daemon.expect("generatetoaddress", &json!([1, address]));
        daemon.expect("generatetoaddress", &json!([100, FOREIGN_ADDRESS]));
        let coins = daemon.expect("listunspent", &json!([1, 999, [address]]));
        let (txid, vout) = (&coins[0]["txid"], &coins[0]["vout"]);
        let of_this_coin = json!({"inputs": [{"txid": txid, "vout": vout}]});

        daemon.assert_refused(
            "send",
            &json!([{FOREIGN_ADDRESS: 1}, null, "unset", 2, of_this_coin]),
            VERIFY_ERROR,
            "External signer failed to sign",
        );

        assert_eq!(mempool_size(&mut daemon), json!(0), "{name}");
    }
}

/// The first descriptor of the wallet of `daemon` that `is_it` says.
fn descriptor_of(daemon: &mut Daemon, with_secrets: bool, is_it: impl Fn(&str) -> bool) -> String {
    let answer = daemon.expect("listdescriptors", &json!([with_secrets]));
    let descriptors = answer["descriptors"].as_array().unwrap();
    let mut texts = descriptors.iter().map(|one| one["desc"].as_str().unwrap());
    texts.find(|text| is_it(text)).unwrap().to_owned()
}

fn import(daemon: &mut Daemon, descriptor: &str) {
    let info = daemon.expect("getdescriptorinfo", &json!([descriptor]));
    let with_checksum = format!("{descriptor}#{}", info["checksum"].as_str().unwrap());
    let request = json!({"desc": with_checksum, "timestamp": "now", "range": [0, 9]});
    let imported = daemon.expect("importdescriptors", &json!([[request]]));
    assert_eq!(imported[0]["success"], json!(true), "{imported}");
}

/// Gives `owner` and its `device` the coins that a key of the device spends by one of two leaves, and nothing else does; their first addresses.
fn addresses_of_two_leaves(owner: &mut Daemon, device: &mut Device) -> Vec<Value> {
    let of_a_key = descriptor_of(&mut device.node, true, |text| text.starts_with("tr("));
    let key = of_a_key[3..].split_once(')').unwrap().0;
    let secret = format!("tr({NOBODYS_KEY},{{pk({key}),pk({NOBODYS_OTHER_KEY})}})");
    import(&mut device.node, &secret);
    // The same without the secrets, and with where the key comes from.
    let of_leaves = descriptor_of(&mut device.node, false, |text| text.contains(NOBODYS_KEY));
    import(owner, of_leaves.split_once('#').unwrap().0);
    let addresses = owner.expect("deriveaddresses", &json!([of_leaves, [0, 2]]));
    addresses.as_array().unwrap().clone()
}

/// What such a payment ends by is the proof of the leaf: as long as a signature that says its type, and ended by any byte.
#[test]
fn passing_a_payment_that_the_device_finished_by_a_leaf_is_sent() {
    let mut device = Device::new("signer-leaf", &signs_with("ALL", true));
    let mut daemon = owner("signer-leaf", &device);
    let addresses = addresses_of_two_leaves(&mut daemon, &mut device);
    for address in &addresses {
        daemon.expect("generatetoaddress", &json!([1, address]));
    }
    daemon.expect("generatetoaddress", &json!([100, FOREIGN_ADDRESS]));

    for address in &addresses {
        let coins = daemon.expect("listunspent", &json!([1, 999, [address]]));
        let (txid, vout) = (&coins[0]["txid"], &coins[0]["vout"]);
        let of_this_coin = json!({"inputs": [{"txid": txid, "vout": vout}]});
        let params = json!([{FOREIGN_ADDRESS: 1}, null, "unset", 2, of_this_coin]);

        let sent = daemon.expect("send", &params);

        assert_eq!(sent["complete"], json!(true));
    }
    assert_eq!(mempool_size(&mut daemon), json!(addresses.len()));
}

/// Asked for by its owner, such a signature is what the device was asked for.
#[test]
fn neutral_a_signature_that_covers_less_is_taken_when_it_was_asked_for() {
    let device = Device::new("signer-free-asked", &signs_no_output(true));
    let mut daemon = owner("signer-free-asked", &device);
    let coin = daemon.expect("listunspent", &json!([]))[0].clone();
    let spent = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
    let payment = daemon.expect("createpsbt", &json!([spent, [{FOREIGN_ADDRESS: 49.99}]]));

    let signed = daemon.expect("walletprocesspsbt", &json!([payment, true, "NONE"]));

    assert_eq!(signed["complete"], json!(true));
}

/// Without a program, or without a device, nothing is made and nothing is signed; and the commands that
/// sign by themselves say which one to use.
#[test]
fn breaking_a_wallet_whose_device_is_not_there_signs_nothing() {
    let device = Device::new("signer-away", SIGNS);
    let mut daemon = owner("signer-away", &device);
    for method in ["sendtoaddress", "sendmany"] {
        let params = match method {
            "sendtoaddress" => json!([FOREIGN_ADDRESS, 1]),
            _ => json!(["", {FOREIGN_ADDRESS: 1}]),
        };
        daemon.assert_refused(
            method,
            &params,
            WALLET_ERROR,
            "Error: sendtoaddress and sendmany are not supported for wallets with external signers; use send instead",
        );
    }

    daemon.restart(&["-connect=0", "-fallbackfee=0.0002", "-wallet=cold"]);

    daemon.assert_refused(
        "send",
        &json!([{FOREIGN_ADDRESS: 1}]),
        VERIFY_ERROR,
        "External signer not found",
    );
    daemon.assert_refused(
        "enumeratesigners",
        &json!([]),
        MISC_ERROR,
        "Error: restart the node with -signer=<cmd>",
    );
    daemon.expect("unloadwallet", &json!(["cold"]));
    daemon.assert_refused(
        "createwallet",
        &of_a_device("another"),
        MISC_ERROR,
        "restart the node with -signer=<cmd>",
    );
    let known = daemon.expect("listwalletdir", &json!([]));
    assert_eq!(
        known,
        json!({"wallets": [{"name": "cold", "warnings": []}]})
    );
    daemon.assert_refused(
        "createwallet",
        &json!(["another", false, false, null, false, true, null, true]),
        WALLET_ERROR,
        "Private keys must be disabled when using an external signer",
    );
}

/// The owner of the device takes the time to read its screen: meanwhile the node takes blocks and the
/// wallet answers.
#[test]
fn neutral_the_node_and_the_wallet_go_on_while_the_device_waits() {
    let waits = format!(r#"while [ ! -e "$here/button" ]; do sleep 0.05; done; {SIGNS}"#);
    let device = Device::new("signer-waits", &waits);
    let mut daemon = owner("signer-waits", &device);
    let button = device.directory.join("button");
    let (address, cookie) = (
        daemon.rpc_address,
        RpcCookie::read_from_file(&daemon.directory.join("regtest/.cookie")).unwrap(),
    );
    let sender = thread::spawn(move || {
        let mut client = RpcClient::new(address, cookie);
        client.call("send", &json!([{FOREIGN_ADDRESS: 1}]), 2 * WITHIN)
    });
    wait_until_told(&device, "--stdin");

    let asked_at = Instant::now();
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    let balance = daemon.expect("getbalance", &json!([]));

    assert!(asked_at.elapsed() < WITHIN);
    assert_eq!(balance, json!(50.0));
    assert!(!sender.is_finished());
    fs::write(&button, "").unwrap();
    let sent = sender.join().unwrap().unwrap();
    assert_eq!(sent["complete"], json!(true));
    assert_eq!(mempool_size(&mut daemon), json!(1));
}

fn wait_until_told(device: &Device, words: &str) {
    let started = Instant::now();
    while !device.told().contains(words) {
        assert!(started.elapsed() < WITHIN, "the device was never asked");
        thread::sleep(POLL);
    }
}

/// The wallet is the one of the device again after a power cut.
#[test]
fn inverse_the_wallet_of_a_device_outlives_a_power_cut() {
    let device = Device::new("signer-power-cut", SIGNS);
    let option = device.option();
    let mut daemon = Daemon::start_with("signer-power-cut", &[&option, "-connect=0"]);
    daemon.expect("createwallet", &of_a_device("cold"));
    let before = daemon.expect("listdescriptors", &json!([]));

    daemon.restart_after_a_kill(&[&option, "-connect=0", "-wallet=cold"]);

    assert_eq!(daemon.expect("listdescriptors", &json!([])), before);
    let info = daemon.expect("getwalletinfo", &json!([]));
    assert_eq!(info["external_signer"], json!(true));
}

/// The program is given to the shell of nobody: its words are its own, whatever they hold.
#[test]
fn neutral_the_words_of_the_option_are_run_as_they_are() {
    let directory = daemon::fresh_directory("signer-words");
    fs::create_dir_all(&directory).unwrap();
    let mark = Path::new(&directory).join("mark");
    let option = format!("-signer=/bin/echo []; touch {}", mark.display());
    let mut node = Daemon::start_with("signer-words-node", &[&option, "-connect=0"]);

    let answer = node.call("enumeratesigners", &json!([]));

    assert!(answer.is_err());
    assert!(!mark.exists());
    fs::remove_dir_all(&directory).unwrap();
}

/// The program signs the n-th payment once the file `button-<n>` is there. It counts those before it, and not its own once it has said that it was asked: on a
/// busy computer the next one is asked in between, and the two would wait for the same button.
fn signs_at_the_button() -> String {
    format!(
        r#"number=$((signed_before + 1)); while [ ! -e "$here/button-$number" ]; do sleep 0.05; done; {SIGNS}"#
    )
}

/// A payment asked of a node by somebody else, who waits for its answer.
type WaitingCall = thread::JoinHandle<Result<Value, RpcError>>;

/// The owner of a device that waits for its button before each signature, with two coins of 50 bitcoins, the older one first.
struct PatientOwner {
    device: Device,
    daemon: Daemon,
    first_coin: Value,
    second_coin: Value,
}

impl PatientOwner {
    fn new(name: &str) -> PatientOwner {
        let device = Device::new(name, &signs_at_the_button());
        let mut daemon = owner(name, &device);
        let address = daemon.expect("getnewaddress", &json!([]));
        daemon.expect("generatetoaddress", &json!([1, address]));
        daemon.expect("generatetoaddress", &json!([100, FOREIGN_ADDRESS]));
        let coins = daemon.expect("listunspent", &json!([]));
        let mut coins = coins.as_array().unwrap().clone();
        assert_eq!(coins.len(), 2);
        coins.sort_by_key(|coin| std::cmp::Reverse(coin["confirmations"].as_u64()));
        PatientOwner {
            device,
            daemon,
            first_coin: coins[0].clone(),
            second_coin: coins[1].clone(),
        }
    }

    /// Asks for `method`, and comes back once the device shows the payment, the `number`-th that it is given.
    fn ask(&self, number: usize, method: &'static str, params: Value) -> WaitingCall {
        let mut caller = self.daemon.another_caller();
        let asked = thread::spawn(move || caller.call(method, &params, 2 * WITHIN));
        let started = Instant::now();
        while self.device.told().matches("--stdin").count() < number {
            assert!(!asked.is_finished(), "{:?}", asked.join());
            assert!(started.elapsed() < WITHIN, "the device was never asked");
            thread::sleep(POLL);
        }
        asked
    }

    fn press(&self, number: usize) {
        let button = format!("button-{number}");
        fs::write(self.device.directory.join(button), "").unwrap();
    }

    /// Pays `amount` to somebody with the first coin alone; the txid.
    fn pay_with_the_first_coin(&mut self, amount: f64) -> Value {
        let coin = json!({"txid": self.first_coin["txid"], "vout": self.first_coin["vout"]});
        let options = json!({"inputs": [coin], "add_inputs": false});
        let params = json!([{FOREIGN_ADDRESS: amount}, null, "unset", 5, options]);
        self.press(1);
        self.daemon.expect("send", &params)["txid"].clone()
    }

    fn mine(&mut self, block_count: u32) {
        let params = json!([block_count, FOREIGN_ADDRESS]);
        self.daemon.expect("generatetoaddress", &params);
    }

    fn may_spend_the_second_coin(&mut self) -> bool {
        let offered = self.daemon.expect("listunspent", &json!([]));
        let second = self.second_coin["txid"].clone();
        let mut offered = offered.as_array().unwrap().iter();
        offered.any(|coin| coin["txid"] == second)
    }

    fn waiting(&mut self) -> Value {
        self.daemon.expect("getrawmempool", &json!([]))
    }
}

fn refusal_of(call: WaitingCall) -> (i64, String) {
    match call.join().unwrap() {
        Err(RpcError::Remote { code, message }) => (code, message),
        other => panic!("not refused: {other:?}"),
    }
}

/// All of the first coin but a few thousand satoshis: whoever raises the fee of such a payment needs the second coin.
const NEARLY_ALL_OF_A_COIN: f64 = 49.9999;

/// The first payment is in a block when the owner presses the button: nothing is left to replace, and the coin added to the replacement is still his.
#[test]
fn breaking_a_payment_confirmed_while_the_device_signs_its_replacement_is_not_replaced() {
    let mut patient = PatientOwner::new("signer-mined");
    let paid = patient.pay_with_the_first_coin(NEARLY_ALL_OF_A_COIN);
    let replacement = patient.ask(2, "bumpfee", json!([paid, {"fee_rate": 200}]));

    patient.mine(1);
    patient.press(2);

    let mined = "Transaction has been mined, or is conflicted with a mined transaction";
    assert_eq!(refusal_of(replacement), (WALLET_ERROR, mined.to_owned()));
    assert!(patient.may_spend_the_second_coin());
}

/// The same, so many blocks later that the wallet was told of none of them.
#[test]
fn derived_a_wallet_far_behind_its_node_replaces_no_payment_that_was_confirmed() {
    let mut patient = PatientOwner::new("signer-far-behind");
    let paid = patient.pay_with_the_first_coin(NEARLY_ALL_OF_A_COIN);
    let replacement = patient.ask(2, "bumpfee", json!([paid, {"fee_rate": 200}]));

    patient.mine(30);
    patient.press(2);

    assert_eq!(refusal_of(replacement).0, WALLET_ERROR);
    assert!(patient.may_spend_the_second_coin());
}

/// Its change was spent meanwhile: the replacement would throw away a payment that its owner was told is sent.
#[test]
fn breaking_a_payment_spent_from_while_the_device_signs_its_replacement_is_not_replaced() {
    let mut patient = PatientOwner::new("signer-child");
    let paid = patient.pay_with_the_first_coin(10.0);
    let replacement = patient.ask(2, "bumpfee", json!([paid, {"fee_rate": 50}]));
    let of_all_the_coins = json!([{FOREIGN_ADDRESS: 80}, null, "unset", 5]);
    let next = patient.ask(3, "send", of_all_the_coins);

    patient.press(3);
    let next = next.join().unwrap().unwrap();
    patient.press(2);

    let (_, message) = refusal_of(replacement);
    assert_eq!(message, "Transaction has descendants in the wallet");
    let mut waiting = vec![paid.to_string(), next["txid"].to_string()];
    waiting.sort_unstable();
    let mut there: Vec<String> = patient
        .waiting()
        .as_array()
        .unwrap()
        .iter()
        .map(Value::to_string)
        .collect();
    there.sort_unstable();
    assert_eq!(there, waiting);
}

/// The coin that the replacement adds went elsewhere.
#[test]
fn breaking_a_replacement_whose_added_coin_was_spent_meanwhile_is_not_kept() {
    let mut patient = PatientOwner::new("signer-added-coin");
    let paid = patient.pay_with_the_first_coin(NEARLY_ALL_OF_A_COIN);
    let replacement = patient.ask(2, "bumpfee", json!([paid, {"fee_rate": 200}]));
    let next = patient.ask(3, "send", json!([{FOREIGN_ADDRESS: 20}, null, "unset", 5]));

    patient.press(3);
    next.join().unwrap().unwrap();
    patient.press(2);

    let spent = "Error: a coin of this payment was spent by another one while the signer was asked";
    assert_eq!(refusal_of(replacement), (WALLET_ERROR, spent.to_owned()));
    assert_eq!(patient.waiting().as_array().unwrap().len(), 2);
}

/// The block of the coin that the replacement adds left the chain, and the coin with it.
#[test]
fn breaking_a_replacement_whose_added_coin_left_the_chain_is_not_kept() {
    let mut patient = PatientOwner::new("signer-lost-coin");
    let paid = patient.pay_with_the_first_coin(NEARLY_ALL_OF_A_COIN);
    let replacement = patient.ask(2, "bumpfee", json!([paid, {"fee_rate": 200}]));
    let mined = patient
        .daemon
        .expect("gettransaction", &json!([patient.second_coin["txid"]]));

    let left = json!([mined["blockhash"]]);
    patient.daemon.expect("invalidateblock", &left);
    patient.press(2);

    let (code, message) = refusal_of(replacement);
    assert_eq!(code, WALLET_ERROR);
    assert!(message.contains("is gone"), "{message}");
    let original = patient.daemon.expect("gettransaction", &json!([paid]));
    assert_eq!(original["replaced_by_txid"], Value::Null);
}

/// Asks for `method`, which spends all the coins, the change of a first payment with them; that payment is then replaced and its replacement mined, and the
/// owner presses the button at last: the refusal, and whether the second coin is still his to spend.
fn all_the_coins_after_a_replacement(
    name: &str,
    method: &'static str,
    params: Value,
) -> ((i64, String), bool) {
    let mut patient = PatientOwner::new(name);
    let paid = patient.pay_with_the_first_coin(10.0);
    let orphan = patient.ask(2, method, params);
    let replacement = patient.ask(3, "bumpfee", json!([paid, {"fee_rate": 50}]));
    patient.press(3);
    replacement.join().unwrap().unwrap();

    patient.mine(1);
    patient.press(2);

    (refusal_of(orphan), patient.may_spend_the_second_coin())
}

/// The payment that made one of its coins is replaced and gone: no block could hold it, and it would keep the second coin.
#[test]
fn breaking_a_payment_whose_coin_is_gone_once_the_device_signed_is_not_kept() {
    let gone = "Error: a coin of this payment is gone: the payment that made it was replaced, or left the chain, while the signer was asked";
    let refused = ((WALLET_ERROR, gone.to_owned()), true);

    let sent = json!([{FOREIGN_ADDRESS: 80}, null, "unset", 5]);
    assert_eq!(
        all_the_coins_after_a_replacement("signer-orphan", "send", sent),
        refused
    );
    let emptied = json!([[FOREIGN_ADDRESS], null, "unset", 5]);
    assert_eq!(
        all_the_coins_after_a_replacement("signer-emptied", "sendall", emptied),
        refused
    );
}

/// Blocks came that hold nothing of the wallet: the payment is replaced as if the owner had been quick.
#[test]
fn neutral_a_payment_still_waiting_when_the_device_signed_is_replaced() {
    let mut patient = PatientOwner::new("signer-still-waiting");
    let paid = patient.pay_with_the_first_coin(NEARLY_ALL_OF_A_COIN);
    let replacement = patient.ask(2, "bumpfee", json!([paid, {"fee_rate": 200}]));

    let empty = json!([FOREIGN_ADDRESS, []]);
    patient.daemon.expect("generateblock", &empty);
    patient.press(2);

    let replacement = replacement.join().unwrap().unwrap();
    assert_eq!(patient.waiting(), json!([replacement["txid"]]));
    assert!(!patient.may_spend_the_second_coin());
}
