//! What the wallet refuses, on a real daemon: each wrong request is answered with its number and its reason, and
//! changes nothing.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use bitcoin2050::chain::ChainName;
use bitcoin2050::rpc::script_display::descriptor_checksum;
use bitcoin2050::wallet::keys::extended::ExtendedPrivateKey;
use daemon::Daemon;
use serde_json::{Value, json};

const BLOCK_COUNT: u32 = 102;
const PUBLIC_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const OTHER_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const NO_SUCH_HASH: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

fn extended_private_key() -> String {
    ExtendedPrivateKey::from_seed(&[7; 16])
        .unwrap()
        .encode(ChainName::Regtest)
        .into_string()
}

fn extended_public_key() -> String {
    ExtendedPrivateKey::from_seed(&[7; 16])
        .unwrap()
        .to_public()
        .encode(ChainName::Regtest)
}

/// A daemon alone, whose wallet has two coins to spend.
fn owner(name: &str) -> (Daemon, Value) {
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.expect("createwallet", &json!(["savings"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([BLOCK_COUNT, address]));
    (daemon, address)
}

/// `method` called with each of these parameters is refused with its number and its message.
fn check_refusals(daemon: &mut Daemon, method: &str, cases: &[(Value, i64, &str)]) {
    for (params, code, message) in cases {
        daemon.assert_refused(method, params, *code, message);
    }
}

/// One request of an import: `descriptor` with its checksum, and `more` members.
fn import_of(descriptor: &str, more: &Value) -> Value {
    let mut request = json!({
        "desc": format!("{descriptor}#{}", descriptor_checksum(descriptor)),
        "timestamp": "now",
    });
    for (name, value) in more.as_object().unwrap() {
        request[name] = value.clone();
    }
    request
}

/// Each request of an import has its own answer: the ones refused say why, and nothing is imported.
#[test]
fn breaking_each_descriptor_refused_says_why() {
    let mut daemon = Daemon::start("refused-imports");
    daemon.expect("createwallet", &json!(["savings", false, true]));
    let (private, public) = (extended_private_key(), extended_public_key());
    let ranged = format!("wpkh({private}/0/*)");
    let both_chains = format!("wpkh({private}/<0;1>/*)");
    let single = format!("wpkh({private}/0/1)");
    let two_forms = "Range must be specified as end or as [begin,end]";
    let cases: Vec<(Value, i64, &str)> = vec![
        (json!({"timestamp": 1}), -8, "Descriptor not found."),
        (
            json!({"desc": 5, "timestamp": 1}),
            -3,
            "JSON value of type number is not of expected type string",
        ),
        (
            import_of(&ranged, &json!({"active": "yes"})),
            -3,
            "JSON value of type string is not of expected type bool",
        ),
        (
            json!({"desc": ranged, "timestamp": 1}),
            -5,
            "Missing checksum",
        ),
        (
            import_of(&both_chains, &json!({"internal": true})),
            -5,
            "Cannot have multipath descriptor while also specifying 'internal'",
        ),
        (
            import_of(&single, &json!({"range": 5})),
            -8,
            "Range should not be specified for an un-ranged descriptor",
        ),
        (
            import_of(&ranged, &json!({"range": [0, 10], "next_index": 11})),
            -8,
            "next_index is out of range",
        ),
        (
            import_of(&ranged, &json!({"range": [1, 2, 3]})),
            -8,
            two_forms,
        ),
        (import_of(&ranged, &json!({"range": "all"})), -8, two_forms),
        (
            import_of(&ranged, &json!({"range": [5, 1]})),
            -8,
            "Range specified as [begin,end] must not have begin after end",
        ),
        (
            import_of(&ranged, &json!({"range": [-1, 5]})),
            -8,
            "Range should be greater or equal than 0",
        ),
        (
            import_of(&ranged, &json!({"range": [0, 2_147_483_648_i64]})),
            -8,
            "End of range is too high",
        ),
        (
            import_of(&ranged, &json!({"range": 1_000_000})),
            -8,
            "Range is too large",
        ),
        (
            import_of(&single, &json!({"active": true})),
            -8,
            "Active descriptors must be ranged",
        ),
        (
            import_of(&both_chains, &json!({"range": 5, "label": "a"})),
            -8,
            "Multipath descriptors should not have a label",
        ),
        (
            import_of(&ranged, &json!({"range": 5, "label": "a"})),
            -8,
            "Ranged descriptors should not have a label",
        ),
        (
            import_of(&single, &json!({"internal": true, "label": "a"})),
            -8,
            "Internal addresses should not have a label",
        ),
        (
            import_of(
                &format!("combo({private}/0/*)"),
                &json!({"range": 5, "active": true}),
            ),
            -4,
            "Combo descriptors cannot be set to active",
        ),
        (
            import_of(&format!("wpkh({public}/0/1)"), &json!({})),
            -4,
            "Cannot import descriptor without private keys to a wallet with private keys enabled",
        ),
        (
            import_of(&format!("wpkh({public}/0h/1)"), &json!({})),
            -4,
            "Cannot expand descriptor. Probably because of hardened derivations without private keys provided",
        ),
    ];
    let requests: Vec<Value> = cases.iter().map(|(request, ..)| request.clone()).collect();

    let answers = daemon.expect("importdescriptors", &json!([requests]));

    for ((request, code, message), answer) in cases.iter().zip(answers.as_array().unwrap()) {
        assert_eq!(answer["success"], false, "{request}");
        assert_eq!(
            answer["error"],
            json!({"code": code, "message": message}),
            "{request}"
        );
    }
    let kept = daemon.expect("listdescriptors", &json!([]));
    assert_eq!(kept["descriptors"], json!([]));
    let no_time = "Missing required timestamp field for key";
    let wrong_time = "Expected number or \"now\" timestamp value for key. got type array";
    let no_time_given = json!([[{"desc": ranged}]]);
    let list_given = json!([[import_of(&ranged, &json!({"timestamp": []}))]]);
    daemon.assert_refused("importdescriptors", &no_time_given, -3, no_time);
    daemon.assert_refused("importdescriptors", &list_given, -3, wrong_time);
}

/// A wallet that only watches takes public keys, and no private one, nor shows any.
#[test]
fn breaking_a_watching_wallet_takes_and_gives_no_private_key() {
    let mut daemon = Daemon::start("watching");
    daemon.expect("createwallet", &json!(["watching", true]));
    let private = import_of(&format!("wpkh({}/0/1)", extended_private_key()), &json!({}));
    let public = import_of(
        &format!("wpkh({}/0/*)", extended_public_key()),
        &json!({"active": true, "range": [0, 9], "next_index": 3}),
    );

    let answers = daemon.expect("importdescriptors", &json!([[private, public]]));

    let refused = "Cannot import private keys to a wallet with private keys disabled";
    assert_eq!(
        answers,
        json!([
            {"success": false, "error": {"code": -4, "message": refused}},
            {"success": true}
        ])
    );
    let address = daemon.expect("getnewaddress", &json!([]));
    let info = daemon.expect("getaddressinfo", &json!([address]));
    assert_eq!(info["hdkeypath"], "m/0/3");
    check_refusals(
        &mut daemon,
        "listdescriptors",
        &[(
            json!([true]),
            -4,
            "Can't get private descriptor string for watch-only wallets",
        )],
    );
    daemon.assert_refused(
        "sendtoaddress",
        &json!([address, 1]),
        -4,
        "Error: Private keys are disabled for this wallet",
    );
}

/// An import that turns a descriptor off gives no more addresses of its type; one of no known type
/// is imported, and says that it cannot be the one in use.
#[test]
fn inverse_a_descriptor_turned_off_gives_no_more_addresses() {
    let mut daemon = Daemon::start("turned-off");
    daemon.expect("createwallet", &json!(["savings", false, true]));
    let descriptor = format!("wpkh({}/0/*)", extended_private_key());
    let request =
        |is_active: bool| import_of(&descriptor, &json!({"active": is_active, "range": [0, 9]}));
    let done = json!([{"success": true}]);

    assert_eq!(
        daemon.expect("importdescriptors", &json!([[request(true)]])),
        done
    );
    daemon.expect("getnewaddress", &json!([]));
    assert_eq!(
        daemon.expect("importdescriptors", &json!([[request(false)]])),
        done
    );

    daemon.assert_refused(
        "getnewaddress",
        &json!([]),
        -4,
        "Error: This wallet has no available keys",
    );
    let bare = import_of(
        &format!("pk({}/0/*)", extended_private_key()),
        &json!({"active": true, "range": [0, 9]}),
    );
    let answer = daemon.expect("importdescriptors", &json!([[bare]]));
    let unknown_type = "Unknown output type, cannot set descriptor to active.";
    assert_eq!(
        answer,
        json!([{"success": true, "warnings": [unknown_type]}])
    );
}

/// The options of a payment, each wrong in its turn; nothing is sent.
#[test]
fn breaking_each_wrong_option_of_a_payment_is_named() {
    let (mut daemon, address) = owner("payment-options");
    let modes = "Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"";
    let payment = |position: usize, value: Value| {
        let mut params = vec![Value::Null; position + 1];
        params[0] = address.clone();
        params[1] = json!(1);
        params[position] = value;
        json!(params)
    };
    let mut target_and_rate = payment(9, json!(5));
    target_and_rate[6] = json!(3);
    let mut mode_and_rate = payment(9, json!(5));
    mode_and_rate[7] = json!("economical");
    let targets = "Invalid conf_target, must be between 1 and 1008";
    let reuse = "wallet does not have the \"avoid reuse\" feature enabled";

    check_refusals(
        &mut daemon,
        "sendtoaddress",
        &[
            (payment(6, json!(0)), -8, targets),
            (payment(6, json!(1_009)), -8, targets),
            (payment(7, json!("fast")), -8, modes),
            (payment(8, json!(true)), -4, reuse),
            (
                target_and_rate,
                -8,
                "Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            ),
            (
                mode_and_rate,
                -8,
                "Cannot specify both estimate_mode and fee_rate",
            ),
            (
                json!(["nowhere", 1]),
                -5,
                "Invalid Bitcoin address: nowhere",
            ),
        ],
    );
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
    let mut with_mode = payment(7, json!("Economical"));
    with_mode[6] = json!(1_008);
    daemon.expect("sendtoaddress", &with_mode);
    let sent = daemon.expect("getrawmempool", &json!([]));
    assert_eq!(sent.as_array().unwrap().len(), 1);
}

/// Several people paid at once: an address named twice in two writings, and who pays the fee.
#[test]
fn breaking_each_wrong_list_of_people_paid_is_named() {
    let (mut daemon, _) = owner("people-paid");
    let twice = json!({OTHER_ADDRESS: 1, OTHER_ADDRESS.to_uppercase(): 2});
    let duplicated = format!(
        "Invalid parameter, duplicated address: {}",
        OTHER_ADDRESS.to_uppercase()
    );
    let with_payers = |payers: Value| json!(["", {OTHER_ADDRESS: 1}, null, null, payers]);
    let wrong = "Invalid parameter 'subtract fee from output',";

    check_refusals(
        &mut daemon,
        "sendmany",
        &[
            (
                json!(["me", {OTHER_ADDRESS: 1}]),
                -8,
                "Dummy value must be set to \"\"",
            ),
            (json!(["", twice]), -8, &duplicated),
            (
                with_payers(json!([0, 0])),
                -8,
                &format!("{wrong} duplicated position: 0"),
            ),
            (
                with_payers(json!([0, OTHER_ADDRESS])),
                -8,
                &format!("{wrong} duplicated position: 0"),
            ),
            (
                with_payers(json!(["nobody"])),
                -8,
                &format!("{wrong} destination nobody not found in tx outputs"),
            ),
            (
                with_payers(json!([true])),
                -8,
                &format!("{wrong} invalid value type: bool"),
            ),
            (
                with_payers(json!([-1])),
                -8,
                &format!("{wrong} negative position: -1"),
            ),
            (
                with_payers(json!([1])),
                -8,
                &format!("{wrong} position too large: 1"),
            ),
        ],
    );
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
}

/// The coins named to be locked, each wrong in its turn.
#[test]
fn breaking_each_coin_that_cannot_be_locked_says_why() {
    let (mut daemon, _) = owner("coins-to-lock");
    let coin = daemon.expect("listunspent", &json!([]))[0].clone();
    let lock = |item: Value| json!([false, [item]]);
    let of_the_coin = |vout: Value| json!({"txid": coin["txid"], "vout": vout});
    let not_hex = "x".repeat(64);

    check_refusals(
        &mut daemon,
        "lockunspent",
        &[
            (
                lock(json!(5)),
                -3,
                "JSON value of type number is not of expected type object",
            ),
            (lock(json!({"vout": 0})), -3, "Missing txid"),
            (lock(json!({"txid": NO_SUCH_HASH})), -3, "Missing vout"),
            (
                lock(json!({"txid": 5, "vout": 0})),
                -3,
                "JSON value of type number for field txid is not of expected type string",
            ),
            (
                lock(of_the_coin(json!("0"))),
                -3,
                "JSON value of type string for field vout is not of expected type number",
            ),
            (
                lock(json!({"txid": "aa", "vout": 0})),
                -8,
                "txid must be of length 64 (not 2, for 'aa')",
            ),
            (
                lock(json!({"txid": not_hex, "vout": 0})),
                -8,
                &format!("txid must be hexadecimal string (not '{not_hex}')"),
            ),
            (
                lock(of_the_coin(json!(-1))),
                -8,
                "Invalid parameter, vout cannot be negative",
            ),
            (
                lock(json!({"txid": NO_SUCH_HASH, "vout": 0})),
                -8,
                "Invalid parameter, unknown transaction",
            ),
            (
                lock(of_the_coin(json!(9))),
                -8,
                "Invalid parameter, vout index out of bounds",
            ),
        ],
    );
    assert_eq!(daemon.expect("listlockunspent", &json!([])), json!([]));
}

/// A coin already spent by a payment that waits is not locked.
#[test]
fn breaking_a_coin_already_spent_is_not_locked() {
    let (mut daemon, address) = owner("coin-spent");
    let coin = daemon.expect("listunspent", &json!([]))[0].clone();
    let spent = json!({"txid": coin["txid"], "vout": coin["vout"]});

    let everything = daemon.expect("getbalance", &json!([]));
    daemon.expect("sendtoaddress", &json!([address, everything, "", "", true]));
    daemon.assert_refused(
        "lockunspent",
        &json!([false, [spent]]),
        -8,
        "Invalid parameter, expected unspent output",
    );
    assert_eq!(daemon.expect("listlockunspent", &json!([])), json!([]));
}

/// The coins listed: between two amounts, up to a sum, a few of them, or those of an address.
#[test]
fn passing_the_coins_listed_are_those_asked_for() {
    let (mut daemon, address) = owner("coins-listed");
    daemon.expect("sendtoaddress", &json!([address, 10]));
    let mut amounts_with = |address_list: Value, options: Value, depth: u32| {
        let listed = daemon.expect(
            "listunspent",
            &json!([depth, 9_999_999, address_list, true, options]),
        );
        let mut amounts: Vec<f64> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|coin| coin["amount"].as_f64().unwrap())
            .collect();
        amounts.sort_by(f64::total_cmp);
        amounts
    };
    let any = json!([]);

    let all = amounts_with(any.clone(), json!({}), 0);
    assert_eq!((all.len(), all[0], all[2]), (3, 10.0, 50.0));
    assert_eq!(amounts_with(any.clone(), json!({}), 1), [50.0]);
    assert_eq!(
        amounts_with(any.clone(), json!({"maximumAmount": 10}), 0),
        [10.0]
    );
    assert_eq!(
        amounts_with(any.clone(), json!({"minimumAmount": 45}), 0),
        [50.0]
    );
    assert_eq!(
        amounts_with(any.clone(), json!({"maximumCount": 2}), 0).len(),
        2
    );
    assert_eq!(
        amounts_with(any.clone(), json!({"minimumSumAmount": 0.1}), 0).len(),
        1
    );
    let with_young = amounts_with(any, json!({"include_immature_coinbase": true}), 0);
    assert_eq!(with_young.len(), 3 + 100);
    assert_eq!(amounts_with(json!([address]), json!({}), 0), [10.0, 50.0]);
}

/// A wallet that avoids reuse, paid again at an address it spent from: the coin is told apart, left
/// out of a payment, and the same once the wallet is loaded again.
#[test]
fn passing_a_wallet_that_avoids_reuse_leaves_the_coins_of_a_known_address() {
    let mut daemon = Daemon::start_with("no-reuse", &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.expect("createwallet", &json!(["careful", false, false, "", true]));
    let known = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, known]));
    daemon.expect("generatetoaddress", &json!([100, OTHER_ADDRESS]));
    daemon.expect("sendtoaddress", &json!([OTHER_ADDRESS, 20]));
    daemon.expect("generatetoaddress", &json!([1, known]));
    daemon.expect("generatetoaddress", &json!([100, OTHER_ADDRESS]));

    for _ in 0..2 {
        let kept_apart = daemon.expect("getbalances", &json!([]))["mine"].clone();
        assert_eq!(kept_apart["used"].as_f64().unwrap().floor(), 50.0);
        assert_eq!(kept_apart["trusted"].as_f64().unwrap().floor(), 29.0);
        let coins = daemon.expect("listunspent", &json!([]));
        for coin in coins.as_array().unwrap() {
            assert_eq!(coin["reused"], coin["address"] == known);
        }
        let everything = daemon.expect("getbalance", &json!(["*", 0, false, false]));
        assert_eq!(everything, 80.0);
        daemon.assert_refused(
            "sendtoaddress",
            &json!([OTHER_ADDRESS, 40]),
            -6,
            "Insufficient funds",
        );
        daemon.expect("unloadwallet", &json!(["careful"]));
        daemon.expect("loadwallet", &json!(["careful"]));
    }
    let asked = json!([OTHER_ADDRESS, 40, "", "", false, null, null, null, false]);
    daemon.expect("sendtoaddress", &asked);
}

/// The filters of the list, each wrong in its turn.
#[test]
fn breaking_each_wrong_filter_of_the_coins_is_named() {
    let (mut daemon, _) = owner("coin-filters");
    let with_options = |options: Value| json!([1, 9, [], true, options]);
    let twice = format!("Invalid parameter, duplicated address: {OTHER_ADDRESS}");

    check_refusals(
        &mut daemon,
        "listunspent",
        &[
            (
                json!([1, 9, [5]]),
                -3,
                "JSON value of type number is not of expected type string",
            ),
            (
                json!([1, 9, ["nowhere"]]),
                -5,
                "Invalid Bitcoin address: nowhere",
            ),
            (json!([1, 9, [OTHER_ADDRESS, OTHER_ADDRESS]]), -8, &twice),
            (
                with_options(json!({"color": 1})),
                -3,
                "Unexpected key color",
            ),
            (
                with_options(json!({"include_immature_coinbase": 1})),
                -3,
                "JSON value of type number is not of expected type bool",
            ),
            (
                with_options(json!({"maximumCount": 1.5})),
                -1,
                "JSON integer out of range",
            ),
        ],
    );
    check_refusals(
        &mut daemon,
        "getbalance",
        &[
            (
                json!(["me"]),
                -32,
                "dummy first argument must be excluded or set to \"*\".",
            ),
            (
                json!([3_000_000_000_i64]),
                -3,
                "Wrong type passed:\n{\n    \"Position 1 (dummy)\": \"JSON value of type number is not of expected type string\"\n}",
            ),
            (
                json!(["*", 3_000_000_000_i64]),
                -1,
                "JSON integer out of range",
            ),
        ],
    );
}

/// Each type of address is described with its key, wherever the key is hidden.
#[test]
fn derived_each_type_of_address_names_its_key() {
    let mut daemon = Daemon::start("address-types");
    daemon.expect("createwallet", &json!(["savings"]));
    for (address_type, purpose, start) in [
        ("legacy", "44h", "pkh(["),
        ("p2sh-segwit", "49h", "sh(wpkh(["),
        ("bech32", "84h", "wpkh(["),
        ("bech32m", "86h", "tr(["),
    ] {
        let address = daemon.expect("getnewaddress", &json!(["", address_type]));

        let info = daemon.expect("getaddressinfo", &json!([address]));

        assert_eq!(info["solvable"], true, "{address_type}");
        assert_eq!(info["hdkeypath"], format!("m/{purpose}/1h/0h/0/0"));
        let described = info["desc"].as_str().unwrap();
        assert!(described.starts_with(start), "{described}");
        let fingerprint = info["hdmasterfingerprint"].as_str().unwrap();
        assert!(described.contains(&format!("[{fingerprint}/{purpose}/1h/0h/0/0]")));
        if address_type != "bech32m" {
            let key = info["pubkey"].as_str().unwrap();
            assert!(described.contains(&format!("]{key}")), "{described}");
        }
    }
    let other = import_of(&format!("pkh({PUBLIC_KEY})"), &json!({}));
    daemon.expect("createwallet", &json!(["watching", true]));
    daemon.expect("unloadwallet", &json!(["savings"]));
    daemon.expect("importdescriptors", &json!([[other]]));
    let kept = daemon.expect("listdescriptors", &json!([]));
    assert_eq!(kept["descriptors"].as_array().unwrap().len(), 1);
}

/// An amount is read by its own rule: null is refused as any value that is no amount.
#[test]
fn breaking_an_amount_given_as_null_is_refused_as_no_amount() {
    let mut daemon = Daemon::start("refused-null-amount");
    daemon.expect("createwallet", &json!(["savings"]));

    daemon.assert_refused(
        "sendtoaddress",
        &json!([OTHER_ADDRESS, null]),
        -3,
        "Amount is not a number or string",
    );
}
