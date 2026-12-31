//! A wallet whose addresses are those of a Miniscript, on a real daemon: a key now or another one later, two conditions out of three, in a
//! witness script and in the leaves of a tree. Its coins are spent, by the way that is open and by no other.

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

const MATURE_HEIGHT: u32 = 101;
/// BIP341's point without a known private key: a tree under it is spent by its leaves.
const POINT_WITHOUT_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
/// A sequence that asks for no wait.
const NO_WAIT: u32 = 0xffff_fffd;

/// The extended key of a seed of sixteen times `byte`, with a path for the addresses given and one for the change.
fn private(byte: u8) -> String {
    let key = ExtendedPrivateKey::from_seed(&[byte; 16]).unwrap();
    format!("{}/<0;1>/*", &*key.encode(ChainName::Regtest))
}

/// The same without its private key.
fn public(byte: u8) -> String {
    let key = ExtendedPrivateKey::from_seed(&[byte; 16]).unwrap();
    format!("{}/<0;1>/*", key.to_public().encode(ChainName::Regtest))
}

fn request(descriptor: &str) -> Value {
    json!({
        "desc": format!("{descriptor}#{}", descriptor_checksum(descriptor)),
        "active": true,
        "range": [0, 9],
        "timestamp": "now",
    })
}

fn wallet(name: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.expect("createwallet", &json!(["shared", false, true]));
    daemon
}

/// A wallet of `descriptor`, and one of its addresses, which the first mature coin was paid to.
fn paid_wallet(name: &str, descriptor: &str, address_type: &str) -> (Daemon, Value) {
    let mut daemon = wallet(name);
    let imported = daemon.expect("importdescriptors", &json!([[request(descriptor)]]));
    assert_eq!(imported[0]["success"], true, "{imported}");
    let address = daemon.expect("getnewaddress", &json!(["", address_type]));
    daemon.expect("generatetoaddress", &json!([MATURE_HEIGHT, address]));
    (daemon, address)
}

/// The first mature coin spent with the keys of the wallet, by an input that waits `sequence` in a transaction that waits for `lock_time`:
/// the answer of `walletprocesspsbt`.
fn sign_first_coin(daemon: &mut Daemon, address: &Value, sequence: u32, lock_time: u32) -> Value {
    let coins = daemon.expect("listunspent", &json!([]));
    let input = json!({"txid": coins[0]["txid"], "vout": coins[0]["vout"], "sequence": sequence});
    let output = json!({address.as_str().unwrap(): 49.99});
    let psbt = daemon.expect("createpsbt", &json!([[input], [output], lock_time]));
    daemon.expect("walletprocesspsbt", &json!([psbt]))
}

/// Who may spend now does, whichever kind of address hides the conditions, and so does who waited.
#[test]
fn passing_a_coin_is_spent_by_each_way_that_is_open() {
    let first_or_later = format!(
        "or_d(pk({}),and_v(v:pkh({}),older(5)))",
        private(1),
        public(2)
    );
    let later_alone = format!(
        "or_d(pk({}),and_v(v:pkh({}),older(5)))",
        public(1),
        private(2)
    );
    let two_of_three = format!(
        "thresh(2,pk({}),s:pk({}),sln:older(7))",
        private(1),
        public(2)
    );
    let leaves = format!(
        "{{pk({}),and_v(v:pkh({}),after(90))}}",
        public(1),
        private(2)
    );
    for (name, descriptor, address_type, sequence, lock_time) in [
        (
            "first-key",
            format!("wsh({first_or_later})"),
            "bech32",
            NO_WAIT,
            0,
        ),
        ("second-key", format!("wsh({later_alone})"), "bech32", 5, 0),
        (
            "two-conditions",
            format!("sh(wsh({two_of_three}))"),
            "p2sh-segwit",
            7,
            0,
        ),
        (
            "leaf",
            format!("tr({POINT_WITHOUT_KEY},{leaves})"),
            "bech32m",
            NO_WAIT,
            90,
        ),
    ] {
        let (mut daemon, address) = paid_wallet(name, &descriptor, address_type);

        let signed = sign_first_coin(&mut daemon, &address, sequence, lock_time);

        assert_eq!(signed["complete"], true, "{name}: {signed}");
        let sent = daemon.expect("sendrawtransaction", &json!([signed["hex"]]));
        daemon.expect("generatetoaddress", &json!([1, address]));
        let paid = daemon.expect("gettransaction", &json!([sent]));
        assert_eq!(paid["confirmations"], 1, "{name}");
    }
}

/// The wallet that has the second key alone, and has not waited, signs nothing that the network would take.
#[test]
fn breaking_a_way_that_is_not_open_yet_does_not_spend() {
    let descriptor = format!(
        "wsh(or_d(pk({}),and_v(v:pkh({}),older(200))))",
        public(1),
        private(2)
    );
    let (mut daemon, address) = paid_wallet("too-early", &descriptor, "bech32");

    let without_the_wait = sign_first_coin(&mut daemon, &address, NO_WAIT, 0);
    let too_early = sign_first_coin(&mut daemon, &address, 200, 0);

    assert_eq!(without_the_wait["complete"], false);
    assert_eq!(without_the_wait.get("hex"), None);
    assert_eq!(too_early["complete"], true);
    daemon.assert_refused(
        "sendrawtransaction",
        &json!([too_early["hex"]]),
        -26,
        "non-BIP68-final",
    );
}

/// What no wallet should be paid by is not imported, and the part that is wrong is named.
#[test]
fn breaking_an_expression_that_is_not_sane_is_not_imported() {
    let mut daemon = wallet("not-sane");
    let key = private(1);
    let shown = public(1).replace("<0;1>", "0");
    let cases = [
        (
            format!("wsh(or_d(pk({key}),older(9)))"),
            format!("or_d(pk({shown}),older(9)) is not sane: witnesses without signature exist"),
        ),
        (
            format!("wsh(and_v(v:pk({key}),pk({key})))"),
            format!("and_v(v:pk({shown}),pk({shown})) is not sane: contains duplicate public keys"),
        ),
        (
            format!("tr({POINT_WITHOUT_KEY},and_v(pk({key}),older(9)))"),
            format!("and_v(pk({shown}),older(9)) is invalid"),
        ),
        (
            format!("sh(and_v(v:pk({key}),older(9)))"),
            "Miniscript expressions can only be used in wsh or tr.".to_owned(),
        ),
    ];
    for (descriptor, message) in cases {
        let answer = daemon.expect("importdescriptors", &json!([[request(&descriptor)]]));

        let refused = json!([{"success": false, "error": {"code": -5, "message": message}}]);
        assert_eq!(answer, refused, "{descriptor}");
    }
}

/// What the wallet says of an address is a descriptor, which gives the same address to whoever reads it.
#[test]
fn inverse_the_descriptor_of_an_address_gives_the_address() {
    for (name, descriptor, address_type) in [
        (
            "told-script",
            format!(
                "wsh(and_v(v:pkh({}),or_i(pk({}),older(9))))",
                private(1),
                private(2)
            ),
            "bech32",
        ),
        (
            "told-leaf",
            format!("tr({},and_v(v:pkh({}),older(9)))", private(3), private(1)),
            "bech32m",
        ),
    ] {
        let mut daemon = wallet(name);
        daemon.expect("importdescriptors", &json!([[request(&descriptor)]]));
        let address = daemon.expect("getnewaddress", &json!(["", address_type]));

        let info = daemon.expect("getaddressinfo", &json!([address]));

        assert_eq!(info["solvable"], true);
        let described = daemon.expect("deriveaddresses", &json!([info["desc"]]));
        assert_eq!(described, json!([address]), "{}", info["desc"]);
        assert!(
            info["desc"].as_str().unwrap().contains("older(9)"),
            "{info}"
        );
    }
}

/// A relative lock that the network reads as a shorter one is imported, and said to be unsafe; the others are imported without a word.
#[test]
fn neutral_only_a_lock_that_opens_too_early_is_warned_of() {
    let mut daemon = wallet("long-locks");
    let with_lock = |lock: &str| {
        let descriptor = format!("wsh(and_v(v:pk({}),{lock}))", private(1));
        request(&descriptor)
    };
    let answers = daemon.expect(
        "importdescriptors",
        &json!([[
            with_lock("older(65535)"),
            with_lock("older(65536)"),
            with_lock("older(4259839)"),
            with_lock("older(4259840)"),
            with_lock("after(1000000)")
        ]]),
    );

    let blocks = "height-based relative locktime: older(65536) > 65535 blocks is unsafe";
    let time = "time-based relative locktime: older(4259840) > (65535 * 512) seconds is unsafe";
    assert_eq!(answers[0], json!({"success": true}));
    assert_eq!(answers[1]["warnings"], json!([blocks, blocks]));
    assert_eq!(answers[2], json!({"success": true}));
    assert_eq!(answers[3]["warnings"], json!([time, time]));
    assert_eq!(answers[4], json!({"success": true}));
}

/// The fee asked before the signature is the one of the size that is signed, or of a little more: never of less.
#[test]
fn derived_the_size_foretold_is_that_of_the_dearest_way() {
    let descriptor = format!(
        "wsh(and_v(v:pk({}),or_d(pk({}),older(9))))",
        private(1),
        private(2)
    );
    let (mut daemon, address) = paid_wallet("foretold-size", &descriptor, "bech32");

    let options = json!({"fee_rate": 1, "subtractFeeFromOutputs": [0]});
    let asked = json!([[], [{address.as_str().unwrap(): 50}], 0, options]);
    let funded = daemon.expect("walletcreatefundedpsbt", &asked);
    let signed = daemon.expect("walletprocesspsbt", &json!([funded["psbt"]]));

    let decoded = daemon.expect("decoderawtransaction", &json!([signed["hex"]]));
    let fee_sats = (funded["fee"].as_f64().unwrap() * 100_000_000.0).round();
    let spare_vbytes = fee_sats - decoded["vsize"].as_f64().unwrap();
    assert!(
        (0.0..=3.0).contains(&spare_vbytes),
        "{fee_sats} for {decoded}"
    );
}

/// A script given alone is told as the Miniscript that it is, when a wallet should be paid by it, and as an address otherwise: another node
/// gives the same answers.
#[test]
fn derived_a_script_is_decoded_as_the_miniscript_that_it_is() {
    const FIRST_CHECKED: &str =
        "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac";
    const SECOND_KEY: &str = "2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    let mut daemon = Daemon::start_with("decoded", &["-connect=0"]);
    let cases = [
        (
            format!("{FIRST_CHECKED}7364{SECOND_KEY}ad029000b268"),
            "wsh(or_d(pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798),and_v(v:pk(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5),older(144))))#pktpjqtx",
        ),
        (
            format!("{FIRST_CHECKED}7364029000b268"),
            "addr(bcrt1q57zfyn3gv39ecs4a02zhuslge0g2cxxv492klku7f7hqu5jqq4wqx88se8)#yaetmcyj",
        ),
    ];
    for (script, descriptor) in cases {
        let decoded = daemon.expect("decodescript", &json!([script]));
        assert_eq!(decoded["segwit"]["desc"], descriptor);
    }
}
