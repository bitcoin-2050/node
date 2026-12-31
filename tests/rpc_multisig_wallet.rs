//! A wallet of several signatures, on a real daemon: its addresses are described with their keys, its coins with the
//! script they hide, and it spends them.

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

/// The private extended key of a seed of sixteen times `byte`.
fn extended_key(byte: u8) -> String {
    ExtendedPrivateKey::from_seed(&[byte; 16])
        .unwrap()
        .encode(ChainName::Regtest)
        .into_string()
}

/// Two signatures out of three, for the addresses given and for the change.
fn two_of_three() -> String {
    let keys: Vec<String> = [1, 2, 3]
        .map(|byte| format!("{}/<0;1>/*", extended_key(byte)))
        .to_vec();
    format!("sortedmulti(2,{})", keys.join(","))
}

/// A daemon with a wallet whose addresses are those of `descriptor`, and one of them.
fn start(name: &str, descriptor: &str, address_type: &str) -> (Daemon, Value) {
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.expect("createwallet", &json!(["shared", false, true]));
    let request = json!({
        "desc": format!("{descriptor}#{}", descriptor_checksum(descriptor)),
        "active": true,
        "range": [0, 9],
        "timestamp": "now",
    });
    let imported = daemon.expect("importdescriptors", &json!([[request]]));
    assert_eq!(imported, json!([{"success": true}]));
    let address = daemon.expect("getnewaddress", &json!(["", address_type]));
    (daemon, address)
}

/// The three keys are named with the seed each comes from, and the script behind the address is shown.
#[test]
fn passing_an_address_of_several_signatures_is_described() {
    let descriptor = format!("wsh({})", two_of_three());
    let (mut daemon, address) = start("multisig-address", &descriptor, "bech32");

    let info = daemon.expect("getaddressinfo", &json!([address]));

    assert_eq!(info["ismine"], true);
    assert_eq!(info["solvable"], true);
    assert_eq!(info["script"], "multisig");
    assert_eq!(info["sigsrequired"], 2);
    let keys = info["pubkeys"].as_array().unwrap();
    assert_eq!(keys.len(), 3);
    let described = info["desc"].as_str().unwrap();
    assert!(described.starts_with("wsh(multi(2,["), "{described}");
    for key in keys {
        let key = key.as_str().unwrap();
        assert!(described.contains(&format!("/0/0]{key}")), "{described}");
    }
}

/// A key behind a script, itself behind another: each address is told of inside the one that holds it, and the node, which holds
/// its answers to their description here, finds all of it described.
#[test]
fn derived_an_address_inside_two_others_is_described_to_the_last() {
    let mut daemon = Daemon::start_with("address-in-two-others", &["-connect=0"]);
    daemon.expect("createwallet", &json!(["owner"]));
    let private_key = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
    let bare = format!("sh(wsh(pkh({private_key})))");
    let checked = daemon.expect("getdescriptorinfo", &json!([bare]));
    let descriptor = format!("{bare}#{}", checked["checksum"].as_str().unwrap());
    let request = json!({"desc": descriptor, "timestamp": "now"});
    let imported = daemon.expect("importdescriptors", &json!([[request]]));
    assert_eq!(imported[0]["success"], json!(true));
    let address = daemon.expect("deriveaddresses", &json!([descriptor]))[0].clone();

    let info = daemon.expect("getaddressinfo", &json!([address]));

    let of_the_witness = &info["embedded"];
    let of_the_key = &of_the_witness["embedded"];
    assert_eq!(info["script"], json!("witness_v0_scripthash"));
    assert_eq!(of_the_witness["script"], json!("pubkeyhash"));
    assert_eq!(of_the_key["isscript"], json!(false));
    assert_eq!(info["pubkey"], of_the_key["pubkey"]);
    assert_eq!(info["hex"], of_the_witness["scriptPubKey"]);
    assert_eq!(of_the_witness["hex"], of_the_key["scriptPubKey"]);
}

/// Its coins show the script they hide, and the wallet pays with them.
#[test]
fn passing_coins_of_several_signatures_are_spent() {
    for (name, descriptor, address_type, has_redeem_script) in [
        (
            "multisig-spend",
            format!("wsh({})", two_of_three()),
            "bech32",
            false,
        ),
        (
            "multisig-nested-spend",
            format!("sh(wsh({}))", two_of_three()),
            "p2sh-segwit",
            true,
        ),
    ] {
        let (mut daemon, address) = start(name, &descriptor, address_type);
        daemon.expect("generatetoaddress", &json!([MATURE_HEIGHT, address]));

        let coins = daemon.expect("listunspent", &json!([]));
        assert_eq!(coins[0]["solvable"], true);
        assert_eq!(coins[0].get("redeemScript").is_some(), has_redeem_script);
        let info = daemon.expect("getaddressinfo", &json!([address]));
        let hidden = if has_redeem_script {
            &info["embedded"]["hex"]
        } else {
            &info["hex"]
        };
        assert_eq!(&coins[0]["witnessScript"], hidden);

        let sent = daemon.expect("sendtoaddress", &json!([address, 1.5]));
        assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([sent]));
        daemon.expect("generatetoaddress", &json!([1, address]));
        let paid = daemon.expect("gettransaction", &json!([sent]));
        assert_eq!(paid["confirmations"], 1);
    }
}

/// With one key out of three, the wallet says what it lacks, for the addresses and for the change; it is paid, and
/// cannot pay.
#[test]
fn breaking_one_signature_out_of_two_does_not_pay() {
    let public = |byte: u8| {
        ExtendedPrivateKey::from_seed(&[byte; 16])
            .unwrap()
            .to_public()
            .encode(ChainName::Regtest)
    };
    let descriptor = format!(
        "wsh(sortedmulti(2,{}/<0;1>/*,{}/<0;1>/*,{}/<0;1>/*))",
        extended_key(1),
        public(2),
        public(3)
    );
    let mut daemon = Daemon::start_with("multisig-short", &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.expect("createwallet", &json!(["shared", false, true]));
    let request = json!({
        "desc": format!("{descriptor}#{}", descriptor_checksum(&descriptor)),
        "active": true,
        "timestamp": "now",
    });

    let imported = daemon.expect("importdescriptors", &json!([[request]]));

    let missing =
        "Not all private keys provided. Some wallet functionality may return unexpected errors";
    let warnings = [
        "Range not given, using default keypool range",
        missing,
        missing,
    ];
    assert_eq!(imported, json!([{"success": true, "warnings": warnings}]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([MATURE_HEIGHT, address]));
    daemon.assert_refused(
        "sendtoaddress",
        &json!([address, 1]),
        -6,
        "Signing transaction failed",
    );
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
}
