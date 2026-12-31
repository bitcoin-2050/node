//! A wallet that holds one taproot key: started again, it reads its descriptor in its public form, without the parity of the key, and
//! still finds the key to show it and to sign.

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use bitcoin2050::chain::ChainName;
use bitcoin2050::rpc::script_display::descriptor_checksum;
use bitcoin2050::wallet::keys::PrivateKey;
use daemon::Daemon;
use serde_json::{Value, json};

const MATURE_HEIGHT: u32 = 101;
/// Two private keys as numbers, and the first byte of the public key of each: that of the first has an even y, that of the second an
/// odd one.
const KEYS: [(u8, u8); 2] = [(1, 0x02), (6, 0x03)];

/// The text of the private key `number`.
fn private_key_text(number: u8, first_public_byte: u8) -> String {
    let mut secret = [0; 32];
    secret[31] = number;
    let private_key = PrivateKey::from_bytes(&secret, true).unwrap();
    assert_eq!(private_key.public_key().to_bytes()[0], first_public_byte);
    private_key.to_wif(ChainName::Regtest).into_string()
}

/// A wallet without any key but the one of `descriptor`.
fn wallet_of(daemon: &mut Daemon, name: &str, descriptor: &str) -> Value {
    daemon.expect("createwallet", &json!([name, false, true]));
    let with_checksum = format!("{descriptor}#{}", descriptor_checksum(descriptor));
    let request = json!([[{"desc": with_checksum, "timestamp": "now"}]]);
    let imported = daemon.expect("importdescriptors", &request);
    assert_eq!(imported[0]["success"], true, "{imported}");
    let public = public_form(daemon, &with_checksum);
    let addresses = daemon.expect("deriveaddresses", &json!([public]));
    addresses[0].clone()
}

fn public_form(daemon: &mut Daemon, descriptor: &str) -> Value {
    daemon.expect("getdescriptorinfo", &json!([descriptor]))["descriptor"].clone()
}

#[test]
fn inverse_a_taproot_key_signs_after_a_restart_whatever_its_parity() {
    for (number, first_public_byte) in KEYS {
        let private_key = private_key_text(number, first_public_byte);
        let arguments = ["-connect=0", "-fallbackfee=0.0001"];
        let mut daemon = Daemon::start_with(&format!("taproot-key-{number}"), &arguments);
        let descriptor = format!("tr({private_key})");
        let address = wallet_of(&mut daemon, "one-key", &descriptor);
        daemon.expect("generatetoaddress", &json!([MATURE_HEIGHT, address]));
        daemon.restart(&arguments);
        daemon.call("loadwallet", &json!(["one-key"])).ok();
        let listed = daemon.expect("listdescriptors", &json!([true]));
        let shown = listed["descriptors"][0]["desc"].as_str().unwrap();
        assert!(shown.starts_with(&descriptor), "{shown}");
        let sent = daemon.call("sendall", &json!([[address]]));
        assert!(sent.is_ok(), "key {number}: {sent:?}");
    }
}
