//! The RPC's readers of untrusted text and script bytes, on any input: an address
//! (`validateaddress`), a Basic authorization (`Authorization`), hexadecimal, a displayed hash.

#![no_main]

use bitcoin2050::chain::ChainName;
use bitcoin2050::rpc::addresses::{decode_destination, encode_destination};
use bitcoin2050::rpc::auth::decode_base64;
use bitcoin2050::rpc::bech32_errors::locate_errors;
use bitcoin2050::rpc::json::{decode_hex, hex_string};
use bitcoin2050::rpc::params::parse_hash;
use bitcoin2050::rpc::script_display::{SighashDecoding, infer_descriptor, script_to_asm, solve};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    for chain in ChainName::ALL {
        if let Ok(destination) = decode_destination(&text, chain) {
            let address = encode_destination(&destination, chain);
            assert_eq!(decode_destination(&address, chain), Ok(destination));
        }
    }
    let (_message, positions) = locate_errors(&text);
    for position in positions {
        assert!(position <= text.len());
    }
    let _decoded = decode_base64(&text);
    if let Some(bytes) = decode_hex(&text) {
        assert_eq!(hex_string(&bytes), text.to_ascii_lowercase());
    }
    let _hash = parse_hash(&text, "hash");
    let _asm = script_to_asm(data, SighashDecoding::Attempt);
    let _type = solve(data).name();
    let descriptor = infer_descriptor(data, ChainName::Regtest);
    assert!(descriptor.contains('#'));
});
