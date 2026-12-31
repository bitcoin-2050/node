//! The readers of untrusted text: a transaction's hex, in each writing it may have
//! (`bitcoin2050::hex_transaction`), and `outscript`'s script language (`bitcoin2050::tools::tx_tool`).

#![no_main]

use bitcoin2050::hex_transaction::{TriedWritings, decode_hex_transaction};
use bitcoin2050::tools::tx_tool::script::parse_script;
use bitcoin2050_primitives::TransactionEncoding;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let hex: String = input.iter().map(|byte| format!("{byte:02x}")).collect();
    for tried in [
        TriedWritings::Both,
        TriedWritings::WithWitness,
        TriedWritings::WithoutWitness,
    ] {
        if let Some((transaction, bytes)) = decode_hex_transaction(&hex, tried) {
            assert_eq!(bytes, input, "the bytes given back are those read");
            assert_eq!(
                transaction.encode(TransactionEncoding::WithWitness),
                input,
                "an accepted transaction writes back to its bytes"
            );
        }
    }
    if let Ok(text) = std::str::from_utf8(input) {
        // Either outcome is allowed: only a panic would be a fault.
        std::hint::black_box(parse_script(text).is_ok());
    }
});
