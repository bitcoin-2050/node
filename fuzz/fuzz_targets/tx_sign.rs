//! `bitcoin2050-tx sign` (`bitcoin2050::tools::tx_tool::sign`) on an input whose scriptSig and
//! witness, and whose spent output's script and redeem script, are any bytes.

#![no_main]

use bitcoin2050::rpc::json::hex_string;
use bitcoin2050::tools::tx_tool::decode::decode_hex_transaction;
use bitcoin2050::tools::tx_tool::{TxToolEnvironment, run};
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
    TransactionOutput, Txid, Witness,
};
use libfuzzer_sys::fuzz_target;

/// The separator of the input's four parts: scriptSig, witness elements (split again by the second
/// byte), output script, redeem script.
const PART_SEPARATOR: &[u8] = b"\xff\xfe";
const WITNESS_SEPARATOR: u8 = 0xfd;
/// Keys 1 and 2 (WIF, mainnet).
const KEYS_REGISTER: &str = "set=privatekeys:[\"KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn\",\"KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74NMTptX4\"]";

fn parts(input: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut rest = input;
    while let Some(position) = rest
        .windows(PART_SEPARATOR.len())
        .position(|window| window == PART_SEPARATOR)
    {
        found.push(&rest[..position]);
        rest = &rest[position + PART_SEPARATOR.len()..];
    }
    found.push(rest);
    found
}

fn spending_transaction(script_sig: &[u8], witness: &[u8]) -> Transaction {
    let stack_items = if witness.is_empty() {
        Vec::new()
    } else {
        witness
            .split(|byte| *byte == WITNESS_SEPARATOR)
            .map(<[u8]>::to_vec)
            .collect()
    };
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([0x11; 32])),
                output_index: 0,
            },
            script_sig: script_sig.to_vec(),
            sequence: 0xffff_fffe,
            witness: Witness::from_items(&stack_items),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(50_000),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

fuzz_target!(|input: &[u8]| {
    let found = parts(input);
    let part = |index: usize| found.get(index).copied().unwrap_or_default();
    let transaction = spending_transaction(part(0), part(1));
    let transaction_hex = hex_string(&transaction.encode(TransactionEncoding::WithWitness));
    let txid_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    let script_pubkey = if part(2).is_empty() {
        vec![0x51]
    } else {
        part(2).to_vec()
    };
    let redeem = if part(3).is_empty() {
        String::new()
    } else {
        format!(",\"redeemScript\":\"{}\"", hex_string(part(3)))
    };
    let previous = format!(
        "set=prevtxs:[{{\"txid\":\"{txid_hex}\",\"vout\":0,\"scriptPubKey\":\"{}\"{redeem},\"amount\":1}}]",
        hex_string(&script_pubkey)
    );
    let words: Vec<Vec<u8>> = [
        transaction_hex.as_str(),
        KEYS_REGISTER,
        &previous,
        "sign=ALL",
    ]
    .iter()
    .map(|word| word.as_bytes().to_vec())
    .collect();
    let mut stdin = std::io::Cursor::new(Vec::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut environment = TxToolEnvironment {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let exit_code = run(&words, &mut environment);
    assert!(exit_code == 0 || exit_code == 1, "exit code {exit_code}");
    if exit_code == 0 {
        let printed = stdout.strip_suffix(b"\n").unwrap_or(&stdout);
        assert!(
            decode_hex_transaction(printed).is_some(),
            "the signed transaction reads back"
        );
    }
});
