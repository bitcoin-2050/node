//! A transaction given in hex, as the commands and the transaction tool take it.

use bitcoin2050_primitives::constants::{MIN_INPUT_SIZE_BYTES, MIN_OUTPUT_SIZE_BYTES};
use bitcoin2050_primitives::{
    ByteReader, DecodeError, Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput,
    TransactionOutput, Txid, Witness,
};

use crate::rpc::json::decode_hex;
use crate::script_forms::{MAX_SCRIPT_BYTES, has_valid_operations};

const TXID_BYTES: usize = 32;

/// Which writings of a transaction are tried on its bytes. Those of a transaction without inputs
/// yet read as the mark of a witness: only trying both tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriedWritings {
    /// The one with a witness, then the one without, the first that gives sound scripts.
    Both,
    /// The one that may hold a witness.
    WithWitness,
    /// The one of before the witness.
    WithoutWitness,
}

/// The transaction `text` holds in hex, and its bytes.
#[must_use]
pub fn decode_hex_transaction(text: &str, tried: TriedWritings) -> Option<(Transaction, Vec<u8>)> {
    let bytes = decode_hex(text)?;
    let transaction = decode_transaction(&bytes, tried)?;
    Some((transaction, bytes))
}

fn decode_transaction(bytes: &[u8], tried: TriedWritings) -> Option<Transaction> {
    let extended = match tried {
        TriedWritings::Both | TriedWritings::WithWitness => Transaction::decode_exact(bytes).ok(),
        TriedWritings::WithoutWitness => None,
    };
    if extended.as_ref().is_some_and(has_sane_scripts) {
        return extended;
    }
    let legacy = match tried {
        TriedWritings::Both | TriedWritings::WithoutWitness => decode_legacy(bytes).ok(),
        TriedWritings::WithWitness => None,
    };
    if legacy.as_ref().is_some_and(has_sane_scripts) {
        return legacy;
    }
    extended.or(legacy)
}

/// The legacy serialization: version, inputs, outputs, lock time, every byte used.
///
/// # Errors
///
/// The first [`DecodeError`] met.
pub fn decode_legacy(bytes: &[u8]) -> Result<Transaction, DecodeError> {
    let mut reader = ByteReader::new(bytes);
    let version = reader.read_i32_le()?;
    let input_count = reader.read_size_or_count()?;
    let mut inputs =
        Vec::with_capacity(input_count.min(reader.unread_byte_count() / MIN_INPUT_SIZE_BYTES));
    for _ in 0..input_count {
        inputs.push(read_input(&mut reader)?);
    }
    let output_count = reader.read_size_or_count()?;
    let mut outputs =
        Vec::with_capacity(output_count.min(reader.unread_byte_count() / MIN_OUTPUT_SIZE_BYTES));
    for _ in 0..output_count {
        let value = SerializedAmount(reader.read_i64_le()?);
        let script_pubkey = reader.read_length_prefixed_bytes()?.to_vec();
        outputs.push(TransactionOutput {
            value,
            script_pubkey: script_pubkey.into(),
        });
    }
    let lock_time = reader.read_u32_le()?;
    reader.expect_end()?;
    Ok(Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    })
}

fn read_input(reader: &mut ByteReader<'_>) -> Result<TransactionInput, DecodeError> {
    let txid_bytes = reader.read_array::<TXID_BYTES>()?;
    let output_index = reader.read_u32_le()?;
    let script_sig = reader.read_length_prefixed_bytes()?.to_vec();
    let sequence = reader.read_u32_le()?;
    Ok(TransactionInput {
        previous_output: OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes(txid_bytes)),
            output_index,
        },
        script_sig,
        sequence,
        witness: Witness::default(),
    })
}

/// The input scripts (not a coinbase's) and output scripts have valid operations and fit
/// `MAX_SCRIPT_SIZE`.
fn has_sane_scripts(transaction: &Transaction) -> bool {
    let is_sane = |script: &[u8]| has_valid_operations(script) && script.len() <= MAX_SCRIPT_BYTES;
    if !transaction.is_coinbase() {
        for input in &transaction.inputs {
            if !is_sane(&input.script_sig) {
                return false;
            }
        }
    }
    transaction
        .outputs
        .iter()
        .all(|output| is_sane(&output.script_pubkey))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::TransactionEncoding;

    use super::*;
    use crate::rpc::json::hex_string;

    /// Version 2, no input, one output of 1 BTC to `script`, no lock time: what a wallet is given to
    /// find coins for.
    fn without_inputs(script: &[u8]) -> String {
        let length = u8::try_from(script.len()).unwrap();
        let bytes = [
            &[2, 0, 0, 0, 0, 1][..],
            &100_000_000_i64.to_le_bytes(),
            &[length],
            script,
            &[0; 4],
        ]
        .concat();
        hex_string(&bytes)
    }

    /// One input with a witness of one byte, one output.
    fn with_a_witness() -> String {
        let transaction = Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::default(),
                    output_index: 0,
                },
                script_sig: Vec::new(),
                sequence: 0,
                witness: Witness::from_items(vec![vec![7]]),
            }],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(1),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        };
        hex_string(&transaction.encode(TransactionEncoding::WithWitness))
    }

    fn read(text: &str, tried: TriedWritings) -> Option<Transaction> {
        decode_hex_transaction(text, tried).map(|(transaction, _bytes)| transaction)
    }

    /// A transaction without inputs yet is read with the writing of before the witness.
    #[test]
    fn passing_a_transaction_without_inputs_is_read() {
        let text = without_inputs(&[0x51]);

        let transaction = read(&text, TriedWritings::Both).unwrap();

        assert_eq!(transaction.inputs.len(), 0);
        assert_eq!(transaction.outputs[0].script_pubkey, [0x51]);
        assert_eq!(read(&text, TriedWritings::WithWitness), None);
        assert_eq!(
            read(&text, TriedWritings::WithoutWitness),
            Some(transaction)
        );
    }

    /// What is no hex, no transaction, or more than one is not read.
    #[test]
    fn breaking_bytes_that_are_no_whole_transaction_are_not_read() {
        let text = with_a_witness();

        for wrong in ["", "0", "zz", "02000000", &format!("{text}00")] {
            assert_eq!(read(wrong, TriedWritings::Both), None, "{wrong}");
        }
        assert_eq!(read(&text, TriedWritings::WithoutWitness), None);
    }

    /// Scripts that are not sound are read all the same when no other writing gives better ones.
    #[test]
    fn neutral_an_unsound_script_does_not_stop_the_only_reading() {
        let unsound = without_inputs(&[0xff]);

        let transaction = read(&unsound, TriedWritings::Both).unwrap();

        assert_eq!(transaction.outputs[0].script_pubkey, [0xff]);
    }

    /// The bytes come back with the transaction, as they were given.
    #[test]
    fn inverse_the_bytes_given_come_back_with_the_transaction() {
        let text = with_a_witness();

        let (transaction, bytes) =
            decode_hex_transaction(&text, TriedWritings::WithWitness).unwrap();

        assert_eq!(hex_string(&bytes), text);
        assert_eq!(transaction.encode(TransactionEncoding::WithWitness), bytes);
    }

    /// Bytes that read both ways. With a witness, their only output holds an unknown opcode;
    /// without, every script is sound: this reading is kept, unless the other one is asked for.
    #[test]
    fn derived_of_two_readings_the_one_with_sound_scripts_is_kept() {
        let bytes = [
            &[2, 0, 0, 0, 0, 1][..],
            // One input; or the value of an output, one satoshi, and the 47 bytes of its script.
            &[1, 0, 0, 0, 0, 0, 0, 0, 47],
            &[0; 24 + 4 + 1 + 4],
            // One output of no value, whose script is 0xff.
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff],
            // One witness item of one byte.
            &[1, 1, 0x51],
            &[0; 4],
        ]
        .concat();
        let text = hex_string(&bytes);

        let kept = read(&text, TriedWritings::Both).unwrap();
        let with_witness = read(&text, TriedWritings::WithWitness).unwrap();

        assert_eq!((kept.inputs.len(), kept.outputs[0].value.0), (0, 1));
        assert_eq!(with_witness.outputs[0].script_pubkey, [0xff]);
        assert!(with_witness.has_witness());
    }
}
