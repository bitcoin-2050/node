//! The signet block solution (BIP325) on any bytes: `signet::decode_solution` never panics, and a
//! solution it accepts encodes back to exactly the bytes it read.

#![no_main]

use bitcoin2050::signet::{
    SIGNET_HEADER, check_signet_block_solution, decode_solution, encode_solution,
    signet_transactions,
};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionInput, TransactionOutput, Witness,
};
use libfuzzer_sys::fuzz_target;

/// `OP_RETURN`, a push of 36 bytes, and the witness commitment header (BIP141).
const COMMITMENT_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
/// Bytes of the commitment itself.
const COMMITMENT_SIZE_BYTES: usize = 32;

fuzz_target!(|input: &[u8]| {
    if let Ok(solution) = decode_solution(input) {
        assert_eq!(encode_solution(&solution), input, "read back as written");
    }
    let parameters = ChainParameters::SIGNET;
    let Some(challenge) = parameters.signet_challenge() else {
        return;
    };
    for trailing_script in [script_with_signet_push(input), input.to_vec()] {
        let block = block_with_commitment_tail(&trailing_script);
        // A verdict either way: only a panic is a fault here.
        let built = signet_transactions(&block, challenge);
        let checked = check_signet_block_solution(
            &block,
            BlockHash::default(),
            parameters.genesis_block_hash(),
            challenge,
        );
        if built.is_err() {
            assert!(
                checked.is_err(),
                "a block whose transactions cannot be built is refused"
            );
        }
    }
});

/// `input` as the solution of a push that starts with the signet header, in the encoding a signet
/// miner uses.
fn script_with_signet_push(input: &[u8]) -> Vec<u8> {
    let mut data = SIGNET_HEADER.to_vec();
    data.extend_from_slice(input);
    let mut script = Vec::with_capacity(data.len() + 5);
    let size = data.len();
    if let Ok(size_byte) = u8::try_from(size) {
        script.extend_from_slice(&[0x4c, size_byte]);
    } else {
        let size_u32 = u32::try_from(size).unwrap_or(u32::MAX);
        script.push(0x4e);
        script.extend_from_slice(&size_u32.to_le_bytes());
    }
    script.extend_from_slice(&data);
    script
}

/// A block whose coinbase's only output is a witness commitment followed by `tail`.
fn block_with_commitment_tail(tail: &[u8]) -> Block {
    let mut commitment_script = COMMITMENT_PREFIX.to_vec();
    commitment_script.extend_from_slice(&[0_u8; COMMITMENT_SIZE_BYTES]);
    commitment_script.extend_from_slice(tail);
    let coinbase = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: vec![0x01, 0x01],
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: commitment_script.into(),
        }],
        lock_time: 0,
    };
    Block {
        header: BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: BlockHash::default(),
            merkle_root: MerkleRoot::default(),
            time: 1_766_000_000,
            bits: 0x1e03_77ae,
            nonce: 0,
        },
        transactions: vec![coinbase],
    }
}
