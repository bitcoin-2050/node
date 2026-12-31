//! Lists and records that a peer could make grow stay bounded.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050::address_book::{AddressBook, DiscouragementOutcome, MAX_DISCOURAGED_ADDRESSES};
use bitcoin2050::misbehaviour::{BlockVerdict, verdict_of};
use bitcoin2050::receipt_check::check_received_copy;
use bitcoin2050::storage::block_encoding::{MAX_COMPACT_BLOCK_DATA_BYTES, RecordCompressor};
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness, compute_merkle_root,
};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// The compact record of a block stays within the bound `read_block` refuses past, or a
/// reorganisation could not read its own block back.
#[test]
fn derived_the_bound_of_a_compact_record_covers_an_incompressible_content() {
    // A deterministic, incompressible payload the size of the block-weight limit.
    const MAX_BLOCK_SIZE_BYTES: u64 = 4_000_000;
    let mut bytes = vec![0_u8; usize::try_from(MAX_BLOCK_SIZE_BYTES).unwrap()];
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    for byte in &mut bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = state.to_le_bytes()[0];
    }

    let record = RecordCompressor::new().block_data(&bytes);

    let record_bytes = u64::try_from(record.len()).unwrap();
    println!("record of {record_bytes} bytes, bound {MAX_COMPACT_BLOCK_DATA_BYTES}");
    assert!(record_bytes <= MAX_COMPACT_BLOCK_DATA_BYTES);
}

fn discouraged_address(number: u64) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V6(Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(number))),
        8333,
    )
}

/// The list of discouraged peers is bounded, and `getaddr` does not scan it.
#[test]
fn derived_the_discouraged_list_is_bounded_and_getaddr_does_not_scan_it() {
    let mut book = AddressBook::new();
    let last_number = u64::try_from(MAX_DISCOURAGED_ADDRESSES).unwrap() + 9_999;
    for number in 0..=last_number {
        let outcome = book.discourage(discouraged_address(number));
        assert_eq!(outcome, DiscouragementOutcome::Discouraged);
    }
    // The oldest gave way: the list never grows past its bound.
    assert!(!book.is_discouraged(discouraged_address(0)));
    assert!(book.is_discouraged(discouraged_address(last_number)));
    // getaddr answers from the remembered strangers, none of them here: no scan of the banlist.
    assert_eq!(book.addresses_to_share(), Vec::new());
}

/// A transaction of exactly 64 bytes without its witness, not a coinbase (its input names a real
/// output).
fn sixty_four_byte_transaction() -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([0x11; 32])),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: 0,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![0x6a, 0x00, 0x00, 0x00].into(),
        }],
        lock_time: 0,
    }
}

/// A copy whose only mutation is a transaction of 64 bytes is a mutated copy: the block is kept,
/// and another peer asked.
#[test]
fn breaking_a_sixty_four_byte_mutated_copy_is_classed_as_a_mutated_copy() {
    let transaction = sixty_four_byte_transaction();
    assert_eq!(
        transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness),
        64
    );
    let merkle_root: MerkleRoot = compute_merkle_root(&[transaction.txid()]).root();
    let header = BlockHeader {
        version: 1,
        previous_block_hash: BlockHash::from_hash(Hash256::from_bytes([2; 32])),
        merkle_root,
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce: 0,
    };
    let block = Block {
        header,
        transactions: vec![transaction],
    };
    let block_bytes = block.encode(TransactionEncoding::WithWitness);
    let block_hash = block.header.block_hash();

    let refused = check_received_copy(&block_bytes, Network::Mainnet, 700_000, block_hash)
        .expect_err("a block whose first transaction is not a coinbase is refused");

    // The node keeps the block and asks another peer: the copy, not the block, is at fault.
    assert_eq!(verdict_of(&refused), BlockVerdict::MutatedCopy);
}
