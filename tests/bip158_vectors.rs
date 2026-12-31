//! Every vector of BIP158.

use std::fmt::Write;

use bitcoin2050_primitives::{Block, BlockHash, Hash256};
use bitcoin2050_utxo_store::Coin;
use serde_json::Value;
use sha2::{Digest, Sha256};

use bitcoin2050::block_filter::BasicFilter;

/// The vectors, as recopied from the BIPs repository.
const VECTORS_JSON: &str = include_str!("data/bip158/testnet-19.json");
/// Their SHA-256.
const VECTORS_SHA256_HEX: &str = "d9049756f744e561b882a8eff507582fb7cd74ed9cf5542bdac58257449ee2a2";
/// How many blocks the file holds after its title row.
const VECTOR_COUNT: usize = 10;
/// The script byte that leaves an output out (`OP_RETURN`).
const OP_RETURN: u8 = 0x6a;

/// One row of the file.
struct Vector {
    height: u64,
    block_hash: BlockHash,
    block: Block,
    spent_scripts: Vec<Vec<u8>>,
    previous_header: Hash256,
    filter: Vec<u8>,
    header: Hash256,
    notes: String,
}

fn bytes_of_hex(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let digits = std::str::from_utf8(pair).unwrap();
        bytes.push(u8::from_str_radix(digits, 16).unwrap());
    }
    bytes
}

/// A hash written.
fn hash_of_display(text: &str) -> Hash256 {
    let mut bytes: [u8; 32] = bytes_of_hex(text).try_into().unwrap();
    bytes.reverse();
    Hash256::from_bytes(bytes)
}

fn text_at(row: &[Value], column: usize) -> &str {
    row[column].as_str().unwrap()
}

fn vector_of(row: &[Value]) -> Vector {
    let spent_scripts = row[3]
        .as_array()
        .unwrap()
        .iter()
        .map(|script| bytes_of_hex(script.as_str().unwrap()))
        .collect();
    Vector {
        height: row[0].as_u64().unwrap(),
        block_hash: BlockHash::from_hash(hash_of_display(text_at(row, 1))),
        block: Block::decode_exact(&bytes_of_hex(text_at(row, 2))).unwrap(),
        spent_scripts,
        previous_header: hash_of_display(text_at(row, 4)),
        filter: bytes_of_hex(text_at(row, 5)),
        header: hash_of_display(text_at(row, 6)),
        notes: text_at(row, 7).to_owned(),
    }
}

fn vectors() -> Vec<Vector> {
    let rows: Vec<Value> = serde_json::from_str(VECTORS_JSON).unwrap();
    rows.iter()
        .skip(1)
        .map(|row| vector_of(row.as_array().unwrap()))
        .collect()
}

/// The spent coins the node's undo data would hand: only their scripts count.
fn coins_of(scripts: &[Vec<u8>]) -> Vec<Coin> {
    scripts
        .iter()
        .map(|script| Coin {
            height: 1,
            is_coinbase: false,
            amount_sats: 1,
            script_pubkey: script.clone().into(),
        })
        .collect()
}

fn filter_of(vector: &Vector, spent_scripts: &[Vec<u8>]) -> BasicFilter {
    BasicFilter::for_block(&vector.block_hash, &vector.block, &coins_of(spent_scripts))
}

#[test]
fn passing_every_vector_gives_the_filter_of_bip158() {
    for vector in vectors() {
        let filter = filter_of(&vector, &vector.spent_scripts);

        assert_eq!(
            filter.encoded(),
            vector.filter.as_slice(),
            "height {} ({})",
            vector.height,
            vector.notes
        );
    }
}

#[test]
fn passing_every_vector_gives_the_filter_header_of_bip158() {
    for vector in vectors() {
        let filter = filter_of(&vector, &vector.spent_scripts);

        assert_eq!(
            filter.header(&vector.previous_header),
            vector.header,
            "height {}",
            vector.height
        );
    }
}

#[test]
fn breaking_a_spent_script_left_out_changes_the_filter() {
    let mut checked = 0;
    for vector in vectors() {
        let counted_scripts: Vec<&Vec<u8>> = vector
            .spent_scripts
            .iter()
            .filter(|script| !script.is_empty() && script.first() != Some(&OP_RETURN))
            .collect();
        let Some(first_counted) = counted_scripts.first() else {
            continue;
        };
        let without_first: Vec<Vec<u8>> = vector
            .spent_scripts
            .iter()
            .filter(|script| script != first_counted)
            .cloned()
            .collect();
        let is_also_an_output = vector.block.transactions.iter().any(|transaction| {
            transaction
                .outputs
                .iter()
                .any(|output| &output.script_pubkey == *first_counted)
        });
        if is_also_an_output {
            continue;
        }

        let filter = filter_of(&vector, &without_first);

        assert_ne!(
            filter.encoded(),
            vector.filter.as_slice(),
            "height {}",
            vector.height
        );
        checked += 1;
    }
    assert!(
        checked >= 3,
        "only {checked} vectors spend a counted script"
    );
}

#[test]
fn neutral_an_empty_spent_script_changes_no_filter() {
    for vector in vectors() {
        let mut with_empty = vector.spent_scripts.clone();
        with_empty.push(Vec::new());

        let filter = filter_of(&vector, &with_empty);

        assert_eq!(
            filter.encoded(),
            vector.filter.as_slice(),
            "height {}",
            vector.height
        );
    }
}

#[test]
fn inverse_each_filter_decodes_and_matches_every_output_script_of_its_block() {
    for vector in vectors() {
        let decoded = BasicFilter::from_encoded(&vector.block_hash, vector.filter.clone()).unwrap();

        assert_eq!(decoded.encoded(), vector.filter.as_slice());
        for transaction in &vector.block.transactions {
            for output in &transaction.outputs {
                let script = output.script_pubkey.as_slice();
                let is_counted = !script.is_empty() && script.first() != Some(&OP_RETURN);
                if is_counted {
                    assert!(
                        decoded.matches_any(&[script]),
                        "height {}: an output script is in its filter",
                        vector.height
                    );
                }
            }
        }
    }
}

#[test]
fn derived_the_headers_chain_from_one_vector_to_the_next_and_the_file_is_the_recorded_one() {
    let digest = Sha256::digest(VECTORS_JSON.as_bytes());
    let mut digest_hex = String::with_capacity(64);
    for byte in digest {
        write!(digest_hex, "{byte:02x}").unwrap();
    }
    assert_eq!(digest_hex, VECTORS_SHA256_HEX);

    let all = vectors();
    assert_eq!(all.len(), VECTOR_COUNT);
    assert_eq!(all[0].previous_header, Hash256::ZERO);
    for pair in all.windows(2) {
        let [earlier, later] = pair else {
            unreachable!("windows of two");
        };
        let is_consecutive = later.height == earlier.height + 1;
        if is_consecutive {
            assert_eq!(
                later.previous_header, earlier.header,
                "height {}",
                later.height
            );
        }
    }
    for vector in &all {
        assert_eq!(vector.block.header.block_hash(), vector.block_hash);
    }
}
