//! Blocks for the unit tests of the modules that check or serve blocks.

use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, BlockView, ByteReader, Hash256, IdentifiedBlock, OutPoint,
    SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid, Witness,
};

use crate::chain::ChainName;
use crate::chain_work::ChainWork;
use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};

/// The genesis block of regtest: one coinbase, no witness.
const REGTEST_GENESIS_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f20020000000101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";

/// The bytes of regtest's genesis block.
pub(crate) fn genesis_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    for pair in REGTEST_GENESIS_HEX.as_bytes().chunks(2) {
        let text = std::str::from_utf8(pair).unwrap();
        bytes.push(u8::from_str_radix(text, 16).unwrap());
    }
    bytes
}

/// Regtest's genesis block, with the identifiers of its coinbase.
pub(crate) fn identified_genesis() -> IdentifiedBlock {
    let bytes = genesis_bytes();
    BlockView::decode_exact(&bytes)
        .unwrap()
        .to_identified_block()
}

/// The header of regtest's genesis block.
pub(crate) fn genesis_header() -> BlockHeader {
    BlockHeader::decode(&mut ByteReader::new(&genesis_bytes())).unwrap()
}

/// The hash of regtest's genesis block.
pub(crate) fn genesis_hash() -> BlockHash {
    genesis_header().block_hash()
}

/// The time the generated headers start at.
pub(crate) const GENERATED_START_TIME: u32 = 1_700_000_000;
/// Seconds between two generated headers.
const GENERATED_SPACING_SECONDS: u32 = 600;

/// A regtest chain of `count` headers after the genesis block, each one mined; `variant` changes
/// the merkle roots, so that two variants are two chains.
pub(crate) fn mined_regtest_headers(count: usize, variant: u8) -> Vec<BlockHeader> {
    let genesis = bitcoin2050_p2p::network::Network::Regtest.genesis_header();
    mined_regtest_branch(&genesis, 0, count, variant)
}

/// The same, on `parent`, the `parent_index`th header of such a chain.
pub(crate) fn mined_regtest_branch(
    parent: &BlockHeader,
    parent_index: usize,
    count: usize,
    variant: u8,
) -> Vec<BlockHeader> {
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_p2p::proof_of_work::check_proof_of_work;
    use bitcoin2050_primitives::MerkleRoot;

    let mut headers = Vec::with_capacity(count);
    let mut previous = *parent;
    for index in parent_index..parent_index + count {
        let mut root = [variant; 32];
        root[..8].copy_from_slice(&u64::try_from(index).unwrap().to_le_bytes());
        let mut header = BlockHeader {
            version: 4,
            previous_block_hash: previous.block_hash(),
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes(root)),
            time: GENERATED_START_TIME + GENERATED_SPACING_SECONDS * u32::try_from(index).unwrap(),
            bits: 0x207f_ffff,
            nonce: 0,
        };
        while check_proof_of_work(&header, Network::Regtest).is_err() {
            header.nonce += 1;
        }
        headers.push(header);
        previous = header;
    }
    headers
}

/// A regtest block of `transactions` on `parent`, its root and its proof of work made.
pub(crate) fn mined_block(parent: &BlockHeader, transactions: Vec<Transaction>) -> Block {
    let mut block = Block {
        header: BlockHeader {
            version: 4,
            previous_block_hash: parent.block_hash(),
            time: parent.time + GENERATED_SPACING_SECONDS,
            bits: 0x207f_ffff,
            ..*parent
        },
        transactions,
    };
    block.header.merkle_root = block.compute_merkle_root().root();
    let network = bitcoin2050_p2p::network::Network::Regtest;
    while bitcoin2050_p2p::proof_of_work::check_proof_of_work(&block.header, network).is_err() {
        block.header.nonce += 1;
    }
    block
}

/// A small transaction spending output 0 of a made-up txid of `seed`, paying 1,000 satoshis to
/// `OP_TRUE`: distinct for each seed.
pub(crate) fn spend_of_seed(seed: u8) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([seed; 32])),
                output_index: 0,
            },
            script_sig: vec![seed],
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(1_000),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

/// A chain of regtest's genesis block and `block_count` more, none of whose data is held.
pub(crate) fn chain_without_data(block_count: usize) -> PublishedChain {
    let mut headers = vec![genesis_header()];
    headers.extend(mined_regtest_headers(block_count, 1));
    let mut entries = Vec::new();
    for (height, header) in (0..).zip(headers) {
        entries.push(ChainEntry {
            block_hash: header.block_hash(),
            header,
            height,
            chain_work: ChainWork::from_u128(u128::from(height) + 1),
            transaction_count: 0,
            block_position: None,
            undo_position: None,
            place: ChainPlace::Active,
        });
    }
    let chain = PublishedChain::new(ChainName::Regtest, None);
    chain.publish_all(&entries, Vec::new());
    chain
}
