//! The genesis block of each chain, built from its parameters, so that the node stores it when its
//! storage opens, before any peer is reached.

use bitcoin2050_primitives::{
    Block, Hash256, OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
    TransactionOutput, Txid, Witness,
};

use crate::chain::ChainName;
use crate::storage::{NodeStorage, StorageError};
use crate::wallet::script::{OP_CHECKSIG, push_data, push_number};

/// The first number of every genesis coinbase's script: 486,604,799, the bits of the first
/// difficulty, `0x1d00ffff`.
const GENESIS_SCRIPT_NUMBER: i64 = 486_604_799;
/// The second: the number 4, pushed as its one byte.
const GENESIS_SCRIPT_NUMBER_BYTES: [u8; 1] = [4];
/// What every genesis coinbase pays: 50 bitcoins (`50 * COIN`).
const GENESIS_REWARD_SATS: i64 = 5_000_000_000;
/// The coinbase's version.
const GENESIS_TRANSACTION_VERSION: i32 = 1;
/// The genesis block's height.
pub const GENESIS_HEIGHT: u32 = 0;
/// The input's sequence, the highest.
const FINAL_SEQUENCE: u32 = u32::MAX;
/// The output index of a coinbase's null previous output.
const NULL_OUTPUT_INDEX: u32 = u32::MAX;

/// The headline in the genesis coinbase of the mainnet, signet and regtest.
const TIMES_HEADLINE: &str =
    "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
/// The key their genesis coinbase pays.
const TIMES_GENESIS_KEY: [u8; 65] = [
    0x04, 0x67, 0x8a, 0xfd, 0xb0, 0xfe, 0x55, 0x48, 0x27, 0x19, 0x67, 0xf1, 0xa6, 0x71, 0x30, 0xb7,
    0x10, 0x5c, 0xd6, 0xa8, 0x28, 0xe0, 0x39, 0x09, 0xa6, 0x79, 0x62, 0xe0, 0xea, 0x1f, 0x61, 0xde,
    0xb6, 0x49, 0xf6, 0xbc, 0x3f, 0x4c, 0xef, 0x38, 0xc4, 0xf3, 0x55, 0x04, 0xe5, 0x1e, 0xc1, 0x12,
    0xde, 0x5c, 0x38, 0x4d, 0xf7, 0xba, 0x0b, 0x8d, 0x57, 0x8a, 0x4c, 0x70, 0x2b, 0x6b, 0xf1, 0x1d,
    0x5f,
];
/// The headline in testnet4's genesis coinbase.
const TESTNET4_HEADLINE: &str =
    "03/May/2024 000000000000000000001ebd58c244970b3aa9d783bb001011fbe8ea8e98e00e";
/// The key testnet4's genesis coinbase pays: 33 zero bytes.
const TESTNET4_GENESIS_KEY: [u8; 33] = [0; 33];

/// What a chain's genesis coinbase says and pays.
struct GenesisCoinbase<'text> {
    headline: &'text str,
    paid_key: &'static [u8],
}

/// The coinbase of the genesis block of the mainnet, of every signet and of regtest.
const TIMES_COINBASE: GenesisCoinbase<'static> = GenesisCoinbase {
    headline: TIMES_HEADLINE,
    paid_key: &TIMES_GENESIS_KEY,
};
/// That of testnet4.
const TESTNET4_COINBASE: GenesisCoinbase<'static> = GenesisCoinbase {
    headline: TESTNET4_HEADLINE,
    paid_key: &TESTNET4_GENESIS_KEY,
};

/// The coinbase transaction of `coinbase`.
fn coinbase_transaction(coinbase: &GenesisCoinbase<'_>) -> Transaction {
    coinbase_paying(coinbase, GENESIS_REWARD_SATS)
}

/// The coinbase of the first block of a chain of one's own, which says `message` and pays `reward_sats` to a key that
/// nobody has. No chain lets its first coins be spent.
#[must_use]
pub fn own_coinbase(message: &str, reward_sats: i64) -> Transaction {
    let coinbase = GenesisCoinbase {
        headline: message,
        paid_key: &TESTNET4_GENESIS_KEY,
    };
    coinbase_paying(&coinbase, reward_sats)
}

fn coinbase_paying(coinbase: &GenesisCoinbase<'_>, reward_sats: i64) -> Transaction {
    let mut script_sig = Vec::new();
    push_number(&mut script_sig, GENESIS_SCRIPT_NUMBER);
    push_data(&mut script_sig, &GENESIS_SCRIPT_NUMBER_BYTES);
    push_data(&mut script_sig, coinbase.headline.as_bytes());
    let mut script_pubkey = Vec::new();
    push_data(&mut script_pubkey, coinbase.paid_key);
    script_pubkey.push(OP_CHECKSIG);
    Transaction {
        version: GENESIS_TRANSACTION_VERSION,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::ZERO),
                output_index: NULL_OUTPUT_INDEX,
            },
            script_sig,
            sequence: FINAL_SEQUENCE,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(reward_sats),
            script_pubkey: script_pubkey.into(),
        }],
        lock_time: 0,
    }
}

/// The genesis block of `chain`.
#[must_use]
pub fn genesis_block(chain: ChainName) -> Block {
    let coinbase = match chain {
        ChainName::Mainnet
        | ChainName::Testnet3
        | ChainName::Signet
        | ChainName::Regtest
        | ChainName::TunedRegtest(_)
        | ChainName::OwnSignet(_) => coinbase_transaction(&TIMES_COINBASE),
        ChainName::Testnet4 => coinbase_transaction(&TESTNET4_COINBASE),
        ChainName::Own(own_chain) => return own_chain.first_block().clone(),
    };
    Block {
        header: chain.p2p_network().genesis_header(),
        transactions: vec![coinbase],
    }
}

/// The bytes of the genesis block of `chain`, as stored and served.
#[must_use]
pub fn genesis_block_bytes(chain: ChainName) -> Vec<u8> {
    genesis_block(chain).encode(TransactionEncoding::WithWitness)
}

/// The genesis block of `chain` written with its one transaction when the storage opens, unless the
/// index knows it already.
///
/// # Errors
///
/// [`StorageError`]: the block could not be written.
pub fn load_genesis_block(storage: &mut NodeStorage, chain: ChainName) -> Result<(), StorageError> {
    let genesis = genesis_block(chain);
    let genesis_hash = genesis.header.block_hash();
    if storage.index().entry(&genesis_hash).is_some() {
        return Ok(());
    }
    storage.add_header(GENESIS_HEIGHT, genesis.header);
    let transaction_count = u32::try_from(genesis.transactions.len()).unwrap_or(u32::MAX);
    let genesis_bytes = genesis.encode(TransactionEncoding::WithWitness);
    storage.store_block(&genesis_hash, &genesis_bytes, transaction_count)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Block, MerkleRoot, Transaction, compute_merkle_root};

    use super::{
        GenesisCoinbase, TESTNET4_GENESIS_KEY, coinbase_transaction, genesis_block,
        genesis_block_bytes,
    };
    use crate::chain::ChainName;

    /// Each chain's genesis block hashes to the genesis hash its parameters name.
    #[test]
    fn passing_each_genesis_block_hashes_to_its_chains_genesis_hash() {
        for chain in ChainName::ALL {
            let block = genesis_block(chain);

            assert_eq!(
                block.header.block_hash(),
                chain.parameters().genesis_block_hash(),
                "{chain}"
            );
        }
    }

    /// Another headline gives another coinbase, whose hash is not the header's merkle root: the
    /// check below tells a wrong coinbase apart.
    #[test]
    fn breaking_another_headline_is_not_the_genesis_coinbase() {
        let wrong = coinbase_transaction(&GenesisCoinbase {
            headline: "The Times 04/Jan/2009",
            paid_key: &TESTNET4_GENESIS_KEY,
        });
        let header = ChainName::Mainnet.p2p_network().genesis_header();

        let root = compute_merkle_root(&[wrong.txid()]).root();

        assert_ne!(root, header.merkle_root);
    }

    /// Built twice, the same bytes: nothing of the clock or of chance goes in.
    #[test]
    fn neutral_the_genesis_block_is_built_the_same_each_time() {
        for chain in ChainName::ALL {
            assert_eq!(
                genesis_block_bytes(chain),
                genesis_block_bytes(chain),
                "{chain}"
            );
        }
    }

    /// The bytes decode back into the block they were encoded from.
    #[test]
    fn inverse_the_genesis_bytes_decode_into_the_genesis_block() {
        for chain in ChainName::ALL {
            let decoded = Block::decode_exact(&genesis_block_bytes(chain)).unwrap();

            assert_eq!(decoded, genesis_block(chain), "{chain}");
        }
    }

    /// The coinbase is the header's merkle root, and the mainnet's block is its known 285 bytes.
    #[test]
    fn derived_the_coinbase_is_the_headers_merkle_root() {
        for chain in ChainName::ALL {
            let block = genesis_block(chain);
            let txids: Vec<_> = block.transactions.iter().map(Transaction::txid).collect();

            let root: MerkleRoot = compute_merkle_root(&txids).root();

            assert_eq!(root, block.header.merkle_root, "{chain}");
        }
        assert_eq!(genesis_block_bytes(ChainName::Mainnet).len(), 285);
    }
}
