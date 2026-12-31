//! The first block of a chain of one's own, built from its file.

use bitcoin2050_consensus::{NetworkParameters, check_proof_of_work_of_hash};
use bitcoin2050_primitives::{Block, BlockHash, BlockHeader, compute_merkle_root};

use super::OwnChainError;
use super::file::ChainDescription;
use crate::genesis::own_coinbase;

/// The version of every first block.
const FIRST_BLOCK_VERSION: i32 = 1;

/// The first block of the chain that `description` describes: its one transaction, whose coins nobody can spend, under a
/// header that has no parent.
#[must_use]
pub fn first_block_of(description: &ChainDescription) -> Block {
    let first_block = &description.first_block;
    // Rules whose reward passes the most an amount may be were refused before.
    let reward_sats = i64::try_from(description.rules.first_subsidy_sats).unwrap_or(i64::MAX);
    let coinbase = own_coinbase(&first_block.message, reward_sats);
    Block {
        header: BlockHeader {
            version: FIRST_BLOCK_VERSION,
            previous_block_hash: BlockHash::default(),
            merkle_root: compute_merkle_root(&[coinbase.txid()]).root(),
            time: first_block.time,
            bits: description.rules.proof_of_work_limit_bits,
            nonce: first_block.nonce,
        },
        transactions: vec![coinbase],
    }
}

/// Checks that `block`, built from `description`, is the one the file was made with, and that it has its work.
///
/// # Errors
///
/// [`OwnChainError::AnotherFirstBlock`], [`OwnChainError::FirstBlockWithoutWork`].
pub fn check_first_block(
    description: &ChainDescription,
    rules: &NetworkParameters,
    block: &Block,
) -> Result<(), OwnChainError> {
    let computed = block.header.block_hash();
    if computed != description.first_block.hash {
        return Err(OwnChainError::AnotherFirstBlock { computed });
    }
    check_proof_of_work_of_hash(computed, block.header.bits, rules)
        .map_err(|_too_little| OwnChainError::FirstBlockWithoutWork)
}
