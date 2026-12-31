//! One transaction taken out of the bytes of its block: those before it are passed over without a copy, and
//! those after it are not read. A block of 4 MB holds thousands of them, and whoever asks for one waits for
//! all that is read.

use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{ByteReader, Transaction, TransactionView};
use bitcoin2050_utxo_store::Coin;

/// A transaction, and where the coins it took are among all those that its block took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionInBlock {
    pub transaction: Transaction,
    pub coins_taken: CoinsTaken,
}

/// The coins that one transaction of a block took, by their place among those of the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinsTaken {
    /// How many the transactions before it took.
    before: usize,
    /// How many it took: none for a coinbase.
    count: usize,
}

impl CoinsTaken {
    /// These coins, out of `spent_coins`, those of the block in their order; `None` when the transaction
    /// took none, or when they are not all there.
    #[must_use]
    pub fn among<'coins>(&self, spent_coins: &'coins [Coin]) -> Option<&'coins [Coin]> {
        if self.count == 0 {
            return None;
        }
        spent_coins.get(self.before..self.before.checked_add(self.count)?)
    }
}

/// The first transaction of the block that `is_wanted` accepts, given its position; `None` when none is, or
/// when the bytes do not read as a block up to it.
#[must_use]
pub fn find_transaction_in_block(
    block_bytes: &[u8],
    is_wanted: impl Fn(usize, &TransactionView<'_>) -> bool,
) -> Option<TransactionInBlock> {
    let mut reader = ByteReader::new(block_bytes);
    reader.read_bytes(BLOCK_HEADER_SIZE_BYTES).ok()?;
    let transaction_count = usize::try_from(reader.read_compact_size().ok()?).ok()?;
    let mut coins_taken_before: usize = 0;
    for position in 0..transaction_count {
        let transaction = TransactionView::decode(&mut reader).ok()?;
        let is_coinbase = position == 0;
        let count = if is_coinbase {
            0
        } else {
            transaction.inputs().len()
        };
        if is_wanted(position, &transaction) {
            return Some(TransactionInBlock {
                transaction: transaction.to_owned_transaction(),
                coins_taken: CoinsTaken {
                    before: coins_taken_before,
                    count,
                },
            });
        }
        coins_taken_before = coins_taken_before.saturating_add(count);
    }
    None
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use bitcoin2050_primitives::{
        Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount,
        TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness,
    };

    use super::*;

    const TRANSACTION_COUNT: usize = 9;

    /// A transaction that takes `input_count` coins; the first of a block takes none.
    fn transaction(number: usize, input_count: usize) -> Transaction {
        let previous_output = |output_index: usize| {
            if number == 0 {
                return OutPoint::NULL;
            }
            OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([9; 32])),
                output_index: u32::try_from(output_index).unwrap(),
            }
        };
        let inputs = (0..input_count).map(|output_index| TransactionInput {
            previous_output: previous_output(output_index),
            script_sig: vec![0x51, 0x51],
            sequence: u32::MAX,
            witness: Witness::default(),
        });
        Transaction {
            version: 2,
            inputs: inputs.collect(),
            outputs: vec![TransactionOutput {
                value: SerializedAmount(i64::try_from(number).unwrap()),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        }
    }

    /// A block whose transactions take one, two, then three coins, and again.
    fn block() -> Block {
        let transactions = (0..TRANSACTION_COUNT).map(|number| {
            let input_count = if number == 0 { 1 } else { 1 + number % 3 };
            transaction(number, input_count)
        });
        Block {
            header: BlockHeader {
                version: 4,
                previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 0,
                bits: 0x207f_ffff,
                nonce: 0,
            },
            transactions: transactions.collect(),
        }
    }

    /// As many coins as the block takes, each worth its place.
    fn coins_of(block: &Block) -> Vec<Coin> {
        let taken = block.transactions.iter().skip(1);
        let coin_count = taken.map(|transaction| transaction.inputs.len()).sum();
        let coins = (0_u64..).take(coin_count).map(|amount_sats| Coin {
            height: 1,
            is_coinbase: false,
            amount_sats,
            script_pubkey: [0x51].as_slice().into(),
        });
        coins.collect()
    }

    #[test]
    fn passing_each_transaction_is_found_by_its_txid_with_the_coins_it_took() {
        let block = block();
        let bytes = block.encode(TransactionEncoding::WithWitness);
        let coins = coins_of(&block);
        let mut next_coin = 0;
        for (position, wanted) in block.transactions.iter().enumerate() {
            let txid = wanted.txid();
            let found = find_transaction_in_block(&bytes, |_, view| view.txid() == txid).unwrap();

            assert_eq!(found.transaction, *wanted);
            if position == 0 {
                assert_eq!(found.coins_taken.among(&coins), None);
                continue;
            }
            let end = next_coin + wanted.inputs.len();
            assert_eq!(
                found.coins_taken.among(&coins),
                Some(&coins[next_coin..end])
            );
            next_coin = end;
        }
        assert_eq!(next_coin, coins.len());
    }

    /// Four transactions are looked at to give the fourth, and the bytes of the others need not be there.
    #[test]
    fn derived_nothing_is_read_past_the_transaction_wanted() {
        const WANTED: usize = 3;
        let block = block();
        let mut up_to_it = Block {
            header: block.header,
            transactions: block.transactions[..=WANTED].to_vec(),
        }
        .encode(TransactionEncoding::WithWitness);
        // Both counts take one byte.
        up_to_it[BLOCK_HEADER_SIZE_BYTES] = u8::try_from(TRANSACTION_COUNT).unwrap();
        let looked_at = Cell::new(0_usize);

        let found = find_transaction_in_block(&up_to_it, |position, _| {
            looked_at.set(looked_at.get() + 1);
            position == WANTED
        });

        assert_eq!(found.unwrap().transaction, block.transactions[WANTED]);
        assert_eq!(looked_at.get(), WANTED + 1);
    }

    #[test]
    fn breaking_a_transaction_that_is_not_there_or_a_cut_block_gives_nothing() {
        let bytes = block().encode(TransactionEncoding::WithWitness);

        assert_eq!(find_transaction_in_block(&bytes, |_, _| false), None);
        let cut = &bytes[..bytes.len() - 1];
        let last = TRANSACTION_COUNT - 1;
        assert_eq!(
            find_transaction_in_block(cut, |position, _| position == last),
            None
        );
        assert_eq!(find_transaction_in_block(&[], |_, _| true), None);
    }

    /// Undo data that lacks a coin tells nothing rather than the coins of another.
    #[test]
    fn neutral_coins_that_are_not_all_there_are_not_told() {
        let block = block();
        let coins = coins_of(&block);
        let last = TRANSACTION_COUNT - 1;
        let found = find_transaction_in_block(
            &block.encode(TransactionEncoding::WithWitness),
            |position, _| position == last,
        )
        .unwrap();

        assert!(found.coins_taken.among(&coins).is_some());
        assert_eq!(found.coins_taken.among(&coins[1..]), None);
    }
}
