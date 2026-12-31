//! The rows that a block brings, made before its turn: several blocks at a time, each on one thread. Their
//! transactions and coins were written by other processors, and to read them is most of the work.

use std::num::NonZeroUsize;
use std::thread;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_utxo_store::is_unspendable;
use bitcoin2050_validation::verify::ConnectedBlock;

use super::buffer::{CoinsMismatch, IndexedBlock, SENT_FLAG, movement_of};
use super::keys::KeyMaker;

/// The threads that make rows at the same time, the one that asks among them. More would take the
/// processors from the validation.
const MOST_THREADS: usize = 4;
/// Under this many blocks for each, a thread costs more than it brings: at the tip, there is one block.
const LEAST_BLOCKS_OF_A_THREAD: usize = 4;

/// A block just connected.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlockConnected<'block> {
    pub(crate) connected: &'block ConnectedBlock,
    pub(crate) block_hash: BlockHash,
}

impl BlockConnected<'_> {
    pub(super) fn height(&self) -> u32 {
        self.connected.checked().height()
    }
}

/// What the index keeps of a block. The place of the block in its buffer is not in its rows yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct BlockRows {
    pub(super) height: u32,
    pub(super) block_hash: BlockHash,
    pub(super) previous_hash: BlockHash,
    pub(super) transactions: Vec<u128>,
    pub(super) scripts: Vec<u128>,
}

impl BlockRows {
    /// The rows of `block`, under the keys of `keys`.
    pub(super) fn of_block(block: &IndexedBlock<'_>, keys: &KeyMaker) -> BlockRows {
        let mut transactions = Vec::with_capacity(block.indexed.len());
        for transaction in &block.indexed {
            let key = keys.transaction_key(&transaction.txid);
            transactions.push(movement_of(key, SENT_FLAG, transaction.fee_sats));
        }
        let mut scripts = Vec::with_capacity(block.script_count());
        for transaction in block.transactions {
            for output in &transaction.outputs {
                if is_unspendable(&output.script_pubkey) {
                    continue;
                }
                let amount_sats = u64::try_from(output.value.0).unwrap_or(0);
                let key = keys.script_key(&output.script_pubkey);
                scripts.push(movement_of(key, 0, amount_sats));
            }
        }
        for coin in &block.taken_coins {
            let key = keys.script_key(&coin.script_pubkey);
            scripts.push(movement_of(key, SENT_FLAG, coin.amount_sats));
        }
        BlockRows {
            height: block.height,
            block_hash: block.block_hash,
            previous_hash: block.previous_hash,
            transactions,
            scripts,
        }
    }
}

/// The rows of `blocks`, in their order.
///
/// # Errors
///
/// [`CoinsMismatch`] of the first block whose coins are not those it spent.
pub(super) fn rows_of_blocks(
    blocks: &[BlockConnected<'_>],
    keys: &KeyMaker,
) -> Result<Vec<BlockRows>, CoinsMismatch> {
    let most_threads = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MOST_THREADS);
    let thread_count = (blocks.len() / LEAST_BLOCKS_OF_A_THREAD).clamp(1, most_threads);
    let blocks_of_a_thread = blocks.len().div_ceil(thread_count).max(1);
    let (own_blocks, others) = blocks.split_at(blocks_of_a_thread.min(blocks.len()));
    thread::scope(|scope| {
        let mut started = Vec::with_capacity(thread_count);
        for of_a_thread in others.chunks(blocks_of_a_thread) {
            let spawned =
                thread::Builder::new().spawn_scoped(scope, || rows_in_turn(of_a_thread, keys));
            // Without a thread, the rows are made by this one, in their turn.
            started.push((of_a_thread, spawned.ok()));
        }
        let mut rows = rows_in_turn(own_blocks, keys)?;
        for (of_a_thread, spawned) in started {
            let made = match spawned {
                Some(thread) => thread
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                None => rows_in_turn(of_a_thread, keys),
            };
            rows.extend(made?);
        }
        Ok(rows)
    })
}

fn rows_in_turn(
    blocks: &[BlockConnected<'_>],
    keys: &KeyMaker,
) -> Result<Vec<BlockRows>, CoinsMismatch> {
    let mut rows = Vec::with_capacity(blocks.len());
    for block in blocks {
        let indexed = IndexedBlock::of_connected(block.connected, block.block_hash)?;
        rows.push(BlockRows::of_block(&indexed, keys));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;
    use bitcoin2050_validation::test_support::{GeneratedChain, MarkerVerifier, generate_chain};
    use bitcoin2050_validation::{UndoRecord, UndoRetention, validate_sequentially};

    use super::*;

    const COINS: usize = 400;
    const BLOCKS: usize = 41;

    /// The blocks of `chain`, connected.
    fn connected_blocks(chain: &GeneratedChain) -> Vec<UndoRecord> {
        let mut store = chain.initial_prepared_set().unwrap();
        let report = validate_sequentially(
            &mut store,
            &chain.segment(),
            &MarkerVerifier,
            UndoRetention::Keep,
        );
        report.unwrap().outcome.undo_records
    }

    /// Whatever the number of blocks, and so of threads, each gives the rows it gives alone, in its turn.
    #[test]
    fn neutral_blocks_given_together_have_the_rows_they_have_alone() {
        let records = connected_blocks(&generate_chain(2_050, COINS, BLOCKS, &[]));
        let mut blocks = Vec::new();
        for (number, record) in (0_u8..).zip(&records) {
            blocks.push(BlockConnected {
                connected: record.block(),
                block_hash: BlockHash::from_hash(Hash256::from_bytes([number; 32])),
            });
        }
        let keys = KeyMaker::of_secret([7; 16]);
        let alone = rows_in_turn(&blocks, &keys).unwrap();
        assert!(alone.iter().any(|rows| rows.scripts.len() > 1));

        for count in 0..=blocks.len() {
            let together = rows_of_blocks(&blocks[..count], &keys).unwrap();
            assert_eq!(together, alone[..count], "{count} blocks");
        }
    }
}
