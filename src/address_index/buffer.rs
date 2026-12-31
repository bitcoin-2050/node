//! The rows of the last blocks, in memory: as they come, then on their way to the disk.
//!
//! Each row is one number of 128 bits, put in one of a thousand boxes by the first bits of its key: a
//! search looks in one box, and the writing thread sorts them one after the other.

use bitcoin2050_primitives::{Block, BlockHash, BlockHeader, Transaction, Txid};
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::verify::ConnectedBlock;

use super::Sizes;
use super::block_rows::BlockRows;
use super::rows::{Coverage, Row, Table};

/// The bits of a block's place in its buffer.
const BLOCK_BITS: u32 = 12;
/// The blocks a buffer has places for.
pub(super) const MOST_BLOCKS: usize = 1 << BLOCK_BITS;
/// The bits of an amount: all the coins there will be take 51.
const AMOUNT_BITS: u32 = 51;
pub(super) const SENT_FLAG: u128 = 1 << AMOUNT_BITS;
const AMOUNT_MASK: u128 = SENT_FLAG - 1;
const BLOCK_MASK: u128 = (1 << BLOCK_BITS) - 1;
const BLOCK_SHIFT: u32 = AMOUNT_BITS + 1;
const KEY_SHIFT: u32 = BLOCK_SHIFT + BLOCK_BITS;
const _: () = assert!(KEY_SHIFT == u64::BITS, "a movement fills its 128 bits");
/// The first bits of a key that choose its box.
const BOX_BITS: u32 = 10;
const BOX_COUNT: usize = 1 << BOX_BITS;

/// A block whose coins are not as many as its inputs: they are not those it spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinsMismatch {
    pub height: u32,
}

/// A transaction as the index reads it.
#[derive(Debug, Clone, Copy)]
pub(super) struct IndexedTransaction {
    pub(super) txid: Txid,
    /// What its inputs brought and its outputs do not take: nothing for the first one of the block.
    pub(super) fee_sats: u64,
}

/// A block as the index reads it: its transactions, and the coins it took.
#[derive(Debug)]
pub struct IndexedBlock<'block> {
    pub height: u32,
    pub block_hash: BlockHash,
    pub previous_hash: BlockHash,
    pub(super) transactions: &'block [Transaction],
    pub(super) indexed: Vec<IndexedTransaction>,
    /// Those its transactions spent, and those its creations replaced, which nobody can spend any more.
    pub(super) taken_coins: Vec<&'block Coin>,
}

impl<'block> IndexedBlock<'block> {
    /// The block `block_hash`, just connected.
    ///
    /// # Errors
    ///
    /// [`CoinsMismatch`].
    pub(super) fn of_connected(
        connected: &'block ConnectedBlock,
        block_hash: BlockHash,
    ) -> Result<IndexedBlock<'block>, CoinsMismatch> {
        let checked = connected.checked();
        let block = checked.block();
        let changes = &checked.changes().transactions;
        let mut txids = Vec::with_capacity(block.transactions.len());
        for (position, transaction) in block.transactions.iter().enumerate() {
            // Its identifier was hashed already, unless nobody can spend any of its outputs.
            let created = changes
                .get(position)
                .and_then(|changes| changes.created.first());
            txids.push(created.map_or_else(
                || transaction.txid(),
                |created| {
                    let hash = bitcoin2050_primitives::Hash256::from_bytes(created.outpoint.txid);
                    Txid::from_hash(hash)
                },
            ));
        }
        let coins = connected.spent_coins();
        let spent = coins.spent.iter().map(|(_outpoint, coin)| coin);
        let replaced = coins.replaced.iter().map(|(_outpoint, coin)| coin);
        let described = Described {
            height: checked.height(),
            block_hash,
            header: &block.header,
            transactions: &block.transactions,
        };
        described.with_coins(&txids, spent, replaced)
    }

    /// The stored block `block`, at `height`, that spent the coins `spent`, in its order, and replaced
    /// the coins `replaced`.
    ///
    /// # Errors
    ///
    /// [`CoinsMismatch`].
    pub fn of_stored(
        height: u32,
        block: &'block Block,
        spent: impl Iterator<Item = &'block Coin>,
        replaced: impl Iterator<Item = &'block Coin>,
    ) -> Result<IndexedBlock<'block>, CoinsMismatch> {
        let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
        let described = Described {
            height,
            block_hash: block.header.block_hash(),
            header: &block.header,
            transactions: &block.transactions,
        };
        described.with_coins(&txids, spent, replaced)
    }
}

impl IndexedBlock<'_> {
    /// The most rows it brings to the table of the scripts.
    pub(super) fn script_count(&self) -> usize {
        let outputs = self.transactions.iter().map(|one| one.outputs.len());
        outputs
            .sum::<usize>()
            .saturating_add(self.taken_coins.len())
    }
}

/// A block without its coins yet.
struct Described<'block> {
    height: u32,
    block_hash: BlockHash,
    header: &'block BlockHeader,
    transactions: &'block [Transaction],
}

impl<'block> Described<'block> {
    fn with_coins(
        self,
        txids: &[Txid],
        spent: impl Iterator<Item = &'block Coin>,
        replaced: impl Iterator<Item = &'block Coin>,
    ) -> Result<IndexedBlock<'block>, CoinsMismatch> {
        let mismatch = CoinsMismatch {
            height: self.height,
        };
        let mut taken_coins: Vec<&Coin> = spent.collect();
        let mut indexed = Vec::with_capacity(txids.len());
        let mut coins_left = taken_coins.as_slice();
        for (position, (transaction, txid)) in self.transactions.iter().zip(txids).enumerate() {
            // The first transaction of a block makes coins out of no other.
            let input_count = if position == 0 {
                0
            } else {
                transaction.inputs.len()
            };
            let (own_coins, others) = coins_left.split_at_checked(input_count).ok_or(mismatch)?;
            coins_left = others;
            indexed.push(IndexedTransaction {
                txid: *txid,
                fee_sats: fee_of(position, transaction, own_coins),
            });
        }
        if !coins_left.is_empty() {
            return Err(mismatch);
        }
        taken_coins.extend(replaced);
        Ok(IndexedBlock {
            height: self.height,
            block_hash: self.block_hash,
            previous_hash: self.header.previous_block_hash,
            transactions: self.transactions,
            indexed,
            taken_coins,
        })
    }
}

/// What a transaction that took `coins` leaves to the miner.
fn fee_of(position: usize, transaction: &Transaction, coins: &[&Coin]) -> u64 {
    if position == 0 {
        return 0;
    }
    let brought_sats: u64 = coins.iter().map(|coin| coin.amount_sats).sum();
    let given_sats: i64 = transaction
        .outputs
        .iter()
        .map(|output| output.value.0)
        .sum();
    // The block is valid: no output is negative, and none passes what was brought.
    brought_sats.saturating_sub(u64::try_from(given_sats).unwrap_or(0))
}

/// What a script received or spent in one transaction, or the fee of a transaction, in 128 bits: the
/// key, the block's place in the buffer, whether it is sent, and the amount. Sorted as a number, it is
/// sorted by key, then height. The place is the first one, until [`OpenBuffer::add`] says it.
pub(super) fn movement_of(key: u64, flag: u128, amount_sats: u64) -> u128 {
    let amount = u128::from(amount_sats) & AMOUNT_MASK;
    u128::from(key) << KEY_SHIFT | flag | amount
}

/// The same movement in the block at `block_place` of the buffer.
fn placed(movement: u128, block_place: usize) -> u128 {
    let block_place = u128::try_from(block_place).unwrap_or(0) & BLOCK_MASK;
    movement | block_place << BLOCK_SHIFT
}

fn block_place_of(movement: u128) -> u64 {
    u64::try_from(movement >> BLOCK_SHIFT & BLOCK_MASK).unwrap_or(0)
}

/// The rows of one table, by the first bits of their keys, those of a box in the order they came.
#[derive(Debug)]
struct SortingBoxes {
    table: Table,
    boxes: Vec<Vec<u128>>,
    movement_count: usize,
}

impl SortingBoxes {
    fn of_table(table: Table) -> SortingBoxes {
        SortingBoxes {
            table,
            boxes: vec![Vec::new(); BOX_COUNT],
            movement_count: 0,
        }
    }

    /// Empty ones, with room for as many rows as `previous` has.
    fn after(previous: &SortingBoxes) -> SortingBoxes {
        let boxes = previous.boxes.iter();
        SortingBoxes {
            table: previous.table,
            boxes: boxes.map(|one| Vec::with_capacity(one.len())).collect(),
            movement_count: 0,
        }
    }

    fn box_of(&self, key: u64) -> usize {
        let number = key >> (self.table.key_bits() - BOX_BITS);
        usize::try_from(number).unwrap_or(usize::MAX)
    }

    /// Adds the `movements` of the block at `block_place`.
    fn add(&mut self, movements: &[u128], block_place: usize) {
        for movement in movements {
            let key = u64::try_from(movement >> KEY_SHIFT).unwrap_or(0);
            let number = self.box_of(key);
            if let Some(own_box) = self.boxes.get_mut(number) {
                own_box.push(placed(*movement, block_place));
            }
        }
        self.movement_count = self.movement_count.saturating_add(movements.len());
    }

    /// Forgets the rows of the blocks from the place `first_forgotten` on.
    fn forget_from(&mut self, first_forgotten: u64) {
        for one in &mut self.boxes {
            one.retain(|movement| block_place_of(*movement) < first_forgotten);
        }
        self.movement_count = self.boxes.iter().map(Vec::len).sum();
    }

    /// The rows of `key`, sorted, each block once.
    fn rows_of(&self, key: u64, first_height: u32) -> Vec<Row> {
        let own_box = self.boxes.get(self.box_of(key));
        let of_the_key = own_box
            .into_iter()
            .flatten()
            .filter(|movement| **movement >> KEY_SHIFT == u128::from(key));
        let mut movements: Vec<u128> = of_the_key.copied().collect();
        movements.sort_unstable();
        let mut rows: Vec<Row> = Vec::new();
        for movement in movements {
            let row = row_of(movement, first_height);
            match rows.last_mut() {
                Some(last) if last.is_of_the_same_block_as(&row) => last.add(&row),
                Some(_) | None => rows.push(row),
            }
        }
        rows
    }

    fn heap_bytes(&self) -> usize {
        let own_bytes = self.boxes.capacity().saturating_mul(size_of::<Vec<u128>>());
        let capacity: usize = self.boxes.iter().map(Vec::capacity).sum();
        own_bytes.saturating_add(capacity.saturating_mul(size_of::<u128>()))
    }
}

fn row_of(movement: u128, first_height: u32) -> Row {
    let low_bits = |value: u128| u64::try_from(value).unwrap_or(0);
    let amount_sats = low_bits(movement & AMOUNT_MASK);
    let is_sent = movement & SENT_FLAG != 0;
    let block_place = u32::try_from(block_place_of(movement)).unwrap_or(0);
    Row {
        key: low_bits(movement >> KEY_SHIFT),
        height: first_height.saturating_add(block_place),
        received_sats: if is_sent { 0 } else { amount_sats },
        sent_sats: if is_sent { amount_sats } else { 0 },
    }
}

/// The rows of the last blocks.
#[derive(Debug)]
pub(super) struct OpenBuffer {
    first_height: u32,
    transactions: SortingBoxes,
    scripts: SortingBoxes,
    block_hashes: Vec<BlockHash>,
}

impl OpenBuffer {
    /// Empty, its first block to come at `first_height`.
    pub(super) fn from_height(first_height: u32) -> OpenBuffer {
        OpenBuffer {
            first_height,
            transactions: SortingBoxes::of_table(Table::Transactions),
            scripts: SortingBoxes::of_table(Table::Scripts),
            block_hashes: Vec::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.block_hashes.is_empty()
    }

    pub(super) fn first_height(&self) -> u32 {
        self.first_height
    }

    /// Whether it is time to write it.
    pub(super) fn is_full(&self, sizes: &Sizes) -> bool {
        let most_movements = sizes.full_movements;
        self.block_hashes.len() >= sizes.full_blocks
            || self.scripts.movement_count >= most_movements
            || self.transactions.movement_count >= most_movements
    }

    /// Adds the rows of the next block.
    pub(super) fn add(&mut self, block: &BlockRows) {
        let block_place = self.block_hashes.len();
        self.transactions.add(&block.transactions, block_place);
        self.scripts.add(&block.scripts, block_place);
        self.block_hashes.push(block.block_hash);
    }

    /// Forgets the blocks above `height`.
    pub(super) fn go_back_to(&mut self, height: u32) {
        let kept_blocks = height.saturating_add(1).saturating_sub(self.first_height);
        let kept_count = usize::try_from(kept_blocks).unwrap_or(usize::MAX);
        if kept_count >= self.block_hashes.len() {
            return;
        }
        self.block_hashes.truncate(kept_count);
        self.transactions.forget_from(u64::from(kept_blocks));
        self.scripts.forget_from(u64::from(kept_blocks));
    }

    /// The hash of its block at `height`.
    pub(super) fn hash_at(&self, height: u32) -> Option<BlockHash> {
        let index = height.checked_sub(self.first_height)?;
        self.block_hashes.get(usize::try_from(index).ok()?).copied()
    }

    /// The rows of `key`, sorted, each block once.
    pub(super) fn rows_of(&self, table: Table, key: u64) -> Vec<Row> {
        let boxes = match table {
            Table::Transactions => &self.transactions,
            Table::Scripts => &self.scripts,
        };
        boxes.rows_of(key, self.first_height)
    }

    /// Its rows, to be written, and an empty buffer in its place for the next blocks. `None` when it has
    /// no block.
    pub(super) fn seal(&mut self) -> Option<SealedBuffer> {
        let last_block = *self.block_hashes.last()?;
        let block_count = u32::try_from(self.block_hashes.len()).ok()?;
        let next_height = self.first_height.checked_add(block_count)?;
        let next = OpenBuffer {
            first_height: next_height,
            transactions: SortingBoxes::after(&self.transactions),
            scripts: SortingBoxes::after(&self.scripts),
            block_hashes: Vec::new(),
        };
        let rows = std::mem::replace(self, next);
        Some(SealedBuffer {
            coverage: Coverage {
                first_height: rows.first_height,
                last_height: next_height.saturating_sub(1),
                last_block,
            },
            rows,
        })
    }

    /// The memory it takes.
    pub(super) fn heap_bytes(&self) -> usize {
        let hash_bytes = self
            .block_hashes
            .capacity()
            .saturating_mul(size_of::<BlockHash>());
        self.transactions
            .heap_bytes()
            .saturating_add(self.scripts.heap_bytes())
            .saturating_add(hash_bytes)
    }
}

/// The rows of some consecutive blocks, on their way to the disk.
#[derive(Debug)]
pub(super) struct SealedBuffer {
    pub(super) coverage: Coverage,
    rows: OpenBuffer,
}

impl SealedBuffer {
    /// The rows of `key`.
    pub(super) fn rows_of(&self, table: Table, key: u64) -> Vec<Row> {
        self.rows.rows_of(table, key)
    }

    pub(super) fn hash_at(&self, height: u32) -> Option<BlockHash> {
        self.rows.hash_at(height)
    }

    pub(super) fn block_hashes(&self) -> &[BlockHash] {
        &self.rows.block_hashes
    }

    /// Gives every row of `table` to `take`, in order, each block of a key once.
    pub(super) fn for_each_row<Failure>(
        &self,
        table: Table,
        mut take: impl FnMut(Row) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let boxes = match table {
            Table::Transactions => &self.rows.transactions,
            Table::Scripts => &self.rows.scripts,
        };
        let mut waiting: Option<Row> = None;
        let mut sorted = Vec::new();
        for unsorted in &boxes.boxes {
            sorted.clear();
            sorted.extend_from_slice(unsorted);
            sorted.sort_unstable();
            for movement in &sorted {
                let row = row_of(*movement, self.coverage.first_height);
                match &mut waiting {
                    Some(held) if held.is_of_the_same_block_as(&row) => held.add(&row),
                    Some(_) | None => {
                        if let Some(whole) = waiting.replace(row) {
                            take(whole)?;
                        }
                    }
                }
            }
        }
        waiting.map_or(Ok(()), take)
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.rows.heap_bytes()
    }
}
