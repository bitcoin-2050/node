//! What the two tables of the index hold: rows sorted by key, then by height.

use bitcoin2050_primitives::BlockHash;

use super::keys::{SCRIPT_KEY_BITS, TRANSACTION_KEY_BITS};

/// The parts a table is cut in, by the first bits of its keys: when files are put together, one part
/// at a time is on the disk twice.
pub(super) const PART_COUNT: usize = 1 << PART_BITS;
const PART_BITS: u32 = 4;

/// One of the two tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Table {
    /// The block of each transaction.
    Transactions,
    /// What each script received and spent, block by block.
    Scripts,
}

impl Table {
    pub(super) const BOTH: [Table; 2] = [Table::Transactions, Table::Scripts];

    /// Its name, at the start of the names of its files.
    pub(super) fn name(self) -> &'static str {
        match self {
            Table::Transactions => "transactions",
            Table::Scripts => "scripts",
        }
    }

    pub(super) fn code(self) -> u8 {
        match self {
            Table::Transactions => 0,
            Table::Scripts => 1,
        }
    }

    pub(super) fn from_code(code: u8) -> Option<Table> {
        Table::BOTH.into_iter().find(|table| table.code() == code)
    }

    pub(super) fn key_bits(self) -> u32 {
        match self {
            Table::Transactions => TRANSACTION_KEY_BITS,
            Table::Scripts => SCRIPT_KEY_BITS,
        }
    }

    /// The part `key` belongs to.
    pub(super) fn part_of(self, key: u64) -> usize {
        usize::try_from(key >> (self.key_bits() - PART_BITS)).unwrap_or(PART_COUNT - 1)
    }

    /// The lowest key of the part `part`.
    pub(super) fn first_key_of(self, part: usize) -> u64 {
        u64::try_from(part).unwrap_or(0) << (self.key_bits() - PART_BITS)
    }
}

/// One row: what a script did in a block, or where a transaction is and what it left to the miner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Row {
    pub key: u64,
    /// The height of the block.
    pub height: u32,
    /// What the script received there, in satoshis; nothing for a transaction.
    pub received_sats: u64,
    /// What it spent there; for a transaction, its fee.
    pub sent_sats: u64,
}

impl Row {
    /// Adds what `other`, of the same key and height, holds.
    pub(super) fn add(&mut self, other: &Row) {
        self.received_sats = self.received_sats.saturating_add(other.received_sats);
        self.sent_sats = self.sent_sats.saturating_add(other.sent_sats);
    }

    pub(super) fn is_of_the_same_block_as(&self, other: &Row) -> bool {
        self.key == other.key && self.height == other.height
    }
}

/// The blocks a file covers, both included, and the hash of the last one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    pub first_height: u32,
    pub last_height: u32,
    pub last_block: BlockHash,
}

impl Coverage {
    /// Whether every block of `other` is among them.
    pub(super) fn contains(&self, other: &Coverage) -> bool {
        self.first_height <= other.first_height && other.last_height <= self.last_height
    }
}
