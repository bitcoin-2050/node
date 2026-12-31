//! What the index keeps of a block, and its bytes: every record has the same length, so that the one of a height is
//! where the height says.

use bitcoin2050_primitives::{BlockHash, Hash256, Sha256};

use super::block_change::{BlockAmounts, BlockChange, Unspendables};

/// The start of every record: the node's own format, version 1.
const RECORD_MAGIC: [u8; 4] = *b"cst1";
/// The amounts and the counts of a record, eight bytes each.
const NUMBER_COUNT: usize = 11;
const NUMBERS_START: usize = RECORD_MAGIC.len() + 32 + 4 + 32;
const CHECK_START: usize = NUMBERS_START + NUMBER_COUNT * 8;
/// The bytes that tell a record written whole from another.
pub(super) const CHECK_BYTES: usize = 4;
/// The bytes of a record.
pub(super) const RECORD_BYTES: usize = CHECK_START + CHECK_BYTES;

/// The set of coins after a block, and what the block did to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRecord {
    pub block_hash: BlockHash,
    pub height: u32,
    /// The `MuHash` of the set.
    pub digest: [u8; 32],
    /// The coins of the set.
    pub output_count: u64,
    pub bogo_size: u64,
    pub total_amount_sats: u64,
    /// What the chain brought so far that nobody can ever spend.
    pub total_unspendable_sats: u64,
    /// Of this block alone.
    pub amounts: BlockAmounts,
}

impl BlockRecord {
    /// The record after `change`, `previous` being the one of the block before and `digest` the hash of the set with
    /// the change. `None` when the block spends more than the set holds.
    pub(super) fn after(
        previous: Option<&BlockRecord>,
        change: &BlockChange,
        digest: [u8; 32],
    ) -> Option<BlockRecord> {
        let before = |count: fn(&BlockRecord) -> u64| previous.map_or(0, count);
        let moved =
            |total: u64, entered: u64, left: u64| total.checked_add(entered)?.checked_sub(left);
        let (created, spent) = (&change.created, &change.spent);
        Some(BlockRecord {
            block_hash: change.block_hash,
            height: change.height,
            digest,
            output_count: moved(
                before(|record| record.output_count),
                created.count,
                spent.count,
            )?,
            bogo_size: moved(
                before(|record| record.bogo_size),
                created.bogo_size,
                spent.bogo_size,
            )?,
            total_amount_sats: moved(
                before(|record| record.total_amount_sats),
                created.amount_sats,
                spent.amount_sats,
            )?,
            total_unspendable_sats: before(|record| record.total_unspendable_sats)
                .checked_add(change.amounts.unspendables.total()?)?,
            amounts: change.amounts,
        })
    }

    pub(super) fn to_bytes(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(RECORD_BYTES);
        bytes.extend_from_slice(&RECORD_MAGIC);
        bytes.extend_from_slice(self.block_hash.as_hash().as_bytes());
        bytes.extend_from_slice(&self.height.to_le_bytes());
        bytes.extend_from_slice(&self.digest);
        let numbers: [u64; NUMBER_COUNT] = [
            self.output_count,
            self.bogo_size,
            self.total_amount_sats,
            self.total_unspendable_sats,
            self.amounts.prevouts_spent,
            self.amounts.coinbase,
            self.amounts.new_outputs,
            self.amounts.unspendables.genesis_block,
            self.amounts.unspendables.replaced_coinbase,
            self.amounts.unspendables.scripts,
            self.amounts.unspendables.unclaimed_rewards,
        ];
        for number in numbers {
            bytes.extend_from_slice(&number.to_le_bytes());
        }
        let check = check_of(&bytes);
        bytes.extend_from_slice(&check);
        bytes
    }

    /// The record of `bytes`; `None` when they are not one, or not whole.
    pub(super) fn of_bytes(bytes: &[u8; RECORD_BYTES]) -> Option<BlockRecord> {
        let (content, check) = bytes.split_at_checked(CHECK_START)?;
        if !content.starts_with(&RECORD_MAGIC) || check != check_of(content) {
            return None;
        }
        let mut reader = FieldReader {
            left: content.get(RECORD_MAGIC.len()..)?,
        };
        let block_hash = BlockHash::from_hash(Hash256::from_bytes(reader.take()?));
        let height = u32::from_le_bytes(reader.take()?);
        let digest = reader.take()?;
        Some(BlockRecord {
            block_hash,
            height,
            digest,
            output_count: reader.number()?,
            bogo_size: reader.number()?,
            total_amount_sats: reader.number()?,
            total_unspendable_sats: reader.number()?,
            amounts: BlockAmounts {
                prevouts_spent: reader.number()?,
                coinbase: reader.number()?,
                new_outputs: reader.number()?,
                unspendables: Unspendables {
                    genesis_block: reader.number()?,
                    replaced_coinbase: reader.number()?,
                    scripts: reader.number()?,
                    unclaimed_rewards: reader.number()?,
                },
            },
        })
    }
}

/// The first bytes of the hash of `content`.
pub(super) fn check_of(content: &[u8]) -> [u8; CHECK_BYTES] {
    let [first, second, third, fourth, ..] = Sha256::digest(content);
    [first, second, third, fourth]
}

/// Takes the fields of a record one after the other.
struct FieldReader<'bytes> {
    left: &'bytes [u8],
}

impl FieldReader<'_> {
    fn take<const LENGTH: usize>(&mut self) -> Option<[u8; LENGTH]> {
        let (field, left) = self.left.split_first_chunk::<LENGTH>()?;
        self.left = left;
        Some(*field)
    }

    fn number(&mut self) -> Option<u64> {
        self.take().map(u64::from_le_bytes)
    }
}
