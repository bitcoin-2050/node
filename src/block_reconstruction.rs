//! A block rebuilt from its compact form (BIP152) with the transactions of the mempool.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{
    BlockHash, IdentifiedBlock, Transaction, TransactionIdentifiers, Txid, Wtxid,
    write_compact_size,
};
use bitcoin2050_validation::chain::InvalidBlock;

use crate::compact_block::{HeaderAndShortIds, ReceivedTransaction, ShortTransactionId};
use crate::mempool::Mempool;
use crate::mempool::entry::MempoolEntry;
use crate::receipt_check::{ReceivedCopy, check_rebuilt_block};
use crate::refusal_text::refusal_text;
use crate::tx_relay::ExtraTransaction;

/// The most transactions a block can hold: 4,000,000 / 40.
const MAX_BLOCK_TRANSACTIONS: usize = 100_000;
/// The last index a compact block can place a transaction at: its indexes are 16-bit.
const MAX_TRANSACTION_INDEX: usize = u16::MAX as usize;

/// Where the reconstruction looks for transactions, the first place first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateSource {
    Mempool,
    /// The extra pool: transactions seen lately and not in the mempool (orphans, replaced or
    /// refused ones).
    ExtraPool,
}

/// A transaction of a block being rebuilt, shared with where it came from: the mempool's entry, or
/// the transaction a peer sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockTransaction {
    /// Found in the mempool by its short id.
    Mempool(Arc<MempoolEntry>),
    /// Sent by the peer: prefilled, or in `blocktxn`.
    Received(Arc<ReceivedTransaction>),
    /// Kept by the relay for compact blocks: replaced or refused lately.
    Extra(ExtraTransaction),
}

impl BlockTransaction {
    /// Its bytes, with witness.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        match self {
            BlockTransaction::Mempool(entry) => &entry.raw_bytes,
            BlockTransaction::Received(received) => &received.raw_bytes,
            BlockTransaction::Extra(kept) => kept.raw_bytes(),
        }
    }

    #[must_use]
    pub fn wtxid(&self) -> Wtxid {
        match self {
            BlockTransaction::Mempool(entry) => entry.wtxid,
            BlockTransaction::Received(received) => received.identifiers.wtxid,
            BlockTransaction::Extra(kept) => kept.wtxid(),
        }
    }

    /// The transaction, decoded from its bytes where it came from.
    #[must_use]
    pub fn transaction(&self) -> &Transaction {
        match self {
            BlockTransaction::Mempool(entry) => &entry.transaction,
            BlockTransaction::Received(received) => &received.transaction,
            BlockTransaction::Extra(kept) => kept.transaction(),
        }
    }

    /// Its txid and wtxid, hashed from its bytes where it came from.
    #[must_use]
    pub fn identifiers(&self) -> TransactionIdentifiers {
        match self {
            BlockTransaction::Mempool(entry) => TransactionIdentifiers {
                txid: entry.txid,
                wtxid: entry.wtxid,
            },
            BlockTransaction::Received(received) => received.identifiers,
            BlockTransaction::Extra(kept) => kept.identifiers(),
        }
    }
}

/// One candidate transaction, borrowed from where it is held: shared only when it fills a slot.
#[derive(Debug, Clone, Copy)]
pub enum CandidateRef<'held> {
    /// A mempool entry, with its wtxid read from beside it, not from the entry.
    Mempool {
        wtxid: &'held Wtxid,
        entry: &'held Arc<MempoolEntry>,
    },
    /// A transaction a peer sent.
    Received(&'held Arc<ReceivedTransaction>),
    /// A transaction the relay keeps for compact blocks.
    Extra(&'held ExtraTransaction),
}

impl CandidateRef<'_> {
    #[must_use]
    pub fn wtxid(&self) -> Wtxid {
        match self {
            CandidateRef::Mempool { wtxid, .. } => **wtxid,
            CandidateRef::Received(received) => received.identifiers.wtxid,
            CandidateRef::Extra(kept) => kept.wtxid(),
        }
    }

    /// The transaction, shared with where it is held, not copied.
    #[must_use]
    pub fn to_block_transaction(&self) -> BlockTransaction {
        match self {
            CandidateRef::Mempool { entry, .. } => BlockTransaction::Mempool(Arc::clone(entry)),
            CandidateRef::Received(received) => BlockTransaction::Received(Arc::clone(received)),
            CandidateRef::Extra(kept) => BlockTransaction::Extra(ExtraTransaction::clone(kept)),
        }
    }
}

/// Whether a walk over the candidates goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkStep {
    /// Hand the next candidate.
    Continue,
    /// Stop: every short id is found.
    Stop,
}

/// The transactions a compact block can be rebuilt from, walked in the order the node walks its
/// own, so that the same short-id collisions are met.
pub trait CompactBlockMempool {
    /// Hands each transaction of `source` to `visit`, in order, until `visit` stops.
    fn walk(&self, source: CandidateSource, visit: &mut dyn FnMut(CandidateRef<'_>) -> WalkStep);
}

/// The node's mempool walked where it lies, under the read lock its caller holds, then the relay's
/// extra transactions (module documentation).
#[derive(Debug, Clone, Copy)]
pub struct MempoolInPlace<'held> {
    mempool: &'held Mempool,
    extra: Option<&'held VecDeque<ExtraTransaction>>,
}

impl<'held> MempoolInPlace<'held> {
    /// Walks `mempool` in place, with no extra transaction.
    #[must_use]
    pub fn new(mempool: &'held Mempool) -> MempoolInPlace<'held> {
        MempoolInPlace {
            mempool,
            extra: None,
        }
    }

    /// Walks `extra` too, after the mempool, oldest first.
    #[must_use]
    pub fn with_extra_pool(
        self,
        extra: &'held VecDeque<ExtraTransaction>,
    ) -> MempoolInPlace<'held> {
        MempoolInPlace {
            extra: Some(extra),
            ..self
        }
    }
}

impl CompactBlockMempool for MempoolInPlace<'_> {
    fn walk(&self, source: CandidateSource, visit: &mut dyn FnMut(CandidateRef<'_>) -> WalkStep) {
        match source {
            CandidateSource::Mempool => {
                for (wtxid, entry) in self.mempool.randomized_entries() {
                    if visit(CandidateRef::Mempool { wtxid, entry }) == WalkStep::Stop {
                        return;
                    }
                }
            }
            CandidateSource::ExtraPool => {
                let Some(extra) = self.extra else {
                    return;
                };
                for kept in extra {
                    if visit(CandidateRef::Extra(kept)) == WalkStep::Stop {
                        return;
                    }
                }
            }
        }
    }
}

/// Hands each of `transactions` to `visit`, in order, until `visit` stops.
fn walk_received(
    transactions: &[Arc<ReceivedTransaction>],
    visit: &mut dyn FnMut(CandidateRef<'_>) -> WalkStep,
) {
    for received in transactions {
        if visit(CandidateRef::Received(received)) == WalkStep::Stop {
            return;
        }
    }
}

/// Transactions held by the caller, as a mempool and an extra pool: for the tests and the fuzzing,
/// and a node without a mempool ([`MempoolCandidates::empty`]).
#[derive(Debug, Clone, Default)]
pub struct MempoolCandidates {
    mempool: Vec<Arc<ReceivedTransaction>>,
    extra: Vec<Arc<ReceivedTransaction>>,
}

impl MempoolCandidates {
    /// No transaction at all: a node without a mempool.
    #[must_use]
    pub fn empty() -> MempoolCandidates {
        MempoolCandidates::default()
    }

    /// `transactions` as the mempool, in that order.
    #[must_use]
    pub fn holding(transactions: Vec<Arc<ReceivedTransaction>>) -> MempoolCandidates {
        MempoolCandidates {
            mempool: transactions,
            extra: Vec::new(),
        }
    }

    /// With `extra` as the extra pool: transactions seen lately and not in the mempool.
    #[must_use]
    pub fn with_extra_pool(mut self, extra: Vec<Arc<ReceivedTransaction>>) -> MempoolCandidates {
        self.extra = extra;
        self
    }
}

impl CompactBlockMempool for MempoolCandidates {
    fn walk(&self, source: CandidateSource, visit: &mut dyn FnMut(CandidateRef<'_>) -> WalkStep) {
        let transactions = match source {
            CandidateSource::Mempool => &self.mempool,
            CandidateSource::ExtraPool => &self.extra,
        };
        walk_received(transactions, visit);
    }
}

/// Why a compact block is the peer's fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidCompactBlock {
    /// A null header (`nBits` zero), or no transaction at all.
    NullHeaderOrEmpty,
    /// More transactions than a block can hold.
    TooManyTransactions {
        /// Short ids plus prefilled transactions.
        count: usize,
    },
    /// A prefilled transaction without inputs and outputs.
    NullPrefilledTransaction {
        /// Its position among the prefilled ones.
        position: usize,
    },
    /// A prefilled transaction placed past the 16-bit indexes, or past the short ids and the
    /// prefilled transactions before it.
    PrefilledIndexOutOfRange {
        /// Its position among the prefilled ones.
        position: usize,
    },
    /// Fewer transactions received than missing.
    TooFewMissingTransactions {
        /// How many were received.
        received: usize,
    },
    /// More transactions received than missing.
    TooManyMissingTransactions {
        /// How many were received.
        received: usize,
        /// How many were missing.
        missing: usize,
    },
    /// Transactions for a block whose reconstruction from this peer already failed.
    ReconstructionAlreadyFailed,
}

impl fmt::Display for InvalidCompactBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InvalidCompactBlock::NullHeaderOrEmpty => {
                formatter.write_str("a null header, or no transaction")
            }
            InvalidCompactBlock::TooManyTransactions { count } => {
                write!(formatter, "{count} transactions, more than a block holds")
            }
            InvalidCompactBlock::NullPrefilledTransaction { position } => {
                write!(formatter, "the prefilled transaction {position} is null")
            }
            InvalidCompactBlock::PrefilledIndexOutOfRange { position } => {
                write!(
                    formatter,
                    "the prefilled transaction {position} is placed past the end of the block"
                )
            }
            InvalidCompactBlock::TooFewMissingTransactions { received } => {
                write!(
                    formatter,
                    "{received} transactions received, fewer than asked"
                )
            }
            InvalidCompactBlock::TooManyMissingTransactions { received, missing } => {
                write!(
                    formatter,
                    "{received} transactions received, {missing} asked"
                )
            }
            InvalidCompactBlock::ReconstructionAlreadyFailed => {
                formatter.write_str("transactions for a block whose rebuild had failed")
            }
        }
    }
}

impl std::error::Error for InvalidCompactBlock {}

/// Why a block could not be rebuilt without it being the peer's fault: the whole block is to be
/// asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconstructionFailure {
    /// Two short ids of the compact block are equal.
    ShortIdCollision,
    /// The rebuilt copy does not match its header, as a collision with a mempool transaction can
    /// make it.
    Mutated(Box<InvalidBlock>),
}

/// Why a reconstruction stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconstructionError {
    /// The peer's fault.
    Invalid(InvalidCompactBlock),
    /// Not the peer's fault: ask for the whole block.
    Failed(ReconstructionFailure),
}

impl fmt::Display for ReconstructionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReconstructionError::Invalid(invalid) => {
                write!(formatter, "invalid compact block: {invalid}")
            }
            ReconstructionError::Failed(ReconstructionFailure::ShortIdCollision) => {
                formatter.write_str("two short ids of the compact block collide")
            }
            ReconstructionError::Failed(ReconstructionFailure::Mutated(mutated)) => write!(
                formatter,
                "the rebuilt block does not match its header: {}",
                refusal_text(&mutated.error)
            ),
        }
    }
}

impl std::error::Error for ReconstructionError {}

/// Where a slot's transaction came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotSource {
    None,
    Mempool,
    ExtraPool,
    Collided,
}

/// A rebuilt block being put together: its bytes, as a peer sends them, and its transactions with
/// their identifiers, in block order.
struct AssembledBlock {
    bytes: Vec<u8>,
    transactions: Vec<(Transaction, TransactionIdentifiers)>,
}

impl AssembledBlock {
    /// The block's `header` and transaction count, before its `transaction_count` transactions.
    fn of_header(header: &bitcoin2050_primitives::BlockHeader, transaction_count: usize) -> Self {
        let mut bytes = header.encode();
        let encoded_count = u64::try_from(transaction_count).unwrap_or(u64::MAX);
        write_compact_size(&mut bytes, encoded_count);
        AssembledBlock {
            bytes,
            transactions: Vec::with_capacity(transaction_count),
        }
    }

    /// A transaction shared with its holder: its bytes copied, its decoded form cloned, its
    /// identifiers read.
    fn push_shared(&mut self, transaction: &BlockTransaction) {
        self.bytes.extend_from_slice(transaction.raw_bytes());
        self.transactions
            .push((transaction.transaction().clone(), transaction.identifiers()));
    }

    /// A transaction the peer sent in `blocktxn`, taken whole.
    fn push_received(&mut self, received: ReceivedTransaction) {
        self.bytes.extend_from_slice(&received.raw_bytes);
        self.transactions
            .push((received.transaction, received.identifiers));
    }
}

/// A compact block being rebuilt.
#[derive(Debug, Clone)]
pub struct PartialBlock {
    header: bitcoin2050_primitives::BlockHeader,
    available: Vec<Option<BlockTransaction>>,
    sources: Vec<SlotSource>,
    prefilled_count: usize,
    found_count: usize,
    extra_count: usize,
}

/// Where the rebuilt block is checked: its chain and height, which decide the witness rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebuildContext {
    pub chain: Network,
    /// The block's height.
    pub height: u32,
}

impl PartialBlock {
    /// Places the prefilled transactions, then finds the others in `mempool` by their short ids.
    ///
    /// # Errors
    ///
    /// [`ReconstructionError::Invalid`] for a malformed compact block,
    /// [`ReconstructionError::Failed`] for a short-id collision.
    pub fn from_compact_block(
        compact: &HeaderAndShortIds,
        mempool: &dyn CompactBlockMempool,
    ) -> Result<PartialBlock, ReconstructionError> {
        check_compact_block_size(compact)?;
        let transaction_count = compact.transaction_count();
        let mut partial = PartialBlock {
            header: compact.header,
            available: vec![None; transaction_count],
            sources: vec![SlotSource::None; transaction_count],
            prefilled_count: compact.prefilled.len(),
            found_count: 0,
            extra_count: 0,
        };
        partial.place_prefilled(compact)?;
        let slots = partial.range_short_ids(&compact.short_ids)?;
        partial.walk(compact, &slots, mempool, CandidateSource::Mempool);
        partial.walk(compact, &slots, mempool, CandidateSource::ExtraPool);
        Ok(partial)
    }

    /// The header being rebuilt.
    #[must_use]
    pub fn header(&self) -> &bitcoin2050_primitives::BlockHeader {
        &self.header
    }

    /// The block's hash.
    #[must_use]
    pub fn block_hash(&self) -> BlockHash {
        self.header.block_hash()
    }

    /// How many transactions the compact block carried whole.
    #[must_use]
    pub fn prefilled_count(&self) -> usize {
        self.prefilled_count
    }

    /// How many transactions were found in the mempool or the extra pool.
    #[must_use]
    pub fn found_count(&self) -> usize {
        self.found_count
    }

    /// The transactions found in the mempool: the block takes them out of it.
    pub fn found_in_mempool(&self) -> impl Iterator<Item = Txid> {
        self.available.iter().filter_map(|slot| match slot {
            Some(BlockTransaction::Mempool(entry)) => Some(entry.txid),
            Some(BlockTransaction::Received(_) | BlockTransaction::Extra(_)) | None => None,
        })
    }

    /// How many of those came from the extra pool.
    #[must_use]
    pub fn extra_count(&self) -> usize {
        self.extra_count
    }

    /// The indexes of the transactions to ask for, increasing.
    #[must_use]
    pub fn missing_indexes(&self) -> Vec<u16> {
        let mut missing = Vec::new();
        for (index, slot) in self.available.iter().enumerate() {
            if slot.is_some() {
                continue;
            }
            if let Ok(index) = u16::try_from(index) {
                missing.push(index);
            }
        }
        missing
    }

    /// The transactions received placed in the empty slots, in order, then the block checked
    /// against its header; the block's bytes, as a peer sends them.
    ///
    /// # Errors
    ///
    /// [`ReconstructionError::Invalid`] when `received` does not fill exactly the empty slots;
    /// [`ReconstructionError::Failed`] for a copy that does not match its header.
    pub fn fill(
        self,
        received: Vec<ReceivedTransaction>,
        context: RebuildContext,
    ) -> Result<Vec<u8>, ReconstructionError> {
        let checked = self.fill_checked(received, context)?;
        Ok(checked.bytes)
    }

    /// [`PartialBlock::fill`], keeping the block checked against its header, with its identifiers.
    ///
    /// # Errors
    ///
    /// As [`PartialBlock::fill`].
    pub fn fill_checked(
        self,
        received: Vec<ReceivedTransaction>,
        context: RebuildContext,
    ) -> Result<ReceivedCopy, ReconstructionError> {
        let block_hash = self.block_hash();
        let header = self.header;
        let assembled = self.assemble(received)?;
        let identified =
            IdentifiedBlock::from_identified_transactions(header, assembled.transactions);
        let decoded = check_rebuilt_block(identified, context.chain, context.height, block_hash)
            .map_err(|mutated| {
                ReconstructionError::Failed(ReconstructionFailure::Mutated(Box::new(mutated)))
            })?;
        Ok(ReceivedCopy::new(assembled.bytes, decoded))
    }

    /// The block's bytes and its transactions with their identifiers: each slot's own, then
    /// `received` in the empty slots, in order.
    ///
    /// # Errors
    ///
    /// [`ReconstructionError::Invalid`] when `received` does not fill exactly the empty slots.
    fn assemble(
        self,
        received: Vec<ReceivedTransaction>,
    ) -> Result<AssembledBlock, ReconstructionError> {
        let received_count = received.len();
        let mut received_transactions = received.into_iter();
        let mut assembled = AssembledBlock::of_header(&self.header, self.available.len());
        for slot in self.available {
            if let Some(transaction) = slot {
                assembled.push_shared(&transaction);
                continue;
            }
            let fault = InvalidCompactBlock::TooFewMissingTransactions {
                received: received_count,
            };
            let transaction = received_transactions
                .next()
                .ok_or(ReconstructionError::Invalid(fault))?;
            assembled.push_received(transaction);
        }
        let unused_count = received_transactions.len();
        if unused_count > 0 {
            let fault = InvalidCompactBlock::TooManyMissingTransactions {
                received: received_count,
                missing: received_count.saturating_sub(unused_count),
            };
            return Err(ReconstructionError::Invalid(fault));
        }
        Ok(assembled)
    }

    /// The prefilled transactions at their absolute indexes.
    fn place_prefilled(&mut self, compact: &HeaderAndShortIds) -> Result<(), ReconstructionError> {
        let mut next_index: usize = 0;
        for (position, prefilled) in compact.prefilled.iter().enumerate() {
            let transaction = &prefilled.transaction.transaction;
            if transaction.inputs.is_empty() && transaction.outputs.is_empty() {
                let fault = InvalidCompactBlock::NullPrefilledTransaction { position };
                return Err(ReconstructionError::Invalid(fault));
            }
            let out_of_range =
                ReconstructionError::Invalid(InvalidCompactBlock::PrefilledIndexOutOfRange {
                    position,
                });
            let index = next_index.saturating_add(usize::from(prefilled.differential_index));
            let most_allowed = compact.short_ids.len().saturating_add(position);
            if index > MAX_TRANSACTION_INDEX || index > most_allowed {
                return Err(out_of_range);
            }
            let slot = self.available.get_mut(index).ok_or(out_of_range)?;
            // Shared, not copied.
            *slot = Some(BlockTransaction::Received(Arc::clone(
                &prefilled.transaction,
            )));
            next_index = index.saturating_add(1);
        }
        Ok(())
    }

    /// The slot of each short id: the free slots, in order.
    fn range_short_ids(
        &self,
        short_ids: &[ShortTransactionId],
    ) -> Result<HashMap<ShortTransactionId, usize>, ReconstructionError> {
        let mut slots = HashMap::with_capacity(short_ids.len());
        let mut free_slots = self
            .available
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.is_none())
            .map(|(index, _)| index);
        for short_id in short_ids {
            let Some(slot) = free_slots.next() else {
                let fault = InvalidCompactBlock::TooManyTransactions {
                    count: self.available.len(),
                };
                return Err(ReconstructionError::Invalid(fault));
            };
            slots.insert(*short_id, slot);
        }
        if slots.len() != short_ids.len() {
            return Err(ReconstructionError::Failed(
                ReconstructionFailure::ShortIdCollision,
            ));
        }
        Ok(slots)
    }

    /// Walks `source`, taking each transaction whose short id names a slot; stops once every short
    /// id is found, after looking at the source's first transaction at least.
    fn walk(
        &mut self,
        compact: &HeaderAndShortIds,
        slots: &HashMap<ShortTransactionId, usize>,
        mempool: &dyn CompactBlockMempool,
        source: CandidateSource,
    ) {
        let key = compact.short_id_key();
        let short_id_count = compact.short_ids.len();
        mempool.walk(source, &mut |candidate| {
            let wtxid = candidate.wtxid();
            if let Some(&slot) = slots.get(&key.short_id(&wtxid)) {
                self.take_match(slot, wtxid, source, || candidate.to_block_transaction());
            }
            if self.found_count == short_id_count {
                return WalkStep::Stop;
            }
            WalkStep::Continue
        });
    }

    /// A transaction of `source` matching `slot`'s short id: taken when the slot is free; a second,
    /// different one turns the slot into one to ask for.
    fn take_match(
        &mut self,
        slot: usize,
        wtxid: Wtxid,
        source: CandidateSource,
        transaction: impl FnOnce() -> BlockTransaction,
    ) {
        let (Some(slot_source), Some(available)) =
            (self.sources.get_mut(slot), self.available.get_mut(slot))
        else {
            return;
        };
        match *slot_source {
            SlotSource::None => {
                *available = Some(transaction());
                *slot_source = match source {
                    CandidateSource::Mempool => SlotSource::Mempool,
                    CandidateSource::ExtraPool => SlotSource::ExtraPool,
                };
                self.found_count = self.found_count.saturating_add(1);
                if source == CandidateSource::ExtraPool {
                    self.extra_count = self.extra_count.saturating_add(1);
                }
            }
            SlotSource::Mempool | SlotSource::ExtraPool => {
                let held_wtxid = available.as_ref().map(BlockTransaction::wtxid);
                let is_same_transaction =
                    source == CandidateSource::ExtraPool && held_wtxid == Some(wtxid);
                if is_same_transaction {
                    return;
                }
                if *slot_source == SlotSource::ExtraPool {
                    self.extra_count = self.extra_count.saturating_sub(1);
                }
                *available = None;
                *slot_source = SlotSource::Collided;
                self.found_count = self.found_count.saturating_sub(1);
            }
            SlotSource::Collided => {}
        }
    }
}

/// The checks of the compact block's size.
fn check_compact_block_size(compact: &HeaderAndShortIds) -> Result<(), ReconstructionError> {
    let count = compact.transaction_count();
    if compact.header.bits == 0 || count == 0 {
        return Err(ReconstructionError::Invalid(
            InvalidCompactBlock::NullHeaderOrEmpty,
        ));
    }
    if count > MAX_BLOCK_TRANSACTIONS {
        let fault = InvalidCompactBlock::TooManyTransactions { count };
        return Err(ReconstructionError::Invalid(fault));
    }
    Ok(())
}

#[cfg(test)]
#[path = "known_compact_blocks_tests.rs"]
mod known_compact_blocks_tests;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitcoin2050_consensus::Network;
    use bitcoin2050_primitives::{
        Block, ByteReader, Transaction, TransactionEncoding, compute_merkle_root,
    };

    use super::{
        CandidateSource, CompactBlockMempool, InvalidCompactBlock, MempoolCandidates,
        MempoolInPlace, PartialBlock, RebuildContext, ReconstructionError, ReconstructionFailure,
        WalkStep,
    };
    use crate::compact_block::{HeaderAndShortIds, PrefilledTransaction, ReceivedTransaction};
    use crate::compact_relay::compact_block_from;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::test_blocks::{genesis_header, spend_of_seed};
    use crate::test_mempool::{
        FEE_SATS, NOW_SECONDS, TEST_COIN_VALUE_SATS, TIP_HEIGHT, TestChain, accept,
        confirmed_outpoint, spending,
    };
    use crate::tx_relay::ExtraTransaction;

    /// A mempool holding the given transactions, in order.
    fn listed_mempool(transactions: &[Transaction]) -> MempoolCandidates {
        let shared = transactions
            .iter()
            .map(|transaction| Arc::new(ReceivedTransaction::from_transaction(transaction.clone())))
            .collect();
        MempoolCandidates::holding(shared)
    }

    /// `count` transactions, each spending one confirmed coin of `chain`, accepted into a mempool
    /// of the node's kind.
    fn mempool_holding_spends(chain: &TestChain, count: u8) -> (Mempool, Vec<Transaction>) {
        let mut mempool = Mempool::new(MempoolOptions::default());
        let mut spends = Vec::new();
        for index in 0..count {
            let spend = spending(
                &[confirmed_outpoint(index)],
                &[TEST_COIN_VALUE_SATS - FEE_SATS],
            );
            accept(&mut mempool, chain, &spend).unwrap();
            spends.push(spend);
        }
        (mempool, spends)
    }

    /// The compact form of a block holding a "coinbase" then `transactions`: only its short ids
    /// matter here, so its header is not made to commit to them.
    fn compact_block_holding(transactions: &[Transaction]) -> HeaderAndShortIds {
        let mut block_transactions = vec![spend_of_seed(0)];
        block_transactions.extend_from_slice(transactions);
        let block = Block {
            header: genesis_header(),
            transactions: block_transactions,
        };
        compact_block_from(&block, 7).unwrap()
    }

    /// How many candidates a walk of `source` handed before it stopped.
    struct CountedWalk<'inner> {
        inner: &'inner dyn CompactBlockMempool,
        handed_count: std::cell::Cell<usize>,
    }

    impl CompactBlockMempool for CountedWalk<'_> {
        fn walk(
            &self,
            source: CandidateSource,
            visit: &mut dyn FnMut(super::CandidateRef<'_>) -> WalkStep,
        ) {
            self.inner.walk(source, &mut |candidate| {
                self.handed_count.set(self.handed_count.get() + 1);
                visit(candidate)
            });
        }
    }

    /// A block whose header commits to its transactions: a "coinbase" and `count` others.
    fn block_of(count: u8) -> Block {
        let mut transactions = vec![spend_of_seed(0)];
        for seed in 1..=count {
            transactions.push(spend_of_seed(seed));
        }
        let txids: Vec<_> = transactions.iter().map(Transaction::txid).collect();
        let mut header = genesis_header();
        header.merkle_root = compute_merkle_root(&txids).root();
        Block {
            header,
            transactions,
        }
    }

    fn context() -> RebuildContext {
        RebuildContext {
            chain: Network::Regtest,
            height: 1,
        }
    }

    fn received(transactions: &[Transaction]) -> Vec<ReceivedTransaction> {
        transactions
            .iter()
            .map(|transaction| ReceivedTransaction::from_transaction(transaction.clone()))
            .collect()
    }

    #[test]
    fn passing_an_empty_mempool_asks_for_every_transaction_and_the_answer_rebuilds_the_block() {
        let block = block_of(3);
        let compact = compact_block_from(&block, 7).unwrap();

        let partial =
            PartialBlock::from_compact_block(&compact, &MempoolCandidates::empty()).unwrap();
        assert_eq!(partial.missing_indexes(), vec![1, 2, 3]);
        let missing = received(&block.transactions[1..]);
        let rebuilt = partial.fill(missing, context()).unwrap();

        assert_eq!(rebuilt, block.encode(TransactionEncoding::WithWitness));
    }

    #[test]
    fn passing_a_mempool_holding_every_transaction_needs_no_round_trip() {
        let block = block_of(3);
        let compact = compact_block_from(&block, 7).unwrap();
        let mempool = listed_mempool(&block.transactions[1..]);

        let partial = PartialBlock::from_compact_block(&compact, &mempool).unwrap();

        assert_eq!(partial.missing_indexes(), Vec::<u16>::new());
        assert_eq!(partial.found_count(), 3);
        let rebuilt = partial.fill(Vec::new(), context()).unwrap();
        assert_eq!(rebuilt, block.encode(TransactionEncoding::WithWitness));
    }

    #[test]
    fn breaking_too_few_or_too_many_transactions_received_is_the_peers_fault() {
        let block = block_of(3);
        let compact = compact_block_from(&block, 7).unwrap();
        let partial =
            PartialBlock::from_compact_block(&compact, &MempoolCandidates::empty()).unwrap();

        let too_few = partial
            .clone()
            .fill(received(&block.transactions[1..3]), context());
        assert_eq!(
            too_few,
            Err(ReconstructionError::Invalid(
                InvalidCompactBlock::TooFewMissingTransactions { received: 2 }
            ))
        );
        let mut too_many_list = received(&block.transactions[1..]);
        too_many_list.push(ReceivedTransaction::from_transaction(spend_of_seed(9)));
        let too_many = partial.fill(too_many_list, context());
        assert_eq!(
            too_many,
            Err(ReconstructionError::Invalid(
                InvalidCompactBlock::TooManyMissingTransactions {
                    received: 4,
                    missing: 3
                }
            ))
        );
    }

    #[test]
    fn breaking_a_prefilled_transaction_past_the_short_ids_is_the_peers_fault() {
        let block = block_of(2);
        let mut compact = compact_block_from(&block, 7).unwrap();
        compact.prefilled = vec![PrefilledTransaction {
            differential_index: 3,
            transaction: Arc::new(ReceivedTransaction::from_transaction(
                block.transactions[0].clone(),
            )),
        }];

        let refused =
            PartialBlock::from_compact_block(&compact, &MempoolCandidates::empty()).unwrap_err();

        assert_eq!(
            refused,
            ReconstructionError::Invalid(InvalidCompactBlock::PrefilledIndexOutOfRange {
                position: 0
            })
        );
    }

    /// A wrong transaction received (not the block's) makes a copy that does not match its header:
    /// a collision of short identifiers does as much, so the peer is not blamed and the whole block
    /// is asked for.
    #[test]
    fn breaking_a_copy_that_does_not_match_its_header_fails_without_blame() {
        let block = block_of(2);
        let compact = compact_block_from(&block, 7).unwrap();
        let partial =
            PartialBlock::from_compact_block(&compact, &MempoolCandidates::empty()).unwrap();

        let wrong = received(&[spend_of_seed(1), spend_of_seed(77)]);
        let failed = partial.fill(wrong, context()).unwrap_err();

        assert!(matches!(
            failed,
            ReconstructionError::Failed(ReconstructionFailure::Mutated(_))
        ));
    }

    /// Transactions of the mempool that the block does not hold change nothing.
    #[test]
    fn neutral_unrelated_mempool_transactions_are_not_taken() {
        let block = block_of(2);
        let compact = compact_block_from(&block, 7).unwrap();
        let unrelated = [spend_of_seed(40), spend_of_seed(41)];
        let mempool = listed_mempool(&unrelated);

        let partial = PartialBlock::from_compact_block(&compact, &mempool).unwrap();

        assert_eq!(partial.missing_indexes(), vec![1, 2]);
        assert_eq!(partial.found_count(), 0);
    }

    /// The compact form decoded from its own bytes rebuilds the block it came from.
    #[test]
    fn inverse_encoding_then_rebuilding_gives_the_block_back() {
        let block = block_of(5);
        let compact = compact_block_from(&block, 99).unwrap();
        let decoded = HeaderAndShortIds::decode(&mut ByteReader::new(&compact.encode())).unwrap();
        let mempool = listed_mempool(&block.transactions[2..4]);

        let partial = PartialBlock::from_compact_block(&decoded, &mempool).unwrap();
        assert_eq!(partial.missing_indexes(), vec![1, 4, 5]);
        let missing = received(&[
            block.transactions[1].clone(),
            block.transactions[4].clone(),
            block.transactions[5].clone(),
        ]);

        let rebuilt = partial.fill(missing, context()).unwrap();
        assert_eq!(rebuilt, block.encode(TransactionEncoding::WithWitness));
    }

    /// Two equal short ids cannot be told apart
    #[test]
    fn derived_two_equal_short_ids_are_a_collision() {
        let block = block_of(2);
        let mut compact = compact_block_from(&block, 7).unwrap();
        let first = compact.short_ids[0];
        compact.short_ids[1] = first;

        let failed =
            PartialBlock::from_compact_block(&compact, &MempoolCandidates::empty()).unwrap_err();

        assert_eq!(
            failed,
            ReconstructionError::Failed(ReconstructionFailure::ShortIdCollision)
        );
        compact.short_ids.clear();
        compact.prefilled.clear();
        assert_eq!(
            PartialBlock::from_compact_block(&compact, &MempoolCandidates::empty()).unwrap_err(),
            ReconstructionError::Invalid(InvalidCompactBlock::NullHeaderOrEmpty)
        );
    }

    /// Nothing says which of the two is the block's: neither is taken.
    #[test]
    fn breaking_two_mempool_entries_for_one_short_id_are_asked_for() {
        let block = block_of(2);
        let compact = compact_block_from(&block, 7).unwrap();
        let candidate = block.transactions[1].clone();
        let mempool = listed_mempool(&[candidate.clone(), candidate]);

        let partial = PartialBlock::from_compact_block(&compact, &mempool).unwrap();

        assert_eq!(partial.found_count(), 0);
        assert_eq!(partial.missing_indexes(), vec![1, 2]);
    }
    /// The block's transactions found where the mempool holds them, taken without a round trip.
    #[test]
    fn passing_a_compact_block_finds_its_transactions_in_the_mempool_in_place() {
        let chain = TestChain::with_coins(3);
        let (mempool, spends) = mempool_holding_spends(&chain, 3);
        let compact = compact_block_holding(&spends);

        let partial =
            PartialBlock::from_compact_block(&compact, &MempoolInPlace::new(&mempool)).unwrap();

        assert_eq!(partial.found_count(), 3);
        assert_eq!(partial.missing_indexes(), Vec::<u16>::new());
    }

    /// A transaction the mempool lacks is the one asked for, at its index in the block.
    #[test]
    fn breaking_a_transaction_the_mempool_lacks_is_asked_for_by_its_index() {
        let chain = TestChain::with_coins(3);
        let (mempool, mut spends) = mempool_holding_spends(&chain, 2);
        spends.insert(
            1,
            spending(&[confirmed_outpoint(2)], &[TEST_COIN_VALUE_SATS - FEE_SATS]),
        );
        let compact = compact_block_holding(&spends);

        let partial =
            PartialBlock::from_compact_block(&compact, &MempoolInPlace::new(&mempool)).unwrap();

        assert_eq!(partial.found_count(), 2);
        assert_eq!(partial.missing_indexes(), vec![2]);
    }

    /// Walking the mempool in place finds what a list of the same transactions finds, and the
    /// mempool's other transactions change nothing.
    #[test]
    fn neutral_the_in_place_walk_finds_what_a_list_of_the_same_transactions_finds() {
        let chain = TestChain::with_coins(6);
        let (mempool, spends) = mempool_holding_spends(&chain, 6);
        let compact = compact_block_holding(&spends[1..4]);

        let in_place =
            PartialBlock::from_compact_block(&compact, &MempoolInPlace::new(&mempool)).unwrap();
        let listed = PartialBlock::from_compact_block(&compact, &listed_mempool(&spends)).unwrap();

        assert_eq!(in_place.found_count(), listed.found_count());
        assert_eq!(in_place.missing_indexes(), listed.missing_indexes());
        assert_eq!(in_place.found_count(), 3);
    }

    /// A transaction found while the mempool holds it is asked for once it left.
    #[test]
    fn inverse_a_transaction_that_left_the_mempool_is_asked_for_again() {
        let chain = TestChain::with_coins(2);
        let (mut mempool, spends) = mempool_holding_spends(&chain, 2);
        let compact = compact_block_holding(&spends);
        let before =
            PartialBlock::from_compact_block(&compact, &MempoolInPlace::new(&mempool)).unwrap();
        assert_eq!(before.missing_indexes(), Vec::<u16>::new());

        let leaving = &spends[0];
        let confirmed = [(leaving, leaving.txid())];
        mempool
            .remove_for_block(confirmed, TIP_HEIGHT + 1, NOW_SECONDS)
            .unwrap();
        let after =
            PartialBlock::from_compact_block(&compact, &MempoolInPlace::new(&mempool)).unwrap();

        assert_eq!(after.missing_indexes(), vec![1]);
        assert_eq!(after.found_count(), 1);
    }

    /// Nothing of the mempool is copied.
    #[test]
    fn derived_the_in_place_walk_shares_only_the_transactions_it_takes() {
        let chain = TestChain::with_coins(4);
        let (mempool, spends) = mempool_holding_spends(&chain, 4);
        let mempool_holders = Arc::strong_count(mempool.entry(&spends[0].txid()).unwrap());
        let mut holder_counts_during_walk = Vec::new();
        MempoolInPlace::new(&mempool).walk(CandidateSource::Mempool, &mut |candidate| {
            if let super::CandidateRef::Mempool { entry, .. } = candidate {
                holder_counts_during_walk.push(Arc::strong_count(entry));
            }
            WalkStep::Continue
        });
        assert_eq!(holder_counts_during_walk, vec![mempool_holders; 4]);

        let taken = &spends[..2];
        let partial = PartialBlock::from_compact_block(
            &compact_block_holding(taken),
            &MempoolInPlace::new(&mempool),
        )
        .unwrap();

        for spend in &spends {
            let entry = mempool.entry(&spend.txid()).unwrap();
            let expected_holders = if taken.contains(spend) {
                mempool_holders + 1
            } else {
                mempool_holders
            };
            assert_eq!(Arc::strong_count(entry), expected_holders);
        }
        assert_eq!(partial.found_count(), 2);
    }

    /// The walk stops at the last transaction found: the rest of a large mempool is not looked at.
    #[test]
    fn derived_the_walk_stops_once_every_short_id_is_found() {
        let chain = TestChain::with_coins(40);
        let (mempool, spends) = mempool_holding_spends(&chain, 40);
        let walk_order: Vec<_> = mempool
            .randomized_entries()
            .iter()
            .map(|(_, entry)| entry.txid)
            .collect();
        let first_in_walk = spends
            .iter()
            .find(|spend| spend.txid() == walk_order[0])
            .unwrap();
        let in_place = MempoolInPlace::new(&mempool);
        let counted = CountedWalk {
            inner: &in_place,
            handed_count: std::cell::Cell::new(0),
        };

        let compact = compact_block_holding(std::slice::from_ref(first_in_walk));
        let partial = PartialBlock::from_compact_block(&compact, &counted).unwrap();

        assert_eq!(partial.found_count(), 1);
        assert_eq!(counted.handed_count.get(), 1);
    }
    /// `transaction` refused by the relay and kept for compact blocks, as it keeps it.
    fn kept_refusal(transaction: &Transaction) -> ExtraTransaction {
        let identifiers = transaction.identifiers();
        ExtraTransaction::Refused(crate::tx_relay::download::ReceivedTransaction {
            transaction: Arc::new(transaction.clone()),
            raw_bytes: Arc::new(transaction.encode(TransactionEncoding::WithWitness)),
            txid: identifiers.txid,
            wtxid: identifiers.wtxid,
        })
    }

    /// A transaction only the relay's extra pool holds fills its slot, and the block rebuilt with
    /// it is the block.
    #[test]
    fn passing_a_transaction_only_the_extra_pool_holds_fills_its_slot() {
        let block = block_of(3);
        let compact = compact_block_from(&block, 7).unwrap();
        let mempool = Mempool::new(MempoolOptions::default());
        let extra = std::collections::VecDeque::from([kept_refusal(&block.transactions[2])]);
        let candidates = MempoolInPlace::new(&mempool).with_extra_pool(&extra);

        let partial = PartialBlock::from_compact_block(&compact, &candidates).unwrap();

        assert_eq!(partial.missing_indexes(), vec![1, 3]);
        assert_eq!(partial.extra_count(), 1);
        let missing = received(&[block.transactions[1].clone(), block.transactions[3].clone()]);
        let rebuilt = partial.fill(missing, context()).unwrap();
        assert_eq!(rebuilt, block.encode(TransactionEncoding::WithWitness));
    }

    /// The same transaction found in the mempool and again among the extra ones is taken once, from
    /// the mempool: the same wtxid is no collision.
    #[test]
    fn neutral_a_transaction_both_in_the_mempool_and_kept_is_no_collision() {
        let chain = TestChain::with_coins(2);
        let (mempool, spends) = mempool_holding_spends(&chain, 2);
        let entry = Arc::clone(mempool.entry(&spends[0].txid()).unwrap());
        let extra = std::collections::VecDeque::from([ExtraTransaction::Replaced(entry)]);
        let compact = compact_block_holding(&spends);
        let candidates = MempoolInPlace::new(&mempool).with_extra_pool(&extra);

        let partial = PartialBlock::from_compact_block(&compact, &candidates).unwrap();

        assert_eq!(partial.found_count(), 2);
        assert_eq!(partial.extra_count(), 0);
        assert_eq!(partial.missing_indexes(), Vec::<u16>::new());
    }

    /// The checked fill hands over the block with the bytes the plain fill gives and their owned
    /// decoding, identifiers included: what the follower takes without decoding the block again.
    #[test]
    fn derived_the_checked_fill_keeps_the_bytes_and_their_owned_decoding() {
        let block = block_of(3);
        let compact = compact_block_from(&block, 7).unwrap();
        let mempool = listed_mempool(&block.transactions[1..]);
        let partial = PartialBlock::from_compact_block(&compact, &mempool).unwrap();
        let plain = partial.clone().fill(Vec::new(), context()).unwrap();

        let checked = partial.fill_checked(Vec::new(), context()).unwrap();

        assert_eq!(checked.bytes, plain);
        let owned = Block::decode_exact_with_identifiers(&checked.bytes).unwrap();
        assert_eq!(*checked.decoded, owned);
    }
}
