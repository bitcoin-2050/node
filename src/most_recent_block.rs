//! The most recent block kept in memory.

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{
    BlockHash, ByteCounter, IdentifiedBlock, TransactionEncoding, TransactionIdentifiers, Txid,
    Wtxid, write_compact_size,
};

use crate::compact_block::{
    BlockTransactionsRequest, HeaderAndShortIds, encode_block_transactions,
};

/// How long a request for the block being connected waits for its connection at most.
pub const PENDING_CONNECTION_WAIT: Duration = Duration::from_secs(30);

/// Why a block cannot be kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheRefusal {
    /// The bytes are not the encoding of the decoded block: their transactions do not end where the
    /// bytes do. A fault of the caller.
    LayoutMismatch {
        /// Where the decoded transactions end.
        transactions_end_bytes: usize,
        /// The bytes' length.
        block_size_bytes: usize,
    },
    /// The compact form is another block's. A fault of the caller.
    CompactOfAnotherBlock {
        /// The block kept.
        block_hash: BlockHash,
        /// The block of the compact form.
        compact_hash: BlockHash,
    },
}

impl fmt::Display for CacheRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CacheRefusal::LayoutMismatch {
                transactions_end_bytes,
                block_size_bytes,
            } => {
                write!(
                    formatter,
                    "its transactions end at byte {transactions_end_bytes} of {block_size_bytes}"
                )
            }
            CacheRefusal::CompactOfAnotherBlock {
                block_hash,
                compact_hash,
            } => {
                write!(
                    formatter,
                    "the compact form is of block {compact_hash}, the block kept is {block_hash}"
                )
            }
        }
    }
}

impl std::error::Error for CacheRefusal {}

/// A `getblocktxn` that names a transaction past the block's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionIndexOutOfRange {
    /// The index asked for.
    pub index: u16,
    /// The block's transactions.
    pub transaction_count: usize,
}

/// Where each transaction of a block is, by either of its identifiers.
#[derive(Debug)]
struct TransactionPositions {
    by_txid: HashMap<Txid, usize>,
    by_witness_id: HashMap<Wtxid, usize>,
}

impl TransactionPositions {
    fn of_each(identifiers: &[TransactionIdentifiers]) -> TransactionPositions {
        let mut by_txid = HashMap::with_capacity(identifiers.len());
        let mut by_witness_id = HashMap::with_capacity(identifiers.len());
        for (position, transaction) in identifiers.iter().enumerate() {
            by_txid.entry(transaction.txid).or_insert(position);
            by_witness_id.entry(transaction.wtxid).or_insert(position);
        }
        TransactionPositions {
            by_txid,
            by_witness_id,
        }
    }
}

/// The positions of a block's transactions, made when a peer first asks for one of them: the block is kept before its
/// validation, which would wait for them. They say nothing that the block does not: two blocks are compared without them.
#[derive(Debug, Default)]
struct PositionsOnDemand(OnceLock<TransactionPositions>);

impl PositionsOnDemand {
    fn made_from(&self, identifiers: &[TransactionIdentifiers]) -> &TransactionPositions {
        self.0
            .get_or_init(|| TransactionPositions::of_each(identifiers))
    }
}

impl Clone for PositionsOnDemand {
    fn clone(&self) -> PositionsOnDemand {
        PositionsOnDemand::default()
    }
}

impl PartialEq for PositionsOnDemand {
    fn eq(&self, _other: &PositionsOnDemand) -> bool {
        true
    }
}

impl Eq for PositionsOnDemand {}

/// The most recent block, as kept (module documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MostRecentBlock {
    block_hash: BlockHash,
    block_bytes: Vec<u8>,
    transaction_ranges: Vec<Range<usize>>,
    identifiers: Vec<TransactionIdentifiers>,
    positions: PositionsOnDemand,
    compact: HeaderAndShortIds,
    compact_payload: Vec<u8>,
}

impl MostRecentBlock {
    /// Keeps the block `decoded`, whose network encoding is `block_bytes`, with its compact form
    /// `compact`.
    ///
    /// # Errors
    ///
    /// [`CacheRefusal`]: bytes that are not the block's encoding, or a compact form of another
    /// block.
    pub fn new(
        block_bytes: Vec<u8>,
        decoded: &IdentifiedBlock,
        compact: HeaderAndShortIds,
    ) -> Result<MostRecentBlock, CacheRefusal> {
        let block_hash = decoded.block().header.block_hash();
        let compact_hash = compact.header.block_hash();
        if compact_hash != block_hash {
            return Err(CacheRefusal::CompactOfAnotherBlock {
                block_hash,
                compact_hash,
            });
        }
        let transaction_ranges = transaction_ranges_of(decoded, block_bytes.len())?;
        let compact_payload = compact.encode();
        Ok(MostRecentBlock {
            block_hash,
            block_bytes,
            transaction_ranges,
            identifiers: decoded.identifiers().to_vec(),
            positions: PositionsOnDemand::default(),
            compact,
            compact_payload,
        })
    }

    /// The block's hash.
    #[must_use]
    pub fn block_hash(&self) -> BlockHash {
        self.block_hash
    }

    /// The block's bytes, with witnesses, as a peer sends them.
    #[must_use]
    pub fn block_bytes(&self) -> &[u8] {
        &self.block_bytes
    }

    /// Its compact form, under the nonce it was first pushed with.
    #[must_use]
    pub fn compact(&self) -> &HeaderAndShortIds {
        &self.compact
    }

    /// The `cmpctblock` payload of its compact form.
    #[must_use]
    pub fn compact_payload(&self) -> &[u8] {
        &self.compact_payload
    }

    /// How many transactions the block holds.
    #[must_use]
    pub fn transaction_count(&self) -> usize {
        self.transaction_ranges.len()
    }

    /// The bytes of the transaction at `position`, with its witness.
    #[must_use]
    pub fn transaction_bytes(&self, position: usize) -> Option<&[u8]> {
        let range = self.transaction_ranges.get(position)?;
        self.block_bytes.get(range.clone())
    }

    fn positions(&self) -> &TransactionPositions {
        self.positions.made_from(&self.identifiers)
    }

    /// The bytes of the block's transaction `txid`, with its witness.
    #[must_use]
    pub fn transaction_by_txid(&self, txid: &Txid) -> Option<&[u8]> {
        let position = *self.positions().by_txid.get(txid)?;
        self.transaction_bytes(position)
    }

    /// The bytes of the block's transaction `wtxid`, with its witness.
    #[must_use]
    pub fn transaction_by_wtxid(&self, wtxid: &Wtxid) -> Option<&[u8]> {
        let position = *self.positions().by_witness_id.get(wtxid)?;
        self.transaction_bytes(position)
    }

    /// The `blocktxn` payload answering `request`, the transactions in the order asked; the request
    /// is this block's.
    ///
    /// # Errors
    ///
    /// [`TransactionIndexOutOfRange`] for an index past the block's transactions.
    pub fn block_transactions_payload(
        &self,
        request: &BlockTransactionsRequest,
    ) -> Result<Vec<u8>, TransactionIndexOutOfRange> {
        let mut raw_transactions = Vec::with_capacity(request.indexes.len());
        for index in &request.indexes {
            let out_of_range = TransactionIndexOutOfRange {
                index: *index,
                transaction_count: self.transaction_count(),
            };
            let raw_transaction = self
                .transaction_bytes(usize::from(*index))
                .ok_or(out_of_range)?;
            raw_transactions.push(raw_transaction);
        }
        Ok(encode_block_transactions(
            &self.block_hash,
            &raw_transactions,
        ))
    }
}

/// Where each transaction of `decoded` lies in its encoding of `block_size_bytes`: after the header
/// and the transaction count, one after the other, each as long as its encoding with witness.
fn transaction_ranges_of(
    decoded: &IdentifiedBlock,
    block_size_bytes: usize,
) -> Result<Vec<Range<usize>>, CacheRefusal> {
    let transactions = &decoded.block().transactions;
    let mut count_counter = ByteCounter::default();
    let transaction_count = u64::try_from(transactions.len()).unwrap_or(u64::MAX);
    write_compact_size(&mut count_counter, transaction_count);
    let mut start = BLOCK_HEADER_SIZE_BYTES.saturating_add(count_counter.counted_bytes());
    let mut ranges = Vec::with_capacity(transactions.len());
    for transaction in transactions {
        let size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
        let end = start.saturating_add(size_bytes);
        ranges.push(start..end);
        start = end;
    }
    if start != block_size_bytes {
        return Err(CacheRefusal::LayoutMismatch {
            transactions_end_bytes: start,
            block_size_bytes,
        });
    }
    Ok(ranges)
}

/// Where a request for the block being connected stands after waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingWait {
    /// The block asked for is not the one being connected: nothing was awaited.
    NotPending,
    /// Its connection ended (connected, refused, or left off the best chain).
    Settled,
    /// The bound passed first.
    TimedOut,
}

/// Where a block kept comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockOrigin {
    FoundHere,
    /// From a peer, or given whole: a rule that needs the coins may still refuse it.
    Elsewhere,
}

/// What the cache's lock holds.
#[derive(Debug, Default)]
struct CacheSlot {
    block: Option<Arc<MostRecentBlock>>,
    /// Whether the block kept is still being connected.
    is_pending_connection: bool,
    /// Whether it was found here, on a template that passed every rule.
    is_found_here: bool,
    /// The last block given here that the follower took: what it says of the blocks it connected is of none after it.
    last_taken: Option<BlockHash>,
    /// The block announced that is about to be kept: whoever asks for it waits.
    expected: Option<BlockHash>,
}

impl CacheSlot {
    fn is_expected(&self, block_hash: &BlockHash) -> bool {
        self.expected == Some(*block_hash)
    }

    /// Whether the block kept was announced here, and the follower has still to take it.
    fn is_ahead_of_the_follower(&self) -> bool {
        let kept = self.block.as_ref().map(|kept| kept.block_hash);
        self.is_found_here && kept != self.last_taken
    }

    fn is_pending_for(&self, block_hash: &BlockHash) -> bool {
        if self.is_expected(block_hash) {
            return true;
        }
        let is_this_block = self
            .block
            .as_ref()
            .is_some_and(|kept| kept.block_hash == *block_hash);
        is_this_block && self.is_pending_connection
    }
}

/// What the coordinator and the peers' threads share.
#[derive(Debug, Default)]
struct SharedCache {
    slot: Mutex<CacheSlot>,
    connection_settled: Condvar,
}

/// The most recent block, shared between the coordinator, which replaces it, and the readers that
/// serve from it: the peers' threads and the transaction relay.
#[derive(Debug, Clone, Default)]
pub struct MostRecentBlockCache {
    shared: Arc<SharedCache>,
}

impl MostRecentBlockCache {
    /// No block kept yet.
    #[must_use]
    pub fn new() -> MostRecentBlockCache {
        MostRecentBlockCache::default()
    }

    /// `block_hash` is announced to the peers before the block is put together: until [`Self::replace`] keeps it, or
    /// [`Self::give_up`] says that it will not come, a request for it waits instead of finding nothing. The thread that keeps
    /// it may first finish with another block: that changes nothing for this one.
    pub fn expect(&self, block_hash: BlockHash) {
        self.lock().expected = Some(block_hash);
    }

    /// Replaces the block kept with `block`, which is now being connected.
    pub fn replace(&self, block: MostRecentBlock) {
        self.keep(block, BlockOrigin::Elsewhere);
    }

    /// [`Self::replace`], for a block found here and announced before the follower has it: what the node had not checked yet of
    /// it was, and it is given to the peers without waiting for its connection, which the follower has still to begin
    /// ([`Self::note_taken`]).
    pub fn replace_with_found_here(&self, block: MostRecentBlock) {
        self.keep(block, BlockOrigin::FoundHere);
    }

    /// The follower has `block_hash`, given here: it says when its connection is over, be it kept already or not.
    pub fn note_taken(&self, block_hash: BlockHash) {
        self.lock().last_taken = Some(block_hash);
    }

    fn keep(&self, block: MostRecentBlock, origin: BlockOrigin) {
        let block_hash = block.block_hash;
        let mut slot = self.lock();
        slot.block = Some(Arc::new(block));
        slot.is_pending_connection = true;
        slot.is_found_here = origin == BlockOrigin::FoundHere;
        if slot.is_expected(&block_hash) {
            slot.expected = None;
        }
        drop(slot);
        self.shared.connection_settled.notify_all();
    }

    /// The connection of the block kept is over, whatever came of it: the requests that waited for
    /// it are answered. One that the follower has still to take is not concerned: it connected those before.
    pub fn settle(&self) {
        let mut slot = self.lock();
        if !slot.is_pending_connection || slot.is_ahead_of_the_follower() {
            return;
        }
        slot.is_pending_connection = false;
        drop(slot);
        self.shared.connection_settled.notify_all();
    }

    /// `block_hash`, announced, cannot be kept: the requests that wait for it find nothing.
    pub fn give_up(&self, block_hash: &BlockHash) {
        let mut slot = self.lock();
        if !slot.is_expected(block_hash) {
            return;
        }
        slot.expected = None;
        drop(slot);
        self.shared.connection_settled.notify_all();
    }

    /// The block kept, if any.
    #[must_use]
    pub fn current(&self) -> Option<Arc<MostRecentBlock>> {
        self.lock().block.clone()
    }

    /// The block kept, if it is `block_hash`; one just announced is waited for, at most `timeout`, until it is kept.
    #[must_use]
    pub fn get_once_kept(
        &self,
        block_hash: &BlockHash,
        timeout: Duration,
    ) -> Option<Arc<MostRecentBlock>> {
        self.wait_while_expected(block_hash, timeout);
        self.get(block_hash)
    }

    /// The block kept, if it is `block_hash`, was found here and is still being connected; one just announced is waited for, at
    /// most `timeout`, until it is kept. Once its connection is over, whether it is given depends on the chain, as for any other.
    #[must_use]
    pub fn get_found_here(
        &self,
        block_hash: &BlockHash,
        timeout: Duration,
    ) -> Option<Arc<MostRecentBlock>> {
        self.wait_while_expected(block_hash, timeout);
        let slot = self.lock();
        if !slot.is_found_here || !slot.is_pending_connection {
            return None;
        }
        let kept = slot.block.as_ref()?;
        (kept.block_hash == *block_hash).then(|| Arc::clone(kept))
    }

    /// Waits, at most `timeout`, until `block_hash` is kept if it was just announced.
    fn wait_while_expected(&self, block_hash: &BlockHash, timeout: Duration) {
        let slot = self.lock();
        if !slot.is_expected(block_hash) {
            return;
        }
        let is_still_expected = |waited: &mut CacheSlot| waited.is_expected(block_hash);
        // Whatever the wait came to, the caller then looks at what is kept.
        let _waited =
            self.shared
                .connection_settled
                .wait_timeout_while(slot, timeout, is_still_expected);
    }

    /// The block kept, if it is `block_hash`.
    #[must_use]
    pub fn get(&self, block_hash: &BlockHash) -> Option<Arc<MostRecentBlock>> {
        let kept = self.current()?;
        if kept.block_hash != *block_hash {
            return None;
        }
        Some(kept)
    }

    /// Whether `block_hash` is the block kept and still being connected.
    #[must_use]
    pub fn is_pending(&self, block_hash: &BlockHash) -> bool {
        self.lock().is_pending_for(block_hash)
    }

    /// Waits, at most `timeout`, for the end of the connection of `block_hash` when it is the block
    /// kept and still being connected (module documentation).
    #[must_use]
    pub fn wait_while_pending(&self, block_hash: &BlockHash, timeout: Duration) -> PendingWait {
        let slot = self.lock();
        if !slot.is_pending_for(block_hash) {
            return PendingWait::NotPending;
        }
        let waited = self
            .shared
            .connection_settled
            .wait_timeout_while(slot, timeout, |slot| slot.is_pending_for(block_hash));
        let timed_out = match waited {
            Ok((_slot, result)) => result.timed_out(),
            Err(poisoned) => poisoned.into_inner().1.timed_out(),
        };
        if timed_out {
            return PendingWait::TimedOut;
        }
        PendingWait::Settled
    }

    fn lock(&self) -> MutexGuard<'_, CacheSlot> {
        // A lock poisoned by a thread that panicked holding it: the slot is whole, since every
        // change to it is a single assignment.
        match self.shared.slot.lock() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Duration;

    use bitcoin2050_primitives::{Block, IdentifiedBlock, TransactionEncoding};

    use super::{
        CacheRefusal, MostRecentBlock, MostRecentBlockCache, PendingWait,
        TransactionIndexOutOfRange,
    };
    use crate::clock::Instant;
    use crate::compact_block::{BlockTransactions, BlockTransactionsRequest};
    use crate::compact_relay::compact_block_from;
    use crate::test_blocks::{genesis_header, spend_of_seed};

    /// A block of `count` transactions, its bytes and its decoding; blocks of different counts have
    /// different headers, hence different hashes.
    fn block_of(count: u8) -> (Block, Vec<u8>, IdentifiedBlock) {
        let mut transactions = Vec::new();
        for seed in 1..=count {
            transactions.push(spend_of_seed(seed));
        }
        let mut header = genesis_header();
        header.nonce = u32::from(count);
        let block = Block {
            header,
            transactions,
        };
        let bytes = block.encode(TransactionEncoding::WithWitness);
        let decoded = Block::decode_exact_with_identifiers(&bytes).unwrap();
        (block, bytes, decoded)
    }

    fn kept(count: u8) -> (Block, MostRecentBlock) {
        let (block, bytes, decoded) = block_of(count);
        let compact = compact_block_from(&block, 7).unwrap();
        let recent = MostRecentBlock::new(bytes, &decoded, compact).unwrap();
        (block, recent)
    }

    /// The transactions asked for come from the block's own bytes, in the order asked, in the
    /// `blocktxn` a peer decodes.
    #[test]
    fn passing_block_transactions_are_served_from_the_blocks_bytes() {
        let (block, recent) = kept(4);
        let request = BlockTransactionsRequest {
            block_hash: recent.block_hash(),
            indexes: vec![1, 3],
        };

        let payload = recent.block_transactions_payload(&request).unwrap();
        let answer =
            BlockTransactions::decode(&mut bitcoin2050_primitives::ByteReader::new(&payload))
                .unwrap();

        assert_eq!(answer.block_hash, block.header.block_hash());
        assert_eq!(answer.transactions.len(), 2);
        assert_eq!(answer.transactions[0].transaction, block.transactions[1]);
        assert_eq!(answer.transactions[1].transaction, block.transactions[3]);
    }

    /// An index past the block's transactions is the misbehaviour, with the index.
    #[test]
    fn breaking_an_index_past_the_transactions_is_refused_with_it() {
        let (_, recent) = kept(2);
        let request = BlockTransactionsRequest {
            block_hash: recent.block_hash(),
            indexes: vec![0, 2],
        };

        assert_eq!(
            recent.block_transactions_payload(&request),
            Err(TransactionIndexOutOfRange {
                index: 2,
                transaction_count: 2
            })
        );
    }

    /// Bytes that are not the block's, or a compact form of another block, are refused: nothing
    /// wrong is ever served.
    #[test]
    fn breaking_bytes_or_a_compact_form_of_another_block_are_refused() {
        let (block, mut bytes, decoded) = block_of(3);
        let compact = compact_block_from(&block, 7).unwrap();
        bytes.push(0);
        let longer = bytes.len();

        let refused = MostRecentBlock::new(bytes.clone(), &decoded, compact.clone());

        assert_eq!(
            refused,
            Err(CacheRefusal::LayoutMismatch {
                transactions_end_bytes: longer - 1,
                block_size_bytes: longer
            })
        );
        let mut other = compact;
        other.header.nonce ^= 1;
        let other_hash = other.header.block_hash();
        bytes.pop();
        assert_eq!(
            MostRecentBlock::new(bytes, &decoded, other),
            Err(CacheRefusal::CompactOfAnotherBlock {
                block_hash: block.header.block_hash(),
                compact_hash: other_hash
            })
        );
    }

    /// A block not kept is not served, and replacing the block forgets the one before.
    #[test]
    fn neutral_another_block_is_never_served_from_the_cache() {
        let cache = MostRecentBlockCache::new();
        let (first_block, first) = kept(2);
        let (_, second) = kept(3);
        let first_hash = first_block.header.block_hash();
        cache.replace(first);
        assert!(cache.get(&first_hash).is_some());

        cache.replace(second);

        assert!(cache.get(&first_hash).is_none());
        assert_eq!(cache.current().unwrap().transaction_count(), 3);
    }

    /// A request for the block being connected waits until its connection ends, and is answered at
    /// once after, long before its bound; a request for another block never waits.
    #[test]
    fn inverse_a_request_waits_for_the_connection_and_not_after_it() {
        let cache = MostRecentBlockCache::new();
        let (block, recent) = kept(2);
        let block_hash = block.header.block_hash();
        cache.replace(recent);
        let coordinator = cache.clone();
        let settler = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            coordinator.settle();
        });

        let started = Instant::now();
        let waited = cache.wait_while_pending(&block_hash, Duration::from_secs(30));
        settler.join().unwrap();

        assert_eq!(waited, PendingWait::Settled);
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(!cache.is_pending(&block_hash));
        let again = cache.wait_while_pending(&block_hash, Duration::from_secs(30));
        assert_eq!(again, PendingWait::NotPending);
    }

    /// A connection that never ends holds a request no longer than its bound.
    #[test]
    fn breaking_a_connection_that_never_ends_releases_the_request_at_its_bound() {
        let cache = MostRecentBlockCache::new();
        let (block, recent) = kept(2);
        cache.replace(recent);
        let started = Instant::now();

        let waited =
            cache.wait_while_pending(&block.header.block_hash(), Duration::from_millis(20));

        assert_eq!(waited, PendingWait::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(20));
    }

    /// A block is kept before its validation, for peers that mostly ask for its transactions by their places.
    #[test]
    fn neutral_a_block_kept_makes_no_table_before_a_transaction_is_asked_for_by_name() {
        let (block, recent) = kept(3);
        let request = BlockTransactionsRequest {
            block_hash: recent.block_hash(),
            indexes: vec![0, 2],
        };

        recent.block_transactions_payload(&request).unwrap();
        assert!(recent.positions.0.get().is_none());

        let txid = block.transactions[1].txid();
        assert!(recent.transaction_by_txid(&txid).is_some());
        assert!(recent.positions.0.get().is_some());
    }

    /// Every transaction is found by its txid and its wtxid, its bytes those of its encoding with
    /// witness; the compact payload is the compact form's encoding.
    #[test]
    fn derived_each_transaction_is_found_by_both_ids_with_its_encoding() {
        let (block, recent) = kept(3);

        for transaction in &block.transactions {
            let identifiers = transaction.identifiers();
            let encoding = transaction.encode(TransactionEncoding::WithWitness);
            assert_eq!(
                recent.transaction_by_txid(&identifiers.txid),
                Some(encoding.as_slice())
            );
            assert_eq!(
                recent.transaction_by_wtxid(&identifiers.wtxid),
                Some(encoding.as_slice())
            );
        }
        assert_eq!(
            recent.compact_payload(),
            recent.compact().encode().as_slice()
        );
        assert_eq!(recent.transaction_bytes(3), None);
    }

    /// The block is announced, and not put together yet: a peer that asks for its transactions meanwhile gets them.
    #[test]
    fn passing_a_block_expected_is_given_to_whoever_asked_before_it_was_kept() {
        let cache = MostRecentBlockCache::new();
        let (block, recent) = kept(3);
        let block_hash = block.block_hash();
        cache.expect(block_hash);
        let asking = {
            let cache = cache.clone();
            thread::spawn(move || cache.get_once_kept(&block_hash, Duration::from_mins(1)))
        };
        thread::sleep(Duration::from_millis(20));
        let has_answered_before = asking.is_finished();
        let kept_at = Instant::now();

        cache.replace(recent.clone());

        assert!(!has_answered_before);
        assert_eq!(asking.join().unwrap().as_deref(), Some(&recent));
        assert!(kept_at.elapsed() < Duration::from_secs(30));
    }

    /// The thread that puts a block found here together was finishing with others when it was announced: the peers that ask for
    /// it meanwhile still get it. Told of a block that never comes, they would drop it for another one.
    #[test]
    fn breaking_the_end_of_another_block_does_not_forget_the_one_expected() {
        let cache = MostRecentBlockCache::new();
        let (_, before) = kept(1);
        let (_, of_another) = kept(2);
        let (block, recent) = kept(3);
        let block_hash = block.block_hash();
        cache.replace(before);
        cache.expect(block_hash);

        cache.settle();
        assert!(cache.is_pending(&block_hash));
        cache.replace(of_another);
        cache.settle();
        assert!(cache.is_pending(&block_hash));

        cache.replace_with_found_here(recent.clone());
        let given = cache.get_found_here(&block_hash, Duration::ZERO);
        assert_eq!(given.as_deref(), Some(&recent));
    }

    /// Asked for as soon as it is announced, a block found here is given as soon as it is put together.
    #[test]
    fn passing_a_block_found_here_is_given_before_its_connection_is_over() {
        let cache = MostRecentBlockCache::new();
        let (block, recent) = kept(3);
        let block_hash = block.block_hash();
        cache.expect(block_hash);
        let asking = {
            let cache = cache.clone();
            thread::spawn(move || cache.get_found_here(&block_hash, Duration::from_mins(1)))
        };

        cache.replace_with_found_here(recent.clone());

        assert_eq!(asking.join().unwrap().as_deref(), Some(&recent));
        assert!(cache.is_pending(&block_hash));
    }

    /// A block of a peer may still be refused: whoever asks for it waits for its connection.
    #[test]
    fn breaking_a_block_from_elsewhere_is_not_given_as_one_found_here() {
        let cache = MostRecentBlockCache::new();
        let (block, recent) = kept(3);
        let (found, found_recent) = kept(2);
        cache.replace_with_found_here(found_recent);
        cache.replace(recent);

        for asked in [block, found] {
            let given = cache.get_found_here(&asked.block_hash(), Duration::from_mins(1));
            assert_eq!(given, None);
        }
    }

    /// Once the connection is over, the chain alone says whether the block is served.
    #[test]
    fn inverse_a_block_found_here_is_as_any_other_once_connected() {
        let cache = MostRecentBlockCache::new();
        let (block, recent) = kept(3);
        cache.replace_with_found_here(recent);

        cache.note_taken(block.block_hash());
        cache.settle();

        let given = cache.get_found_here(&block.block_hash(), Duration::from_mins(1));
        assert_eq!(given, None);
        assert!(cache.get(&block.block_hash()).is_some());
    }

    /// Given up, or never announced: nobody waits for it.
    #[test]
    fn breaking_a_block_given_up_is_not_waited_for() {
        let cache = MostRecentBlockCache::new();
        let (block, _recent) = kept(3);
        let block_hash = block.block_hash();
        cache.expect(block_hash);
        assert!(cache.is_pending(&block_hash));

        cache.give_up(&block_hash);

        let started = Instant::now();
        let given = cache.get_once_kept(&block_hash, Duration::from_mins(1));
        assert_eq!(given, None);
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(!cache.is_pending(&block_hash));
    }

    /// A peer that waits for a block which cannot be kept asks another one for it as soon as it is told.
    #[test]
    fn inverse_whoever_waits_for_a_block_is_told_when_it_is_given_up() {
        let cache = MostRecentBlockCache::new();
        let (block, _recent) = kept(3);
        let block_hash = block.block_hash();
        cache.expect(block_hash);
        let asking = {
            let cache = cache.clone();
            thread::spawn(move || cache.get_once_kept(&block_hash, Duration::from_mins(1)))
        };
        thread::sleep(Duration::from_millis(20));
        let given_up_at = Instant::now();

        cache.give_up(&block_hash);

        assert_eq!(asking.join().unwrap(), None);
        assert!(given_up_at.elapsed() < Duration::from_secs(30));
    }
}
