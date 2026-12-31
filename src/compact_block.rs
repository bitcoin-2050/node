//! The messages of BIP152, decoded as untrusted data and encoded back to the same bytes.

use std::fmt;
use std::sync::Arc;

use bitcoin2050_primitives::constants::{BLOCK_HEADER_SIZE_BYTES, MIN_TRANSACTION_SIZE_BYTES};
use bitcoin2050_primitives::{
    BlockHash, BlockHeader, ByteReader, ByteSink, DecodeError, Hash256, Sha256, Transaction,
    TransactionIdentifiers, TransactionView, Wtxid, write_compact_size,
};

use crate::siphash::{SipHashKey, siphash_2_4, siphash_2_4_each};

/// The size of a short id on the wire.
pub const SHORT_ID_SIZE_BYTES: usize = 6;
/// The short id keeps the low 48 bits of the `SipHash`.
const SHORT_ID_MASK: u64 = 0x0000_ffff_ffff_ffff;
/// The most transactions a compact block may name: its indexes are 16-bit.
pub const MAX_COMPACT_BLOCK_TRANSACTIONS: usize = u16::MAX as usize;
/// The smallest encoded prefilled transaction: a one-byte index and a transaction.
const MIN_PREFILLED_SIZE_BYTES: usize = 1 + MIN_TRANSACTION_SIZE_BYTES;
/// The smallest encoded index of a request: a one-byte `CompactSize`.
const MIN_REQUEST_INDEX_SIZE_BYTES: usize = 1;
/// A block hash on the wire.
const BLOCK_HASH_SIZE_BYTES: usize = 32;

/// A transaction's 48-bit short id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ShortTransactionId(u64);

impl ShortTransactionId {
    /// The short id whose 48 bits are the low bits of `value`.
    #[must_use]
    pub fn from_low_bits(value: u64) -> ShortTransactionId {
        ShortTransactionId(value & SHORT_ID_MASK)
    }

    /// Its 48 bits.
    #[must_use]
    pub fn value(self) -> u64 {
        self.0
    }

    fn decode(reader: &mut ByteReader<'_>) -> Result<ShortTransactionId, DecodeError> {
        let bytes = reader.read_array::<SHORT_ID_SIZE_BYTES>()?;
        let mut word = [0_u8; 8];
        for (slot, byte) in word.iter_mut().zip(bytes) {
            *slot = byte;
        }
        Ok(ShortTransactionId(u64::from_le_bytes(word)))
    }

    fn encode_into(self, sink: &mut impl ByteSink) {
        let word = self.0.to_le_bytes();
        for byte in word.iter().take(SHORT_ID_SIZE_BYTES) {
            sink.write_bytes(&[*byte]);
        }
    }
}

/// The `SipHash` key of one compact block: the first two little-endian words of SHA-256(header ‖
/// nonce), a single SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortIdKey(SipHashKey);

impl ShortIdKey {
    /// The key of the compact block of `header` sent with `nonce`.
    #[must_use]
    pub fn new(header: &BlockHeader, nonce: u64) -> ShortIdKey {
        let mut preimage = header.encode();
        preimage.extend_from_slice(&nonce.to_le_bytes());
        let digest = Sha256::digest(&preimage);
        let (first_word, rest) = digest.split_at(8);
        let second_word = rest.get(..8).unwrap_or_default();
        ShortIdKey(SipHashKey {
            first_half: read_word(first_word),
            second_half: read_word(second_word),
        })
    }

    /// The short id of the transaction of witness id `wtxid` (BIP152, version 2).
    #[must_use]
    pub fn short_id(&self, wtxid: &Wtxid) -> ShortTransactionId {
        let hash = siphash_2_4(self.0, wtxid.as_hash().as_bytes());
        ShortTransactionId::from_low_bits(hash)
    }

    /// The short id of each of `wtxids`, in their order.
    #[must_use]
    pub fn short_ids(&self, wtxids: &[Wtxid]) -> Vec<ShortTransactionId> {
        let identifiers: Vec<[u8; BLOCK_HASH_SIZE_BYTES]> = wtxids
            .iter()
            .map(|wtxid| *wtxid.as_hash().as_bytes())
            .collect();
        let mut short_ids = Vec::with_capacity(wtxids.len());
        siphash_2_4_each(self.0, &identifiers, |hash| {
            short_ids.push(ShortTransactionId::from_low_bits(hash));
        });
        short_ids
    }
}

fn read_word(bytes: &[u8]) -> u64 {
    let mut word = [0_u8; 8];
    for (slot, byte) in word.iter_mut().zip(bytes) {
        *slot = *byte;
    }
    u64::from_le_bytes(word)
}

/// Why a BIP152 message does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactBlockDecodeError {
    /// The bytes end early, or a `CompactSize` or a transaction is malformed: the `primitives`
    /// crate's reader says which, and where.
    Decode(DecodeError),
    /// A compact block naming more than 65 535 transactions.
    TooManyTransactions {
        /// Short ids plus prefilled transactions announced.
        count: u64,
    },
    /// A prefilled transaction's index above 65 535.
    PrefilledIndexAbove16Bits {
        /// The index read.
        index: u64,
    },
    /// A request's indexes leave the 16-bit range once summed.
    DifferentialIndexOverflow {
        /// The position of the index in the request.
        position: usize,
    },
}

impl fmt::Display for CompactBlockDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompactBlockDecodeError::Decode(error) => write!(formatter, "{error}"),
            CompactBlockDecodeError::TooManyTransactions { count } => {
                write!(
                    formatter,
                    "compact block names {count} transactions, over 65535"
                )
            }
            CompactBlockDecodeError::PrefilledIndexAbove16Bits { index } => {
                write!(formatter, "prefilled index {index} above 16 bits")
            }
            CompactBlockDecodeError::DifferentialIndexOverflow { position } => {
                write!(formatter, "request index {position} overflows 16 bits")
            }
        }
    }
}

impl std::error::Error for CompactBlockDecodeError {}

impl From<DecodeError> for CompactBlockDecodeError {
    fn from(error: DecodeError) -> Self {
        CompactBlockDecodeError::Decode(error)
    }
}

/// A transaction as received from a peer: decoded, its identifiers hashed once from its bytes, and
/// the bytes kept to be written as they came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedTransaction {
    pub transaction: Transaction,
    /// Its bytes, with witness.
    pub raw_bytes: Vec<u8>,
    /// Its txid and wtxid.
    pub identifiers: TransactionIdentifiers,
}

impl ReceivedTransaction {
    /// Decodes one transaction, keeping its bytes and hashing its identifiers from them.
    ///
    /// # Errors
    ///
    /// The [`DecodeError`] of a malformed transaction.
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<ReceivedTransaction, DecodeError> {
        let mut from_start = reader.clone();
        let start = reader.consumed_bytes();
        let (transaction, identifiers) = Transaction::decode_with_identifiers(reader)?;
        let consumed = reader.consumed_bytes().saturating_sub(start);
        let raw_bytes = from_start.read_bytes(consumed)?.to_vec();
        Ok(ReceivedTransaction {
            transaction,
            raw_bytes,
            identifiers,
        })
    }

    /// Each of `views` with its bytes and its identifiers, which are hashed together: a block may lack thousands of them, and
    /// the miners wait.
    fn of_each(views: &[TransactionView<'_>]) -> Vec<ReceivedTransaction> {
        let together = views
            .iter()
            .zip(TransactionView::identifiers_of_each(views));
        together
            .map(|(view, identifiers)| ReceivedTransaction {
                transaction: view.to_owned_transaction(),
                raw_bytes: view.encoding().to_vec(),
                identifiers,
            })
            .collect()
    }

    /// The transaction, from its own encoding.
    #[must_use]
    pub fn from_transaction(transaction: Transaction) -> ReceivedTransaction {
        let raw_bytes =
            transaction.encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
        let identifiers = transaction.identifiers();
        ReceivedTransaction {
            transaction,
            raw_bytes,
            identifiers,
        }
    }
}

/// A transaction sent whole in a compact block, at an index counted from the previous prefilled one
/// plus one (BIP152, `PrefilledTransaction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefilledTransaction {
    /// The index as written: the gap since the previous prefilled transaction.
    pub differential_index: u16,
    /// The transaction, shared with the block rebuilt from it.
    pub transaction: Arc<ReceivedTransaction>,
}

/// A `cmpctblock` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderAndShortIds {
    /// The block's header.
    pub header: BlockHeader,
    /// The nonce salting the short ids.
    pub nonce: u64,
    /// The short ids of the transactions not prefilled, in block order.
    pub short_ids: Vec<ShortTransactionId>,
    /// The prefilled transactions.
    pub prefilled: Vec<PrefilledTransaction>,
}

/// A transaction that goes whole with the announcement of its block, beside the coinbase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentWhole<'a> {
    /// Its place in the block, where the coinbase is at 0.
    pub place: usize,
    /// Its bytes, witnesses included.
    pub raw_bytes: &'a [u8],
}

/// The `cmpctblock` payload of a block whose coinbase is `coinbase` and whose other transactions have the witness ids
/// `other_witness_ids`: the bytes of [`HeaderAndShortIds::from_block`] encoded, written in one go, for a block that has just
/// been found. The transactions of `sent_whole`, in block order, are in it instead of their short ids.
#[must_use]
pub fn short_block_payload(
    header: &BlockHeader,
    nonce: u64,
    coinbase: &ReceivedTransaction,
    other_witness_ids: &[[u8; 32]],
    sent_whole: &[SentWhole<'_>],
) -> Vec<u8> {
    let short_ids_bytes = other_witness_ids.len().saturating_mul(SHORT_ID_SIZE_BYTES);
    let around_bytes = BLOCK_HEADER_SIZE_BYTES + LARGEST_COUNTS_AND_NONCE_BYTES;
    let whole_bytes: usize = sent_whole
        .iter()
        .map(|sent| LARGEST_INDEX_BYTES + sent.raw_bytes.len())
        .sum();
    let capacity = around_bytes + short_ids_bytes + coinbase.raw_bytes.len() + whole_bytes;
    let mut payload = Vec::with_capacity(capacity);
    header.encode_into(&mut payload);
    payload.extend_from_slice(&nonce.to_le_bytes());
    let short_id_count = other_witness_ids.len().saturating_sub(sent_whole.len());
    write_compact_size(&mut payload, count_as_u64(short_id_count));
    let key = ShortIdKey::new(header, nonce);
    let mut write_short_ids = |witness_ids: &[[u8; 32]]| {
        siphash_2_4_each(key.0, witness_ids, |hash| {
            let [byte0, byte1, byte2, byte3, byte4, byte5, _, _] = hash.to_le_bytes();
            payload.extend_from_slice(&[byte0, byte1, byte2, byte3, byte4, byte5]);
        });
    };
    let mut first_unwritten = 0;
    for sent in sent_whole {
        let position = sent.place.saturating_sub(1);
        write_short_ids(
            other_witness_ids
                .get(first_unwritten..position)
                .unwrap_or_default(),
        );
        first_unwritten = sent.place;
    }
    write_short_ids(other_witness_ids.get(first_unwritten..).unwrap_or_default());
    write_compact_size(
        &mut payload,
        count_as_u64(sent_whole.len().saturating_add(1)),
    );
    // The coinbase, at the first place.
    write_compact_size(&mut payload, 0);
    payload.extend_from_slice(&coinbase.raw_bytes);
    let mut place_before = 0;
    for sent in sent_whole {
        write_compact_size(
            &mut payload,
            count_as_u64(places_between(place_before, sent.place)),
        );
        payload.extend_from_slice(sent.raw_bytes);
        place_before = sent.place;
    }
    payload
}

fn count_as_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// The places between two transactions of a block, which is how BIP152 writes where the second one is.
fn places_between(place_before: usize, place: usize) -> usize {
    place.saturating_sub(place_before).saturating_sub(1)
}

/// The largest index of a transaction sent whole, as written.
const LARGEST_INDEX_BYTES: usize = 9;

/// The nonce of a compact block, then three counts and an index of nine bytes at most.
const LARGEST_COUNTS_AND_NONCE_BYTES: usize = 8 + 4 * 9;

impl HeaderAndShortIds {
    /// The compact block the node sends for a block: the coinbase prefilled, every other
    /// transaction by its short id under `nonce`.
    #[must_use]
    pub fn from_block(
        header: BlockHeader,
        nonce: u64,
        coinbase: ReceivedTransaction,
        other_wtxids: &[Wtxid],
    ) -> HeaderAndShortIds {
        let key = ShortIdKey::new(&header, nonce);
        HeaderAndShortIds {
            header,
            nonce,
            short_ids: key.short_ids(other_wtxids),
            prefilled: vec![PrefilledTransaction {
                differential_index: 0,
                transaction: Arc::new(coinbase),
            }],
        }
    }

    /// The same block, with the transactions of `sent_whole`, in block order, whole instead of by their short ids. One whose place
    /// is not in the block, or too far from the one before for BIP152's sixteen bits, keeps its short id.
    #[must_use]
    pub fn with_sent_whole(
        mut self,
        sent_whole: impl IntoIterator<Item = (usize, ReceivedTransaction)>,
    ) -> HeaderAndShortIds {
        let mut place_before = 0;
        for (place, transaction) in sent_whole {
            // The coinbase, and each one taken out before, have no short id.
            let position = place.saturating_sub(self.prefilled.len());
            let Ok(differential_index) = u16::try_from(places_between(place_before, place)) else {
                break;
            };
            if place <= place_before || position >= self.short_ids.len() {
                break;
            }
            self.short_ids.remove(position);
            self.prefilled.push(PrefilledTransaction {
                differential_index,
                transaction: Arc::new(transaction),
            });
            place_before = place;
        }
        self
    }

    /// The number of transactions the block holds.
    #[must_use]
    pub fn transaction_count(&self) -> usize {
        self.short_ids.len().saturating_add(self.prefilled.len())
    }

    /// The key of this block's short ids.
    #[must_use]
    pub fn short_id_key(&self) -> ShortIdKey {
        ShortIdKey::new(&self.header, self.nonce)
    }

    /// Decodes a `cmpctblock` payload.
    ///
    /// # Errors
    ///
    /// The first [`CompactBlockDecodeError`] met.
    pub fn decode(
        reader: &mut ByteReader<'_>,
    ) -> Result<HeaderAndShortIds, CompactBlockDecodeError> {
        let header = BlockHeader::decode(reader)?;
        let nonce = reader.read_u64_le()?;
        let short_ids = decode_short_ids(reader)?;
        let prefilled = decode_prefilled(reader)?;
        let count = short_ids.len().saturating_add(prefilled.len());
        if count > MAX_COMPACT_BLOCK_TRANSACTIONS {
            return Err(CompactBlockDecodeError::TooManyTransactions {
                count: u64::try_from(count).unwrap_or(u64::MAX),
            });
        }
        Ok(HeaderAndShortIds {
            header,
            nonce,
            short_ids,
            prefilled,
        })
    }

    /// The payload's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.header.encode();
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        write_compact_size(&mut bytes, count_of(self.short_ids.len()));
        for short_id in &self.short_ids {
            short_id.encode_into(&mut bytes);
        }
        write_compact_size(&mut bytes, count_of(self.prefilled.len()));
        for prefilled in &self.prefilled {
            write_compact_size(&mut bytes, u64::from(prefilled.differential_index));
            bytes.extend_from_slice(&prefilled.transaction.raw_bytes);
        }
        bytes
    }
}

fn read_block_hash(reader: &mut ByteReader<'_>) -> Result<BlockHash, DecodeError> {
    let bytes = reader.read_array::<BLOCK_HASH_SIZE_BYTES>()?;
    Ok(BlockHash::from_hash(Hash256::from_bytes(bytes)))
}

fn count_of(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// The short ids, the count bounded by the bytes left before allocating.
fn decode_short_ids(
    reader: &mut ByteReader<'_>,
) -> Result<Vec<ShortTransactionId>, CompactBlockDecodeError> {
    let (count, capacity) = read_count_and_capacity(reader, SHORT_ID_SIZE_BYTES)?;
    let mut short_ids = Vec::with_capacity(capacity);
    for _ in 0..count {
        short_ids.push(ShortTransactionId::decode(reader)?);
    }
    Ok(short_ids)
}

fn decode_prefilled(
    reader: &mut ByteReader<'_>,
) -> Result<Vec<PrefilledTransaction>, CompactBlockDecodeError> {
    let (count, capacity) = read_count_and_capacity(reader, MIN_PREFILLED_SIZE_BYTES)?;
    let mut prefilled = Vec::with_capacity(capacity);
    for _ in 0..count {
        let index = reader.read_compact_size()?;
        let differential_index = u16::try_from(index)
            .map_err(|_overflow| CompactBlockDecodeError::PrefilledIndexAbove16Bits { index })?;
        let transaction = ReceivedTransaction::decode(reader)?;
        prefilled.push(PrefilledTransaction {
            differential_index,
            transaction: Arc::new(transaction),
        });
    }
    Ok(prefilled)
}

/// A `CompactSize` count, bounded by the `primitives` crate's reader, and the capacity to allocate
/// for it.
fn read_count_and_capacity(
    reader: &mut ByteReader<'_>,
    min_element_size_bytes: usize,
) -> Result<(usize, usize), CompactBlockDecodeError> {
    let count = reader.read_size_or_count()?;
    let most_the_bytes_hold = reader
        .unread_byte_count()
        .checked_div(min_element_size_bytes)
        .unwrap_or(0);
    Ok((count, count.min(most_the_bytes_hold)))
}

/// A `getblocktxn` message: the transactions of a block to send, by absolute index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTransactionsRequest {
    /// The block.
    pub block_hash: BlockHash,
    /// The indexes asked for, strictly increasing.
    pub indexes: Vec<u16>,
}

impl BlockTransactionsRequest {
    /// Decodes a `getblocktxn` payload, turning the differences back into indexes.
    ///
    /// # Errors
    ///
    /// The first [`CompactBlockDecodeError`] met.
    pub fn decode(
        reader: &mut ByteReader<'_>,
    ) -> Result<BlockTransactionsRequest, CompactBlockDecodeError> {
        let block_hash = read_block_hash(reader)?;
        let (count, capacity) = read_count_and_capacity(reader, MIN_REQUEST_INDEX_SIZE_BYTES)?;
        let mut indexes = Vec::with_capacity(capacity);
        let mut next_index: u64 = 0;
        for position in 0..count {
            let difference = reader.read_compact_size()?;
            let overflow = CompactBlockDecodeError::DifferentialIndexOverflow { position };
            let index_value = next_index.checked_add(difference).ok_or(overflow)?;
            let index = u16::try_from(index_value).map_err(|_too_large| overflow)?;
            indexes.push(index);
            next_index = index_value.saturating_add(1);
        }
        Ok(BlockTransactionsRequest {
            block_hash,
            indexes,
        })
    }

    /// The payload's bytes; `indexes` must be strictly increasing, as a request built by
    /// [`crate::block_reconstruction::PartialBlock::missing_indexes`] is.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.block_hash.as_hash().as_bytes().to_vec();
        write_compact_size(&mut bytes, count_of(self.indexes.len()));
        let mut next_index: u64 = 0;
        for index in &self.indexes {
            let index_value = u64::from(*index);
            write_compact_size(&mut bytes, index_value.saturating_sub(next_index));
            next_index = index_value.saturating_add(1);
        }
        bytes
    }
}

/// A `blocktxn` message: the transactions asked for, in the order asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockTransactions {
    /// The block.
    pub block_hash: BlockHash,
    pub transactions: Vec<ReceivedTransaction>,
}

impl BlockTransactions {
    /// Decodes a `blocktxn` payload.
    ///
    /// # Errors
    ///
    /// The first [`CompactBlockDecodeError`] met.
    pub fn decode(
        reader: &mut ByteReader<'_>,
    ) -> Result<BlockTransactions, CompactBlockDecodeError> {
        let block_hash = read_block_hash(reader)?;
        let (count, capacity) = read_count_and_capacity(reader, MIN_TRANSACTION_SIZE_BYTES)?;
        let mut views = Vec::with_capacity(capacity);
        for _ in 0..count {
            views.push(TransactionView::decode(reader)?);
        }
        Ok(BlockTransactions {
            block_hash,
            transactions: ReceivedTransaction::of_each(&views),
        })
    }

    /// The payload's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut raw_transactions = Vec::with_capacity(self.transactions.len());
        for transaction in &self.transactions {
            raw_transactions.push(transaction.raw_bytes.as_slice());
        }
        encode_block_transactions(&self.block_hash, &raw_transactions)
    }
}

/// A `blocktxn` payload for `block_hash` carrying `raw_transactions`, each already in its network
/// encoding with its witness.
#[must_use]
pub fn encode_block_transactions(block_hash: &BlockHash, raw_transactions: &[&[u8]]) -> Vec<u8> {
    let mut bytes = block_hash.as_hash().as_bytes().to_vec();
    write_compact_size(&mut bytes, count_of(raw_transactions.len()));
    for raw_transaction in raw_transactions {
        bytes.extend_from_slice(raw_transaction);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        Block, BlockHash, ByteReader, Hash256, TransactionEncoding, Witness, write_compact_size,
    };

    use super::{
        BlockTransactions, BlockTransactionsRequest, CompactBlockDecodeError, HeaderAndShortIds,
        ReceivedTransaction, SentWhole, encode_block_transactions, short_block_payload,
    };
    use crate::compact_relay::compact_block_from;
    use crate::test_blocks::{genesis_header, spend_of_seed};

    const NONCE: u64 = 0x0123_4567_89ab_cdef;

    /// The last transaction has a witness, so that its txid is not its wtxid.
    fn block_of_three() -> Block {
        let mut transactions = vec![spend_of_seed(0), spend_of_seed(1), spend_of_seed(2)];
        transactions[2].inputs[0].witness = Witness::from_items(vec![vec![0x51]]);
        Block {
            header: genesis_header(),
            transactions,
        }
    }

    /// The transactions that a block lacked, with and without witness, are those that each gives decoded alone.
    #[test]
    fn derived_the_missing_transactions_are_those_decoded_one_by_one() {
        let mut transactions = block_of_three().transactions;
        transactions.extend(block_of_three().transactions);
        let sent: Vec<Vec<u8>> = transactions
            .iter()
            .map(|transaction| transaction.encode(TransactionEncoding::WithWitness))
            .collect();
        let raw: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
        let block_hash = genesis_header().block_hash();
        let payload = encode_block_transactions(&block_hash, &raw);

        let received = BlockTransactions::decode(&mut ByteReader::new(&payload)).unwrap();

        let alone: Vec<ReceivedTransaction> = raw
            .iter()
            .map(|bytes| ReceivedTransaction::decode(&mut ByteReader::new(bytes)).unwrap())
            .collect();
        assert_eq!(received.transactions, alone);
        assert_eq!(received.block_hash, block_hash);
        assert_eq!(received.encode(), payload);
    }

    /// The error names the place where the bytes stop making sense, in the message and not in the transaction.
    #[test]
    fn breaking_missing_transactions_cut_short_are_refused_at_their_end() {
        let whole = spend_of_seed(0).encode(TransactionEncoding::WithWitness);
        let cut = &whole[..whole.len() - 1];
        let payload = encode_block_transactions(&genesis_header().block_hash(), &[&whole, cut]);

        let refused = BlockTransactions::decode(&mut ByteReader::new(&payload)).unwrap_err();

        let mut one_by_one = ByteReader::new(&payload[33..]);
        ReceivedTransaction::decode(&mut one_by_one).unwrap();
        let alone = ReceivedTransaction::decode(&mut one_by_one).unwrap_err();
        let CompactBlockDecodeError::Decode(refused) = refused else {
            panic!("not refused for its bytes: {refused:?}");
        };
        assert_eq!(refused.kind, alone.kind);
        assert_eq!(refused.position_bytes, alone.position_bytes + 33);
    }

    /// What is announced of a block just found, and what is kept of it for the peers, are the same bytes.
    #[test]
    fn inverse_the_short_form_written_in_one_go_is_the_one_encoded() {
        let block = block_of_three();
        let coinbase = ReceivedTransaction::from_transaction(block.transactions[0].clone());
        let others = block.transactions[1..].iter();
        let witness_ids: Vec<[u8; 32]> = others
            .map(|transaction| *transaction.wtxid().as_hash().as_bytes())
            .collect();

        let payload = short_block_payload(&block.header, NONCE, &coinbase, &witness_ids, &[]);

        assert_eq!(payload, compact_block_from(&block, NONCE).unwrap().encode());
    }

    /// Whichever transactions go whole, none, some or all: both ways to write them are that of another implementation.
    #[test]
    fn derived_transactions_sent_whole_are_written_as_by_another_implementation() {
        const TRANSACTION_COUNT: usize = 8;
        let transactions: Vec<_> = (0..8).map(spend_of_seed).collect();
        assert_eq!(transactions.len(), TRANSACTION_COUNT);
        let block = Block {
            header: genesis_header(),
            transactions,
        };
        let block_bytes = block.encode(TransactionEncoding::WithWitness);
        let same_block: bitcoin::Block = bitcoin::consensus::deserialize(&block_bytes).unwrap();
        let received =
            |place: usize| ReceivedTransaction::from_transaction(block.transactions[place].clone());
        let witness_ids: Vec<[u8; 32]> = block.transactions[1..]
            .iter()
            .map(|transaction| *transaction.wtxid().as_hash().as_bytes())
            .collect();

        for chosen in 0..1_usize << (TRANSACTION_COUNT - 1) {
            let is_chosen = |place: &usize| chosen >> (place - 1) & 1 == 1;
            let places: Vec<usize> = (1..TRANSACTION_COUNT).filter(is_chosen).collect();
            let theirs =
                bitcoin::bip152::HeaderAndShortIds::from_block(&same_block, NONCE, 2, &places);
            let expected = bitcoin::consensus::serialize(&theirs.unwrap());
            let whole: Vec<_> = places
                .iter()
                .map(|place| (*place, received(*place)))
                .collect();
            let sent_whole: Vec<SentWhole<'_>> = whole
                .iter()
                .map(|(place, transaction)| SentWhole {
                    place: *place,
                    raw_bytes: &transaction.raw_bytes,
                })
                .collect();

            let at_once = short_block_payload(
                &block.header,
                NONCE,
                &received(0),
                &witness_ids,
                &sent_whole,
            );
            let kept = compact_block_from(&block, NONCE).unwrap();
            let kept = kept.with_sent_whole(whole.clone());

            assert_eq!(at_once, expected, "{places:?}");
            assert_eq!(kept.encode(), expected, "{places:?}");
            assert_eq!(kept.transaction_count(), TRANSACTION_COUNT);
        }
    }

    /// The coinbase, a place that the block does not have, or one before the last: nothing is taken out for it.
    #[test]
    fn breaking_a_place_that_no_transaction_has_changes_nothing() {
        let block = block_of_three();
        let transaction = ReceivedTransaction::from_transaction(block.transactions[1].clone());
        let as_ever = compact_block_from(&block, NONCE).unwrap();

        for place in [0, 3, usize::MAX] {
            let asked = as_ever
                .clone()
                .with_sent_whole([(place, transaction.clone())]);
            assert_eq!(asked, as_ever, "{place}");
        }
        let twice = [(2, transaction.clone()), (1, transaction.clone())];
        let once = [(2, transaction)];
        assert_eq!(
            as_ever.clone().with_sent_whole(twice),
            as_ever.with_sent_whole(once)
        );
    }

    /// A node that made other short ids would ask for every transaction of every block.
    #[test]
    fn derived_a_compact_block_is_written_as_by_another_implementation() {
        let block = block_of_three();
        let block_bytes = block.encode(TransactionEncoding::WithWitness);
        let same_block: bitcoin::Block = bitcoin::consensus::deserialize(&block_bytes).unwrap();
        let theirs =
            bitcoin::bip152::HeaderAndShortIds::from_block(&same_block, NONCE, 2, &[]).unwrap();

        let ours = compact_block_from(&block, NONCE).unwrap();

        assert_eq!(ours.encode(), bitcoin::consensus::serialize(&theirs));
    }

    #[test]
    fn derived_a_request_is_written_as_by_another_implementation() {
        let hash_bytes = [7; 32];
        let indexes = vec![0, 1, 3, 300];
        let ours = BlockTransactionsRequest {
            block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
            indexes: indexes.clone(),
        };
        let theirs = bitcoin::bip152::BlockTransactionsRequest {
            block_hash: bitcoin::consensus::deserialize(&hash_bytes).unwrap(),
            indexes: indexes.into_iter().map(u64::from).collect(),
        };

        assert_eq!(ours.encode(), bitcoin::consensus::serialize(&theirs));
    }

    /// Each index is written as its distance from the one before: only their sum is too large.
    #[test]
    fn breaking_a_request_whose_indexes_pass_16_bits_is_refused_at_its_position() {
        let mut payload = vec![7; 32];
        for number in [2, u64::from(u16::MAX), 0] {
            write_compact_size(&mut payload, number);
        }

        let refused = BlockTransactionsRequest::decode(&mut ByteReader::new(&payload));

        let expected = CompactBlockDecodeError::DifferentialIndexOverflow { position: 1 };
        assert_eq!(refused, Err(expected));
    }

    #[test]
    fn breaking_a_prefilled_index_above_16_bits_is_refused_with_it() {
        let index = u64::from(u16::MAX) + 1;
        let mut payload = genesis_header().encode();
        payload.extend_from_slice(&NONCE.to_le_bytes());
        for number in [0, 1, index] {
            write_compact_size(&mut payload, number);
        }

        let refused = HeaderAndShortIds::decode(&mut ByteReader::new(&payload));

        let expected = CompactBlockDecodeError::PrefilledIndexAbove16Bits { index };
        assert_eq!(refused, Err(expected));
    }

    #[test]
    fn breaking_a_compact_block_of_65536_transactions_is_refused_with_their_count() {
        let mut compact = compact_block_from(&block_of_three(), NONCE).unwrap();
        compact.short_ids = vec![compact.short_ids[0]; usize::from(u16::MAX)];

        let refused = HeaderAndShortIds::decode(&mut ByteReader::new(&compact.encode()));

        let expected = CompactBlockDecodeError::TooManyTransactions { count: 65_536 };
        assert_eq!(refused, Err(expected));
    }
}
