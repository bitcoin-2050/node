//! BIP158's basic block filters.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{Block, BlockHash, ByteReader, Hash256};
use bitcoin2050_utxo_store::Coin;

use crate::siphash::{SipHashKey, siphash_2_4};

/// BIP158's Golomb-Rice parameter of the basic filter: the low bits written as they are.
pub const BASIC_FILTER_P: u32 = 19;
/// BIP158's inverse false-positive rate of the basic filter.
pub const BASIC_FILTER_M: u64 = 784_931;
/// `OP_RETURN`: an output whose script starts with it is left out.
const OP_RETURN: u8 = 0x6a;
/// Bits in a byte of the stream.
const BITS_PER_BYTE: u32 = 8;
/// The most elements a filter may announce
const MAX_ELEMENT_COUNT: u64 = u32::MAX as u64 - 1;
/// The fewest bits one element takes: its quotient's terminating zero and `P` low bits.
const MIN_BITS_PER_ELEMENT: u64 = 1 + BASIC_FILTER_P as u64;

/// Why encoded filter bytes do not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecodeError {
    /// The element count is missing, cut, or not in its shortest form.
    ElementCount,
    /// The element count is `u32::MAX` or more ("N must be <2^32").
    TooManyElements,
    /// The bytes end before `N` elements were read.
    Truncated,
    /// Whole bytes remain after the `N` elements; the padding bits of the last byte are not
    /// checked.
    ExcessData,
}

/// A basic block filter: its encoded bytes, and the elements' mapped values, sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicFilter {
    key: SipHashKey,
    element_count: u64,
    encoded: Vec<u8>,
}

impl BasicFilter {
    /// The filter of `block`, whose inputs spent `spent_coins` in order (the undo data).
    #[must_use]
    pub fn for_block(block_hash: &BlockHash, block: &Block, spent_coins: &[Coin]) -> BasicFilter {
        let elements = basic_filter_elements(block, spent_coins);
        BasicFilter::from_elements(block_hash, &elements)
    }

    /// The filter of a set of elements.
    #[must_use]
    pub fn from_elements(block_hash: &BlockHash, elements: &BTreeSet<Vec<u8>>) -> BasicFilter {
        let key = key_of(block_hash);
        let element_count = u64::try_from(elements.len()).unwrap_or(u64::MAX);
        let range = element_count.saturating_mul(BASIC_FILTER_M);
        let mut values: Vec<u64> = elements
            .iter()
            .map(|element| hash_to_range(key, element, range))
            .collect();
        values.sort_unstable();
        let encoded = encode_values(element_count, &values);
        BasicFilter {
            key,
            element_count,
            encoded,
        }
    }

    /// A filter received or stored as bytes, checked.
    ///
    /// # Errors
    ///
    /// [`FilterDecodeError`].
    pub fn from_encoded(
        block_hash: &BlockHash,
        encoded: Vec<u8>,
    ) -> Result<BasicFilter, FilterDecodeError> {
        let element_count = decode_values(&encoded)?.len();
        Ok(BasicFilter {
            key: key_of(block_hash),
            element_count: u64::try_from(element_count).unwrap_or(u64::MAX),
            encoded,
        })
    }

    /// The encoded filter: `N`, then the coded deltas.
    #[must_use]
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// Its element count, `N`.
    #[must_use]
    pub fn element_count(&self) -> u64 {
        self.element_count
    }

    /// Its hash: the double SHA-256 of the encoded filter.
    #[must_use]
    pub fn filter_hash(&self) -> Hash256 {
        Hash256::double_sha256(&self.encoded)
    }

    /// Its header after `previous_header`; the genesis block's previous header is all zeros.
    #[must_use]
    pub fn header(&self, previous_header: &Hash256) -> Hash256 {
        header_after(&self.filter_hash(), previous_header)
    }

    /// Whether any of `queries` may be in the filter: true for every element put in, and for others
    /// at a rate of about 1 in `M`.
    #[must_use]
    pub fn matches_any(&self, queries: &[&[u8]]) -> bool {
        let Ok(values) = decode_values(&self.encoded) else {
            return false;
        };
        let range = self.element_count.saturating_mul(BASIC_FILTER_M);
        let mut wanted: Vec<u64> = queries
            .iter()
            .map(|query| hash_to_range(self.key, query, range))
            .collect();
        wanted.sort_unstable();
        sorted_lists_meet(&values, &wanted)
    }
}

/// The header of the filter whose hash is `filter_hash`, after `previous_header` (BIP157).
#[must_use]
pub fn header_after(filter_hash: &Hash256, previous_header: &Hash256) -> Hash256 {
    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(filter_hash.as_bytes());
    preimage.extend_from_slice(previous_header.as_bytes());
    Hash256::double_sha256(&preimage)
}

/// The block's non-empty output scripts not starting with `OP_RETURN`, and the non-empty scripts
/// its inputs spent.
#[must_use]
pub fn basic_filter_elements(block: &Block, spent_coins: &[Coin]) -> BTreeSet<Vec<u8>> {
    let mut elements = BTreeSet::new();
    for transaction in &block.transactions {
        for output in &transaction.outputs {
            let script = &output.script_pubkey;
            let is_left_out = script.first().is_none_or(|first| *first == OP_RETURN);
            if !is_left_out {
                elements.insert(script.to_vec());
            }
        }
    }
    for coin in spent_coins {
        if !coin.script_pubkey.is_empty() {
            elements.insert(coin.script_pubkey.to_vec());
        }
    }
    elements
}

/// The `SipHash` key: the first sixteen bytes of the block hash, two little-endian halves.
fn key_of(block_hash: &BlockHash) -> SipHashKey {
    let bytes = block_hash.as_hash().as_bytes();
    let mut first_half = [0_u8; 8];
    let mut second_half = [0_u8; 8];
    first_half.copy_from_slice(bytes.get(..8).unwrap_or(&[0; 8]));
    second_half.copy_from_slice(bytes.get(8..16).unwrap_or(&[0; 8]));
    SipHashKey {
        first_half: u64::from_le_bytes(first_half),
        second_half: u64::from_le_bytes(second_half),
    }
}

/// The element's `SipHash`, times `range`, keeping the high 64 bits.
fn hash_to_range(key: SipHashKey, element: &[u8], range: u64) -> u64 {
    let hash = siphash_2_4(key, element);
    let product = u128::from(hash) * u128::from(range);
    u64::try_from(product >> 64).unwrap_or(u64::MAX)
}

/// Whether two sorted lists share a value.
fn sorted_lists_meet(left: &[u64], right: &[u64]) -> bool {
    let mut left_index = 0;
    let mut right_index = 0;
    while let (Some(left_value), Some(right_value)) = (left.get(left_index), right.get(right_index))
    {
        match left_value.cmp(right_value) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => left_index += 1,
            std::cmp::Ordering::Greater => right_index += 1,
        }
    }
    false
}

/// `N` as a `CompactSize`, then each delta between sorted values Golomb-Rice coded.
fn encode_values(element_count: u64, sorted_values: &[u64]) -> Vec<u8> {
    let mut encoded = Vec::new();
    bitcoin2050_primitives::write_compact_size(&mut encoded, element_count);
    let mut writer = BitWriter::new(encoded);
    let mut previous = 0_u64;
    for value in sorted_values {
        let delta = value.saturating_sub(previous);
        writer.write_golomb_rice(delta, BASIC_FILTER_P);
        previous = *value;
    }
    writer.finish()
}

/// The sorted values of an encoded filter, checked.
fn decode_values(encoded: &[u8]) -> Result<Vec<u64>, FilterDecodeError> {
    let mut reader = ByteReader::new(encoded);
    let element_count = reader
        .read_compact_size()
        .map_err(|_malformed| FilterDecodeError::ElementCount)?;
    if element_count > MAX_ELEMENT_COUNT {
        return Err(FilterDecodeError::TooManyElements);
    }
    let stream = encoded.get(reader.consumed_bytes()..).unwrap_or_default();
    let available_bits = u64::try_from(stream.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::from(BITS_PER_BYTE));
    if element_count.saturating_mul(MIN_BITS_PER_ELEMENT) > available_bits {
        return Err(FilterDecodeError::Truncated);
    }
    let capacity = usize::try_from(element_count).map_err(|_huge| FilterDecodeError::Truncated)?;
    let mut values = Vec::with_capacity(capacity);
    let mut bits = BitReader::new(stream);
    let mut previous = 0_u64;
    for _ in 0..element_count {
        let delta = bits
            .read_golomb_rice(BASIC_FILTER_P)
            .ok_or(FilterDecodeError::Truncated)?;
        previous = previous.saturating_add(delta);
        values.push(previous);
    }
    if bits.whole_bytes_left() > 0 {
        return Err(FilterDecodeError::ExcessData);
    }
    Ok(values)
}

/// A stream of bits written most significant first, padded with zeros.
struct BitWriter {
    bytes: Vec<u8>,
    pending: u8,
    pending_bits: u32,
}

impl BitWriter {
    fn new(bytes: Vec<u8>) -> BitWriter {
        BitWriter {
            bytes,
            pending: 0,
            pending_bits: 0,
        }
    }

    fn write_bit(&mut self, is_set: bool) {
        self.pending = (self.pending << 1) | u8::from(is_set);
        self.pending_bits += 1;
        if self.pending_bits == BITS_PER_BYTE {
            self.bytes.push(self.pending);
            self.pending = 0;
            self.pending_bits = 0;
        }
    }

    /// The quotient in unary, ones then a zero, then the low `low_bit_count` bits (BIP158's `P`).
    fn write_golomb_rice(&mut self, value: u64, low_bit_count: u32) {
        let quotient = value >> low_bit_count;
        for _ in 0..quotient {
            self.write_bit(true);
        }
        self.write_bit(false);
        for shift in (0..low_bit_count).rev() {
            self.write_bit((value >> shift) & 1 == 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.pending_bits > 0 {
            let padding = BITS_PER_BYTE - self.pending_bits;
            self.bytes.push(self.pending << padding);
        }
        self.bytes
    }
}

/// A stream of bits read most significant first.
struct BitReader<'stream> {
    bytes: &'stream [u8],
    next_bit: usize,
}

impl<'stream> BitReader<'stream> {
    fn new(bytes: &'stream [u8]) -> BitReader<'stream> {
        BitReader { bytes, next_bit: 0 }
    }

    fn read_bit(&mut self) -> Option<bool> {
        let byte = self.bytes.get(self.next_bit / 8)?;
        let shift = 7 - (self.next_bit % 8);
        self.next_bit += 1;
        Some((byte >> shift) & 1 == 1)
    }

    /// One Golomb-Rice number; `None` when the stream ends first.
    fn read_golomb_rice(&mut self, low_bit_count: u32) -> Option<u64> {
        let mut quotient: u64 = 0;
        while self.read_bit()? {
            quotient = quotient.checked_add(1)?;
        }
        let mut remainder: u64 = 0;
        for _ in 0..low_bit_count {
            remainder = (remainder << 1) | u64::from(self.read_bit()?);
        }
        let high = quotient.checked_mul(1_u64 << low_bit_count)?;
        high.checked_add(remainder)
    }

    /// Bytes not touched at all by the bits read: the excess the node refuses.
    fn whole_bytes_left(&self) -> usize {
        let bytes_touched = self.next_bit.div_ceil(8);
        self.bytes.len().saturating_sub(bytes_touched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hex of `text` as bytes.
    fn bytes_of_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
            .collect()
    }

    /// A hash written as the node displays it (bytes reversed), in the node's order.
    fn hash_of_display(text: &str) -> Hash256 {
        let mut bytes: [u8; 32] = bytes_of_hex(text).try_into().unwrap();
        bytes.reverse();
        Hash256::from_bytes(bytes)
    }

    /// The output script of the testnet3 genesis block's coinbase: the one element of its filter
    /// (BIP158's vectors, `bip-0158/testnet-19.json`, height 0).
    fn genesis_output_script() -> Vec<u8> {
        let mut script = vec![0x41];
        script.extend(bytes_of_hex(
            "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f",
        ));
        script.push(0xac);
        script
    }

    fn genesis_filter() -> (BlockHash, BasicFilter) {
        let block_hash = BlockHash::from_hash(hash_of_display(
            "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
        ));
        let elements = BTreeSet::from([genesis_output_script()]);
        (
            block_hash,
            BasicFilter::from_elements(&block_hash, &elements),
        )
    }

    /// BIP158's first vector: the testnet3 genesis block's basic filter and header, as
    /// `bip-0158/testnet-19.json` gives them.
    #[test]
    fn passing_the_genesis_vector_of_bip158_gives_its_filter_and_header() {
        let (_, filter) = genesis_filter();

        assert_eq!(filter.encoded(), bytes_of_hex("019dfca8").as_slice());
        assert_eq!(
            filter.header(&Hash256::ZERO),
            hash_of_display("21584579b7eb08997773e5aeff3a7f932700042d0ed2a6129012b7d7ae81b750")
        );
    }

    /// Bytes left after the announced elements are refused.
    #[test]
    fn breaking_bytes_after_the_elements_are_refused_as_excess_data() {
        let (block_hash, _) = genesis_filter();
        let mut encoded = bytes_of_hex("019dfca8");
        encoded.push(0x00);

        let refused = BasicFilter::from_encoded(&block_hash, encoded);

        assert_eq!(refused, Err(FilterDecodeError::ExcessData));
    }

    /// An empty script and a script starting with `OP_RETURN` are left out of a block's elements.
    #[test]
    fn neutral_empty_and_op_return_scripts_are_left_out() {
        let coinbase = bitcoin2050_primitives::Transaction {
            version: 1,
            inputs: vec![bitcoin2050_primitives::TransactionInput {
                previous_output: bitcoin2050_primitives::OutPoint::NULL,
                script_sig: vec![0x01, 0x01],
                sequence: u32::MAX,
                witness: bitcoin2050_primitives::Witness::default(),
            }],
            outputs: vec![
                bitcoin2050_primitives::TransactionOutput {
                    value: bitcoin2050_primitives::SerializedAmount(0),
                    script_pubkey: vec![OP_RETURN, 0x01, 0x02].into(),
                },
                bitcoin2050_primitives::TransactionOutput {
                    value: bitcoin2050_primitives::SerializedAmount(0),
                    script_pubkey: Vec::new().into(),
                },
                bitcoin2050_primitives::TransactionOutput {
                    value: bitcoin2050_primitives::SerializedAmount(5_000),
                    script_pubkey: vec![0x51].into(),
                },
            ],
            lock_time: 0,
        };
        let block = Block {
            header: bitcoin2050_p2p::network::Network::Regtest.genesis_header(),
            transactions: vec![coinbase],
        };

        let elements = basic_filter_elements(&block, &[]);

        assert_eq!(elements, BTreeSet::from([vec![0x51]]));
    }

    /// Encoding then decoding gives the same filter back, and every element put in matches.
    #[test]
    fn inverse_an_encoded_filter_decodes_back_to_the_same_filter() {
        let (block_hash, filter) = genesis_filter();

        let decoded = BasicFilter::from_encoded(&block_hash, filter.encoded().to_vec()).unwrap();

        assert_eq!(decoded, filter);
        let script = genesis_output_script();
        assert!(decoded.matches_any(&[script.as_slice()]));
        assert_eq!(decoded.element_count(), 1);
    }

    /// A header chains the filter's hash to the previous header: the double SHA-256 of the two.
    #[test]
    fn derived_the_header_is_the_double_sha256_of_the_filter_hash_and_the_previous() {
        let (_, filter) = genesis_filter();
        let previous =
            hash_of_display("21584579b7eb08997773e5aeff3a7f932700042d0ed2a6129012b7d7ae81b750");
        let mut joined = filter.filter_hash().as_bytes().to_vec();
        joined.extend_from_slice(previous.as_bytes());

        assert_eq!(filter.header(&previous), Hash256::double_sha256(&joined));
    }

    /// Numbers of one to sixteen bits, one after the other: the bytes that nodes know for them, and the numbers read back.
    #[test]
    fn inverse_the_known_numbers_of_a_stream_of_bits_are_read_back() {
        let known: [(u32, u32); 8] = [
            (0, 1),
            (2, 2),
            (6, 3),
            (11, 4),
            (1, 5),
            (32, 6),
            (7, 7),
            (30_497, 16),
        ];
        let mut writer = BitWriter::new(Vec::new());
        for (number, bit_count) in known {
            for shift in (0..bit_count).rev() {
                writer.write_bit((number >> shift) & 1 == 1);
            }
        }
        let bytes = writer.finish();
        assert_eq!(bytes, [0x5a, 0xc3, 0x00, 0x77, 0x72, 0x10]);

        let mut reader = BitReader::new(&bytes);
        for (number, bit_count) in known {
            let mut read_back = 0;
            for _ in 0..bit_count {
                read_back = (read_back << 1) | u32::from(reader.read_bit().unwrap());
            }
            assert_eq!(read_back, number);
        }
        for _ in 0..4 {
            assert_eq!(reader.read_bit(), Some(false));
        }
        assert_eq!(reader.read_bit(), None);
    }
}
