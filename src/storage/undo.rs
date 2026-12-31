//! The undo data of a block: the coins it spent, which disconnecting it puts back.

use bitcoin2050_validation::check::MAX_MONEY_SATS;
use std::fmt;

use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;
use bitcoin2050_primitives::{ByteReader, DecodeError, write_compact_size};
use bitcoin2050_utxo_store::{BlockChanges, Coin, OutPoint, SpentCoins};

/// The fewest bytes an encoded spent coin takes: one byte each for its height and flag, its amount
/// and its script's length.
const MIN_SPENT_COIN_SIZE_BYTES: usize = 3;
/// The fewest bytes an encoded replaced coin takes: its outpoint, then a spent coin.
const MIN_REPLACED_COIN_SIZE_BYTES: usize = 32 + 4 + MIN_SPENT_COIN_SIZE_BYTES;
/// The coinbase flag is the low bit of the encoded height.
const COINBASE_FLAG: u64 = 1;
/// The most bytes a compact size takes.
const MAX_COMPACT_SIZE_BYTES: usize = 9;
/// What a coin's record holds beside its script, at most: its height and flag in five bytes, its amount
/// in nine, the length of its script in three.
const MOST_COIN_FIELDS_BYTES: usize = 5 + 9 + 3;

/// What disconnecting a block puts back into the UTXO set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockUndo {
    /// The coins the block spent, in the order it spent them.
    pub spent_coins: Vec<Coin>,
    /// The unspent coins its creations replaced, with their outpoints.
    pub replaced_coins: Vec<(OutPoint, Coin)>,
}

/// Why undo bytes do not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoDecodeError {
    /// The bytes end early, or a `CompactSize` is not canonical.
    Decode(DecodeError),
    /// A count announces more coins than the bytes left could hold.
    CountAboveBytesLeft {
        /// The count announced.
        count: u64,
        /// The bytes left after it.
        bytes_left: usize,
    },
    /// A height does not fit in 32 bits.
    HeightOutOfRange {
        /// The encoded height and flag.
        encoded: u64,
    },
    /// An amount above the money supply.
    AmountOutOfRange {
        /// The amount, in satoshis.
        amount_sats: u64,
    },
    /// A script longer than any coin of the set can hold.
    ScriptTooLong { length_bytes: u64 },
    /// Bytes are left after the last coin.
    TrailingBytes {
        /// How many.
        count: usize,
    },
}

impl fmt::Display for UndoDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UndoDecodeError::Decode(decode_error) => write!(formatter, "{decode_error}"),
            UndoDecodeError::CountAboveBytesLeft { count, bytes_left } => write!(
                formatter,
                "{count} coins announced, {bytes_left} bytes left"
            ),
            UndoDecodeError::HeightOutOfRange { encoded } => {
                write!(formatter, "encoded height {encoded} does not fit 32 bits")
            }
            UndoDecodeError::AmountOutOfRange { amount_sats } => {
                write!(formatter, "amount {amount_sats} above the money supply")
            }
            UndoDecodeError::ScriptTooLong { length_bytes } => write!(
                formatter,
                "script of {length_bytes} bytes, above {MAX_SCRIPT_SIZE_BYTES}"
            ),
            UndoDecodeError::TrailingBytes { count } => {
                write!(formatter, "{count} bytes after the last coin")
            }
        }
    }
}

impl std::error::Error for UndoDecodeError {}

/// The undo data does not match the block it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoMismatch {
    /// The coins the block spends.
    pub spent_by_block: usize,
    /// The coins the undo data holds.
    pub held_by_undo: usize,
}

impl fmt::Display for UndoMismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the block spends {} coins, its undo data holds {}",
            self.spent_by_block, self.held_by_undo
        )
    }
}

impl std::error::Error for UndoMismatch {}

impl BlockUndo {
    /// The undo data of a block connected with `spent`, as the `utxo-store` crate's contract
    /// returns it.
    #[must_use]
    pub fn from_spent_coins(spent: &SpentCoins) -> BlockUndo {
        let mut spent_coins = Vec::with_capacity(spent.spent.len());
        for (_, coin) in &spent.spent {
            spent_coins.push(coin.clone());
        }
        BlockUndo {
            spent_coins,
            replaced_coins: spent.replaced.clone(),
        }
    }

    /// What the `utxo-store` crate's contract needs to undo the block whose `changes` these are:
    /// each coin paired again with the outpoint the block spent it at.
    ///
    /// # Errors
    ///
    /// [`UndoMismatch`] when the block spends another number of coins than the undo data holds.
    pub fn into_spent_coins(self, changes: &BlockChanges) -> Result<SpentCoins, UndoMismatch> {
        let mut spent_outpoints = Vec::new();
        for transaction in &changes.transactions {
            spent_outpoints.extend_from_slice(&transaction.spent);
        }
        if spent_outpoints.len() != self.spent_coins.len() {
            return Err(UndoMismatch {
                spent_by_block: spent_outpoints.len(),
                held_by_undo: self.spent_coins.len(),
            });
        }
        let spent = spent_outpoints.into_iter().zip(self.spent_coins).collect();
        Ok(SpentCoins {
            spent,
            replaced: self.replaced_coins,
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        BlockUndo::encode_coins(self.spent_coins.iter(), &self.replaced_coins)
    }

    /// The bytes of the record of a block connected with `spent`, its coins read where they are.
    #[must_use]
    pub fn encode_spent_coins(spent: &SpentCoins) -> Vec<u8> {
        BlockUndo::encode_coins(spent.spent.iter().map(|(_, coin)| coin), &spent.replaced)
    }

    fn encode_coins<'coins>(
        spent_coins: impl ExactSizeIterator<Item = &'coins Coin> + Clone,
        replaced_coins: &[(OutPoint, Coin)],
    ) -> Vec<u8> {
        let mut capacity_bytes = 2 * MAX_COMPACT_SIZE_BYTES;
        for coin in spent_coins.clone() {
            let coin_bytes = MOST_COIN_FIELDS_BYTES.saturating_add(coin.script_pubkey.len());
            capacity_bytes = capacity_bytes.saturating_add(coin_bytes);
        }
        let mut bytes = Vec::with_capacity(capacity_bytes);
        write_count(&mut bytes, spent_coins.len());
        for coin in spent_coins {
            encode_coin(&mut bytes, coin);
        }
        write_count(&mut bytes, replaced_coins.len());
        for (outpoint, coin) in replaced_coins {
            bytes.extend_from_slice(&outpoint.txid);
            bytes.extend_from_slice(&outpoint.output_index.to_le_bytes());
            encode_coin(&mut bytes, coin);
        }
        bytes
    }

    /// The undo data `bytes` hold, all of them.
    ///
    /// # Errors
    ///
    /// [`UndoDecodeError`] for the first fault found.
    pub fn decode(bytes: &[u8]) -> Result<BlockUndo, UndoDecodeError> {
        let mut reader = ByteReader::new(bytes);
        let spent_count = read_count(&mut reader, MIN_SPENT_COIN_SIZE_BYTES)?;
        let mut spent_coins = Vec::with_capacity(spent_count);
        for _ in 0..spent_count {
            spent_coins.push(decode_coin(&mut reader)?);
        }
        let replaced_count = read_count(&mut reader, MIN_REPLACED_COIN_SIZE_BYTES)?;
        let mut replaced_coins = Vec::with_capacity(replaced_count);
        for _ in 0..replaced_count {
            replaced_coins.push(decode_replaced_coin(&mut reader)?);
        }
        let trailing = reader.unread_byte_count();
        if trailing > 0 {
            return Err(UndoDecodeError::TrailingBytes { count: trailing });
        }
        Ok(BlockUndo {
            spent_coins,
            replaced_coins,
        })
    }
}

fn write_count(bytes: &mut Vec<u8>, count: usize) {
    let count_as_u64 = u64::try_from(count).unwrap_or(u64::MAX);
    write_compact_size(bytes, count_as_u64);
}

fn encode_coin(bytes: &mut Vec<u8>, coin: &Coin) {
    let height_and_flag = u64::from(coin.height) * 2 + u64::from(coin.is_coinbase);
    write_compact_size(bytes, height_and_flag);
    write_compact_size(bytes, coin.amount_sats);
    write_count(bytes, coin.script_pubkey.len());
    bytes.extend_from_slice(&coin.script_pubkey);
}

/// A count of elements of at least `min_element_size_bytes` each, checked against the bytes left
/// before the caller reserves room for them.
fn read_count(
    reader: &mut ByteReader<'_>,
    min_element_size_bytes: usize,
) -> Result<usize, UndoDecodeError> {
    let count = reader
        .read_compact_size()
        .map_err(UndoDecodeError::Decode)?;
    let bytes_left = reader.unread_byte_count();
    let most_elements = bytes_left / min_element_size_bytes;
    let fitting_count = usize::try_from(count)
        .ok()
        .filter(|element_count| *element_count <= most_elements);
    fitting_count.ok_or(UndoDecodeError::CountAboveBytesLeft { count, bytes_left })
}

fn decode_coin(reader: &mut ByteReader<'_>) -> Result<Coin, UndoDecodeError> {
    let height_and_flag = reader
        .read_compact_size()
        .map_err(UndoDecodeError::Decode)?;
    let height =
        u32::try_from(height_and_flag >> 1).map_err(|_| UndoDecodeError::HeightOutOfRange {
            encoded: height_and_flag,
        })?;
    let is_coinbase = height_and_flag & COINBASE_FLAG == COINBASE_FLAG;
    let amount_sats = reader
        .read_compact_size()
        .map_err(UndoDecodeError::Decode)?;
    if amount_sats > MAX_MONEY_SATS {
        return Err(UndoDecodeError::AmountOutOfRange { amount_sats });
    }
    let script_length = reader
        .read_compact_size()
        .map_err(UndoDecodeError::Decode)?;
    let fitting_length = usize::try_from(script_length)
        .ok()
        .filter(|length| *length <= MAX_SCRIPT_SIZE_BYTES);
    let Some(script_length_bytes) = fitting_length else {
        return Err(UndoDecodeError::ScriptTooLong {
            length_bytes: script_length,
        });
    };
    let script = reader
        .read_bytes(script_length_bytes)
        .map_err(UndoDecodeError::Decode)?;
    Ok(Coin {
        height,
        is_coinbase,
        amount_sats,
        script_pubkey: script.into(),
    })
}

fn decode_replaced_coin(reader: &mut ByteReader<'_>) -> Result<(OutPoint, Coin), UndoDecodeError> {
    let txid = reader.read_array().map_err(UndoDecodeError::Decode)?;
    let output_index = reader.read_u32_le().map_err(UndoDecodeError::Decode)?;
    let coin = decode_coin(reader)?;
    Ok((OutPoint { txid, output_index }, coin))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;
    use bitcoin2050_utxo_store::{BlockChanges, Coin, OutPoint, SpentCoins, TransactionChanges};

    use super::{
        BlockUndo, MAX_COMPACT_SIZE_BYTES, MAX_MONEY_SATS, MOST_COIN_FIELDS_BYTES, UndoDecodeError,
        UndoMismatch,
    };

    fn coin(height: u32, amount_sats: u64) -> Coin {
        Coin {
            height,
            is_coinbase: height.is_multiple_of(2),
            amount_sats,
            script_pubkey: vec![0x51; usize::try_from(height % 40).unwrap()].into(),
        }
    }

    fn outpoint(seed: u8) -> OutPoint {
        OutPoint {
            txid: [seed; 32],
            output_index: u32::from(seed),
        }
    }

    fn sample_undo() -> BlockUndo {
        BlockUndo {
            spent_coins: vec![coin(0, 0), coin(17, 5_000), coin(u32::MAX, MAX_MONEY_SATS)],
            replaced_coins: vec![(outpoint(9), coin(91_842, 50))],
        }
    }

    #[test]
    fn passing_undo_data_decodes_to_what_was_encoded() {
        let undo = sample_undo();

        let decoded = BlockUndo::decode(&undo.encode()).unwrap();

        assert_eq!(decoded, undo);
    }

    #[test]
    fn inverse_spent_coins_go_to_undo_data_and_back_with_the_blocks_outpoints() {
        let spent = SpentCoins {
            spent: vec![(outpoint(1), coin(3, 30)), (outpoint(2), coin(4, 40))],
            replaced: Vec::new(),
        };
        let changes = BlockChanges {
            transactions: vec![
                TransactionChanges::default(),
                TransactionChanges {
                    spent: vec![outpoint(1), outpoint(2)],
                    created: Vec::new(),
                },
            ],
        };

        let undo = BlockUndo::from_spent_coins(&spent);

        assert_eq!(undo.into_spent_coins(&changes).unwrap(), spent);
    }

    /// Encoded where they are, the coins a block spent give the bytes of their undo data, in the room
    /// foreseen for them.
    #[test]
    fn derived_spent_coins_encode_in_place_as_their_undo_data_do() {
        let mut largest = coin(u32::MAX >> 1, MAX_MONEY_SATS);
        largest.script_pubkey = vec![0x51; MAX_SCRIPT_SIZE_BYTES].into();
        let spent = SpentCoins {
            spent: vec![(outpoint(1), coin(3, 30)), (outpoint(2), largest)],
            replaced: vec![(outpoint(9), coin(5, 50))],
        };

        let encoded = BlockUndo::encode_spent_coins(&spent);

        assert_eq!(encoded, BlockUndo::from_spent_coins(&spent).encode());
        let only_spent = SpentCoins {
            replaced: Vec::new(),
            ..spent
        };
        let encoded_only_spent = BlockUndo::encode_spent_coins(&only_spent);
        let scripts_bytes: usize = only_spent
            .spent
            .iter()
            .map(|(_, spent_coin)| spent_coin.script_pubkey.len())
            .sum();
        let most_bytes = 2 * MAX_COMPACT_SIZE_BYTES + 2 * MOST_COIN_FIELDS_BYTES + scripts_bytes;
        assert!(encoded_only_spent.len() <= most_bytes);
        assert_eq!(encoded_only_spent.capacity(), most_bytes);
    }

    #[test]
    fn breaking_undo_data_for_another_number_of_inputs_is_refused() {
        let changes = BlockChanges {
            transactions: vec![TransactionChanges {
                spent: vec![outpoint(1)],
                created: Vec::new(),
            }],
        };

        let refusal = BlockUndo::default().into_spent_coins(&changes).unwrap_err();

        assert_eq!(
            refusal,
            UndoMismatch {
                spent_by_block: 1,
                held_by_undo: 0
            }
        );
    }

    #[test]
    fn breaking_a_count_above_the_bytes_left_is_refused_before_reserving() {
        let bytes = [0xfe, 0xff, 0xff, 0xff, 0x7f, 0x00];

        let refusal = BlockUndo::decode(&bytes).unwrap_err();

        assert_eq!(
            refusal,
            UndoDecodeError::CountAboveBytesLeft {
                count: 0x7fff_ffff,
                bytes_left: 1
            }
        );
    }

    #[test]
    fn breaking_a_script_longer_than_a_coin_can_hold_is_refused() {
        let mut bytes = vec![0x01, 0x02, 0x05, 0xfd];
        let too_long = u16::try_from(MAX_SCRIPT_SIZE_BYTES + 1).unwrap();
        bytes.extend_from_slice(&too_long.to_le_bytes());

        let refusal = BlockUndo::decode(&bytes).unwrap_err();

        assert_eq!(
            refusal,
            UndoDecodeError::ScriptTooLong {
                length_bytes: u64::from(too_long)
            }
        );
    }

    #[test]
    fn breaking_an_amount_above_the_money_supply_is_refused() {
        let mut bytes = vec![0x01, 0x02, 0xff];
        bytes.extend_from_slice(&(MAX_MONEY_SATS + 1).to_le_bytes());
        bytes.extend_from_slice(&[0x00, 0x00]);

        let refusal = BlockUndo::decode(&bytes).unwrap_err();

        assert_eq!(
            refusal,
            UndoDecodeError::AmountOutOfRange {
                amount_sats: MAX_MONEY_SATS + 1
            }
        );
    }

    #[test]
    fn neutral_an_empty_block_has_two_zero_counts_and_nothing_else() {
        assert_eq!(BlockUndo::default().encode(), vec![0x00, 0x00]);
    }

    /// Every truncation of a valid record is refused, never accepted as a shorter one.
    #[test]
    fn derived_every_truncation_of_a_record_is_refused() {
        let bytes = sample_undo().encode();

        for kept_length in 0..bytes.len() {
            assert!(BlockUndo::decode(&bytes[..kept_length]).is_err());
        }
    }
}
