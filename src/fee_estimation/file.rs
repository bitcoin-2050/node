//! The estimator's file, read back as data nobody vouches for: every count is bounded before memory
//! is reserved.

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::block_policy::BlockPolicyFileParts;
use super::buckets::FeeRateBuckets;
use super::confirm_stats::{ConfirmStats, StoredAverages};
use super::mempool_policy::{MEMPOOL_HEALTH_WINDOW_BLOCKS, MinedBlockStats};

/// The format written, and the only one read.
pub const BLOCK_POLICY_FILE_VERSION: i32 = 309_900;
/// The mempool estimator's format.
pub const MEMPOOL_ESTIMATOR_FILE_VERSION: i32 = 1;
/// The most buckets a file may hold (`Read`: "between 2 and 1000").
const MAX_FILE_BUCKETS: usize = 1_000;
/// The most confirmations a horizon may track: one week of blocks ("between 1 and 1008").
const MAX_FILE_CONFIRMS: u64 = 6 * 24 * 7;
/// The largest `CompactSize` the node reads.
const MAX_COMPACT_SIZE: u64 = 0x0200_0000;
/// The bit patterns written apart.
const SIGN_BIT: u64 = 0x8000_0000_0000_0000;
const EXPONENT_BITS: u64 = 0x7ff0_0000_0000_0000;
const MANTISSA_BITS: u64 = 0x000f_ffff_ffff_ffff;
const CANONICAL_NAN_BITS: u64 = 0x7ff8_0000_0000_0000;
/// The warning for a window longer than six blocks.
const TOO_MANY_MINED_BLOCKS: &str = "the file is about more than the last six blocks";

/// Why a file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EstimatesFileError {
    /// It ends before a field.
    Truncated,
    /// A `CompactSize` is not minimal, or above the limit.
    BadCompactSize,
    /// A rule of the reader refuses it, with the message.
    Corrupt(&'static str),
    /// The version is not the one read, with the message.
    Version(String),
}

impl std::fmt::Display for EstimatesFileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EstimatesFileError::Truncated => formatter.write_str("the file ends early"),
            EstimatesFileError::BadCompactSize => {
                formatter.write_str("non-canonical or oversized CompactSize")
            }
            EstimatesFileError::Corrupt(message) => formatter.write_str(message),
            EstimatesFileError::Version(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for EstimatesFileError {}

/// The IEEE 754 value of the bits, every NaN read as the quiet one.
#[must_use]
pub fn decode_double(bits: u64) -> f64 {
    let magnitude = bits & !SIGN_BIT;
    let is_nan = magnitude & EXPONENT_BITS == EXPONENT_BITS && magnitude & MANTISSA_BITS != 0;
    if is_nan {
        return f64::from_bits(CANONICAL_NAN_BITS);
    }
    f64::from_bits(bits)
}

/// The IEEE 754 bits, every NaN written as the positive quiet one.
#[must_use]
pub fn encode_double(value: f64) -> u64 {
    if value.is_nan() {
        return CANONICAL_NAN_BITS;
    }
    value.to_bits()
}

/// Reads fields from the front of a file.
struct FieldReader<'bytes> {
    remaining: &'bytes [u8],
}

impl FieldReader<'_> {
    fn take<const SIZE: usize>(&mut self) -> Result<[u8; SIZE], EstimatesFileError> {
        let (head, tail) = self
            .remaining
            .split_first_chunk::<SIZE>()
            .ok_or(EstimatesFileError::Truncated)?;
        self.remaining = tail;
        Ok(*head)
    }

    fn signed_32(&mut self) -> Result<i32, EstimatesFileError> {
        Ok(i32::from_le_bytes(self.take::<4>()?))
    }

    fn unsigned_32(&mut self) -> Result<u32, EstimatesFileError> {
        Ok(u32::from_le_bytes(self.take::<4>()?))
    }

    fn unsigned_64(&mut self) -> Result<u64, EstimatesFileError> {
        Ok(u64::from_le_bytes(self.take::<8>()?))
    }

    fn double(&mut self) -> Result<f64, EstimatesFileError> {
        Ok(decode_double(self.unsigned_64()?))
    }

    /// A size in its shortest form only, and bounded.
    fn compact_size(&mut self) -> Result<u64, EstimatesFileError> {
        let [first] = self.take::<1>()?;
        let (value, smallest) = match first {
            0xfd => (u64::from(u16::from_le_bytes(self.take::<2>()?)), 0xfd),
            0xfe => (u64::from(u32::from_le_bytes(self.take::<4>()?)), 0x1_0000),
            0xff => (u64::from_le_bytes(self.take::<8>()?), 0x1_0000_0000),
            single => return Ok(u64::from(single)),
        };
        if value < smallest || value > MAX_COMPACT_SIZE {
            return Err(EstimatesFileError::BadCompactSize);
        }
        Ok(value)
    }

    /// A vector's count, refused above `limit` before anything is allocated.
    fn count_at_most(
        &mut self,
        limit: usize,
        refusal: &'static str,
    ) -> Result<usize, EstimatesFileError> {
        let count = self.compact_size()?;
        let count =
            usize::try_from(count).map_err(|_overflow| EstimatesFileError::Corrupt(refusal))?;
        if count > limit {
            return Err(EstimatesFileError::Corrupt(refusal));
        }
        Ok(count)
    }

    /// A vector of exactly `expected` doubles.
    fn doubles_exactly(
        &mut self,
        expected: usize,
        refusal: &'static str,
    ) -> Result<Vec<f64>, EstimatesFileError> {
        let count = self.count_at_most(expected, refusal)?;
        if count != expected {
            return Err(EstimatesFileError::Corrupt(refusal));
        }
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(self.double()?);
        }
        Ok(values)
    }
}

/// Appends fields.
#[derive(Default)]
struct FieldWriter {
    bytes: Vec<u8>,
}

impl FieldWriter {
    fn compact_size(&mut self, count: usize) {
        let value = u64::try_from(count).unwrap_or(u64::MAX);
        match value {
            0..=0xfc => self.bytes.push(u8::try_from(value).unwrap_or(0xfc)),
            0xfd..=0xffff => {
                self.bytes.push(0xfd);
                self.bytes
                    .extend_from_slice(&u16::try_from(value).unwrap_or(u16::MAX).to_le_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                self.bytes.push(0xfe);
                self.bytes
                    .extend_from_slice(&u32::try_from(value).unwrap_or(u32::MAX).to_le_bytes());
            }
            _ => {
                self.bytes.push(0xff);
                self.bytes.extend_from_slice(&value.to_le_bytes());
            }
        }
    }

    fn doubles(&mut self, values: &[f64]) {
        self.compact_size(values.len());
        for value in values {
            self.bytes
                .extend_from_slice(&encode_double(*value).to_le_bytes());
        }
    }

    fn rows(&mut self, rows: &[Vec<f64>]) {
        self.compact_size(rows.len());
        for row in rows {
            self.doubles(row);
        }
    }
}

/// The block policy file of `parts`.
#[must_use]
pub fn encode_block_policy_file(parts: &BlockPolicyFileParts) -> Vec<u8> {
    let mut writer = FieldWriter::default();
    writer
        .bytes
        .extend_from_slice(&BLOCK_POLICY_FILE_VERSION.to_le_bytes());
    writer
        .bytes
        .extend_from_slice(&parts.best_seen_height.to_le_bytes());
    writer
        .bytes
        .extend_from_slice(&parts.historical_first.to_le_bytes());
    writer
        .bytes
        .extend_from_slice(&parts.historical_best.to_le_bytes());
    writer.doubles(parts.buckets.bounds());
    for stats in [&parts.medium, &parts.short, &parts.long] {
        encode_confirm_stats(&mut writer, stats);
    }
    writer.bytes
}

fn encode_confirm_stats(writer: &mut FieldWriter, stats: &ConfirmStats) {
    writer
        .bytes
        .extend_from_slice(&encode_double(stats.decay).to_le_bytes());
    writer.bytes.extend_from_slice(&stats.scale.to_le_bytes());
    writer.doubles(&stats.fee_rate_average);
    writer.doubles(&stats.transaction_count_average);
    writer.rows(&stats.confirmed_average);
    writer.rows(&stats.failed_average);
}

/// The block policy file read back.
///
/// # Errors
///
/// [`EstimatesFileError`] with the reason.
pub fn decode_block_policy_file(bytes: &[u8]) -> Result<BlockPolicyFileParts, EstimatesFileError> {
    let mut reader = FieldReader { remaining: bytes };
    let version = reader.signed_32()?;
    if version > BLOCK_POLICY_FILE_VERSION {
        return Err(EstimatesFileError::Version(format!(
            "File version ({version}) too high to be read."
        )));
    }
    if version < BLOCK_POLICY_FILE_VERSION {
        return Err(EstimatesFileError::Version(format!(
            "File version ({version}) incompatible: Too old to be read"
        )));
    }
    let best_seen_height = reader.unsigned_32()?;
    let historical_first = reader.unsigned_32()?;
    let historical_best = reader.unsigned_32()?;
    if historical_first > historical_best || historical_best > best_seen_height {
        return Err(EstimatesFileError::Corrupt(
            "the file is damaged: its first, its last and its best block are in no order",
        ));
    }
    let bucket_bounds = read_bucket_bounds(&mut reader)?;
    let bucket_count = bucket_bounds.len();
    let medium = decode_confirm_stats(&mut reader, bucket_count)?;
    let short = decode_confirm_stats(&mut reader, bucket_count)?;
    let long = decode_confirm_stats(&mut reader, bucket_count)?;
    Ok(BlockPolicyFileParts {
        best_seen_height,
        historical_first,
        historical_best,
        buckets: FeeRateBuckets::from_bounds(bucket_bounds),
        medium,
        short,
        long,
    })
}

fn read_bucket_bounds(reader: &mut FieldReader<'_>) -> Result<Vec<f64>, EstimatesFileError> {
    const REFUSAL: &str =
        "the file is damaged: it has less than 2 ranges of fee rates, or more than 1000";
    let count = reader.count_at_most(MAX_FILE_BUCKETS, REFUSAL)?;
    if count <= 1 {
        return Err(EstimatesFileError::Corrupt(REFUSAL));
    }
    let mut bounds = Vec::with_capacity(count);
    for _ in 0..count {
        bounds.push(reader.double()?);
    }
    Ok(bounds)
}

/// Reads one horizon, every count checked.
fn decode_confirm_stats(
    reader: &mut FieldReader<'_>,
    bucket_count: usize,
) -> Result<ConfirmStats, EstimatesFileError> {
    let decay = reader.double()?;
    if decay <= 0.0 || decay >= 1.0 || decay.is_nan() {
        return Err(EstimatesFileError::Corrupt(
            "the file is damaged: the past counts for all or for nothing",
        ));
    }
    let scale = reader.unsigned_32()?;
    if scale == 0 {
        return Err(EstimatesFileError::Corrupt(
            "the file is damaged: no block is counted",
        ));
    }
    let fee_rate_average = reader.doubles_exactly(
        bucket_count,
        "the file is damaged: a fee rate is missing for a range",
    )?;
    let transaction_count_average = reader.doubles_exactly(
        bucket_count,
        "the file is damaged: a number of payments is missing for a range",
    )?;
    let confirmed_average = read_period_rows(reader, scale, bucket_count)?;
    let failed_average = read_failure_rows(reader, confirmed_average.len(), bucket_count)?;
    Ok(ConfirmStats::from_averages(StoredAverages {
        decay,
        scale,
        fee_rate_average,
        transaction_count_average,
        confirmed_average,
        failed_average,
    }))
}

/// Between 1 and 1,008 confirmations over `scale`, each row a bucket count.
fn read_period_rows(
    reader: &mut FieldReader<'_>,
    scale: u32,
    bucket_count: usize,
) -> Result<Vec<Vec<f64>>, EstimatesFileError> {
    const REFUSAL: &str =
        "the file is damaged: it counts none of the next 1008 blocks, or more than that";
    let largest_period_count = usize::try_from(MAX_FILE_CONFIRMS / u64::from(scale)).unwrap_or(0);
    let period_count = reader.count_at_most(largest_period_count, REFUSAL)?;
    if period_count == 0 {
        return Err(EstimatesFileError::Corrupt(REFUSAL));
    }
    let mut rows = Vec::with_capacity(period_count);
    for _ in 0..period_count {
        rows.push(reader.doubles_exactly(
            bucket_count,
            "the file is damaged: a number of payments confirmed is missing for a range",
        )?);
    }
    Ok(rows)
}

/// As many rows.
fn read_failure_rows(
    reader: &mut FieldReader<'_>,
    period_count: usize,
    bucket_count: usize,
) -> Result<Vec<Vec<f64>>, EstimatesFileError> {
    const REFUSAL: &str =
        "the file is damaged: it does not count failures over as many blocks as payments confirmed";
    let count = reader.count_at_most(period_count, REFUSAL)?;
    if count != period_count {
        return Err(EstimatesFileError::Corrupt(REFUSAL));
    }
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        rows.push(reader.doubles_exactly(
            bucket_count,
            "the file is damaged: a number of failures is missing for a range",
        )?);
    }
    Ok(rows)
}

/// The mempool estimator's file: the version, the window's blocks, the tip they end at.
#[must_use]
pub fn encode_mempool_estimator_file(mined_blocks: &[MinedBlockStats], tip: &BlockHash) -> Vec<u8> {
    let mut writer = FieldWriter::default();
    writer
        .bytes
        .extend_from_slice(&MEMPOOL_ESTIMATOR_FILE_VERSION.to_le_bytes());
    writer.compact_size(mined_blocks.len());
    for block in mined_blocks {
        writer.bytes.extend_from_slice(&block.height.to_le_bytes());
        writer
            .bytes
            .extend_from_slice(&block.removed_weight_units.to_le_bytes());
        writer
            .bytes
            .extend_from_slice(&block.block_weight_units.to_le_bytes());
    }
    writer.bytes.extend_from_slice(tip.as_hash().as_bytes());
    writer.bytes
}

/// The mempool estimator's file read back: the version, at most six consecutive blocks, the tip.
/// Whether the window ends at the node's tip is the caller's check.
///
/// # Errors
///
/// [`EstimatesFileError`].
pub fn decode_mempool_estimator_file(
    bytes: &[u8],
) -> Result<(Vec<MinedBlockStats>, BlockHash), EstimatesFileError> {
    let mut reader = FieldReader { remaining: bytes };
    let version = reader.signed_32()?;
    if version != MEMPOOL_ESTIMATOR_FILE_VERSION {
        return Err(EstimatesFileError::Version(
            "file version not supported".to_owned(),
        ));
    }
    // The node reads the whole vector, then the tip, before checking the count; a longer vector is
    // refused either way, so it is refused before any allocation here.
    let count = reader.count_at_most(MEMPOOL_HEALTH_WINDOW_BLOCKS, TOO_MANY_MINED_BLOCKS)?;
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        blocks.push(MinedBlockStats {
            height: reader.unsigned_64()?,
            removed_weight_units: reader.unsigned_64()?,
            block_weight_units: reader.unsigned_64()?,
        });
    }
    let tip = BlockHash::from_hash(Hash256::from_bytes(reader.take::<32>()?));
    for pair in blocks.windows(2) {
        let [earlier, later] = pair else {
            continue;
        };
        if later.height != earlier.height.saturating_add(1) {
            return Err(EstimatesFileError::Corrupt(
                "Non-consecutive block heights read",
            ));
        }
    }
    Ok((blocks, tip))
}
