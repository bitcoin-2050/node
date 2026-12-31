//! The wallet records, key and value at the byte.

use std::fmt;

use bitcoin2050_primitives::{
    ByteReader, DecodeError, OutPoint, Transaction, TransactionEncoding, Txid,
};

use crate::wallet::descriptor::OutputType;
use crate::wallet::hashes::double_sha256;
use crate::wallet::keys::extended::ExtendedPublicKey;
use crate::wallet::keys::{PrivateKey, PublicKey, SECRET_KEY_BYTES};
use crate::wallet::serialize::{
    read_var_bytes, read_var_string, write_compact_size, write_var_bytes,
};

/// The record prefixes (`DBKeys`).
pub mod prefix {
    /// `version`: the client version that last wrote the wallet.
    pub const VERSION: &str = "version";
    /// `flags`: the wallet's flags.
    pub const FLAGS: &str = "flags";
    /// `walletdescriptor`: a descriptor and its range.
    pub const DESCRIPTOR: &str = "walletdescriptor";
    /// `walletdescriptorkey`: a descriptor's private key.
    pub const DESCRIPTOR_KEY: &str = "walletdescriptorkey";
    /// `walletdescriptorckey`: a descriptor's encrypted private key.
    pub const DESCRIPTOR_CRYPTED_KEY: &str = "walletdescriptorckey";
    /// `walletdescriptorcache`: a cached extended public key.
    pub const DESCRIPTOR_CACHE: &str = "walletdescriptorcache";
    /// `walletdescriptorlhcache`: a cached last hardened extended public key.
    pub const DESCRIPTOR_LAST_HARDENED_CACHE: &str = "walletdescriptorlhcache";
    /// `activeexternalspk`: the active receiving descriptor of a type.
    pub const ACTIVE_EXTERNAL: &str = "activeexternalspk";
    /// `activeinternalspk`: the active change descriptor of a type.
    pub const ACTIVE_INTERNAL: &str = "activeinternalspk";
    /// `name`: an address book label.
    pub const NAME: &str = "name";
    /// `purpose`: an address book purpose.
    pub const PURPOSE: &str = "purpose";
    /// `tx`: a wallet transaction.
    pub const TRANSACTION: &str = "tx";
    /// `wtxvariant`: one witness variant of a wallet transaction.
    pub const TRANSACTION_VARIANT: &str = "wtxvariant";
    /// `orderposnext`: the next transaction order position.
    pub const ORDER_POSITION_NEXT: &str = "orderposnext";
    /// `lockedutxo`: a coin locked persistently.
    pub const LOCKED_OUTPUT: &str = "lockedutxo";
    /// `mkey`: an encrypted master key.
    pub const MASTER_KEY: &str = "mkey";
    /// `destdata`: what a legacy wallet wrote about an address besides its label.
    pub const ADDRESS_DATA: &str = "destdata";
    /// `bestblock`: written empty.
    pub const BEST_BLOCK: &str = "bestblock";
    /// `bestblock_nomerkle`: the locator of the last block processed.
    pub const BEST_BLOCK_NO_MERKLE: &str = "bestblock_nomerkle";
}

/// The client version the node writes in `version` (`CLIENT_VERSION`, 32.1.0).
pub const CLIENT_VERSION: i32 = crate::interfaces_version::INTERFACES_VERSION;
/// The version a block locator is written with.
const LOCATOR_VERSION: i32 = 70_016;
/// The `'1'` the node writes as the value of a locked coin.
const LOCKED_OUTPUT_VALUE: u8 = b'1';
/// Bytes of a descriptor ID and of a hash.
const HASH_BYTES: usize = 32;
/// The most bytes that a length takes before what it counts (a compact size).
const MOST_LENGTH_BYTES: usize = 9;

/// Why a record did not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    /// The key or the value is cut short or malformed.
    Malformed {
        /// The record's prefix.
        prefix: String,
    },
    /// A private key does not match its public key or its checksum.
    KeyMismatch,
    /// A transaction is not the one that the key of its record names: the disk changed it.
    AnotherTransaction,
}

impl fmt::Display for RecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordError::Malformed { prefix } => {
                write!(formatter, "a `{prefix}` record is cut short or malformed")
            }
            RecordError::KeyMismatch => {
                formatter.write_str("a private key does not match its public key or its checksum")
            }
            RecordError::AnotherTransaction => {
                formatter.write_str("a transaction is not the one that the key of its record names")
            }
        }
    }
}

impl std::error::Error for RecordError {}

fn malformed(prefix: &str) -> RecordError {
    RecordError::Malformed {
        prefix: prefix.to_owned(),
    }
}

/// A record's key: the string prefix, then its identifying fields.
#[must_use]
pub fn record_key(prefix: &str, suffix: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + 1 + suffix.len());
    write_var_bytes(&mut key, prefix.as_bytes());
    key.extend_from_slice(suffix);
    key
}

/// The prefix of a record's key and the rest of the key; `None` when the key does not start with a
/// string.
#[must_use]
pub fn split_key(key: &[u8]) -> Option<(String, &[u8])> {
    let mut reader = ByteReader::new(key);
    let prefix_bytes = read_var_bytes(&mut reader).ok()?;
    let prefix_text = String::from_utf8(prefix_bytes.to_vec()).ok()?;
    let consumed = reader.consumed_bytes();
    Some((prefix_text, key.get(consumed..)?))
}

/// Reads a whole value with `read`, which must consume every byte.
fn read_whole<T>(
    bytes: &[u8],
    prefix: &str,
    read: impl FnOnce(&mut ByteReader<'_>) -> Result<T, DecodeError>,
) -> Result<T, RecordError> {
    let mut reader = ByteReader::new(bytes);
    let value = read(&mut reader).map_err(|_| malformed(prefix))?;
    reader.expect_end().map_err(|_| malformed(prefix))?;
    Ok(value)
}

/// A descriptor ID: SHA-256 of its compatible string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DescriptorId(pub [u8; HASH_BYTES]);

impl DescriptorId {
    /// The ID as the node prints it (bytes reversed).
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut reversed = self.0;
        reversed.reverse();
        crate::wallet::descriptor::display::hex_of(&reversed)
    }
}

/// A `walletdescriptor` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDescriptor {
    /// The descriptor's public string with its checksum (`ToString`).
    pub text: String,
    /// When it was created or imported, in seconds since 1970.
    pub creation_time: u64,
    /// The next position to hand out.
    pub next_index: i32,
    /// The first position of the range.
    pub range_start: i32,
    /// One past the last position derived.
    pub range_end: i32,
}

impl StoredDescriptor {
    /// The record's value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut value = Vec::new();
        write_var_bytes(&mut value, self.text.as_bytes());
        value.extend_from_slice(&self.creation_time.to_le_bytes());
        value.extend_from_slice(&self.next_index.to_le_bytes());
        value.extend_from_slice(&self.range_start.to_le_bytes());
        value.extend_from_slice(&self.range_end.to_le_bytes());
        value
    }

    /// The value of a record.
    ///
    /// # Errors
    ///
    /// [`RecordError::Malformed`].
    pub fn decode(bytes: &[u8]) -> Result<StoredDescriptor, RecordError> {
        let read = |reader: &mut ByteReader<'_>| -> Result<Option<StoredDescriptor>, DecodeError> {
            let text = read_var_string(reader)?;
            let creation_time = reader.read_u64_le()?;
            let next_index = reader.read_i32_le()?;
            let range_start = reader.read_i32_le()?;
            let range_end = reader.read_i32_le()?;
            Ok(text.map(|text| StoredDescriptor {
                text,
                creation_time,
                next_index,
                range_start,
                range_end,
            }))
        };
        read_whole(bytes, prefix::DESCRIPTOR, read)?.ok_or_else(|| malformed(prefix::DESCRIPTOR))
    }
}

/// The key of a record about a descriptor and one of its keys.
#[must_use]
pub fn descriptor_key_record_key(
    record_prefix: &str,
    descriptor_id: &DescriptorId,
    public_key: &PublicKey,
) -> Vec<u8> {
    let mut suffix = descriptor_id.0.to_vec();
    write_var_bytes(&mut suffix, &public_key.to_bytes());
    record_key(record_prefix, &suffix)
}

/// The descriptor ID and public key of a `walletdescriptorkey` or `walletdescriptorckey` key's
/// suffix.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_descriptor_key_suffix(
    suffix: &[u8],
    record_prefix: &str,
) -> Result<(DescriptorId, PublicKey), RecordError> {
    let read = |reader: &mut ByteReader<'_>| -> Result<([u8; HASH_BYTES], Vec<u8>), DecodeError> {
        let descriptor_id = reader.read_array::<HASH_BYTES>()?;
        let key_bytes = read_var_bytes(reader)?.to_vec();
        Ok((descriptor_id, key_bytes))
    };
    let (descriptor_id, key_bytes) = read_whole(suffix, record_prefix, read)?;
    let public_key = PublicKey::from_slice(&key_bytes).ok_or_else(|| malformed(record_prefix))?;
    Ok((DescriptorId(descriptor_id), public_key))
}

/// The DER private key the node stores (SEC 1 `ECPrivateKey` with the curve's explicit parameters),
/// wiped by the caller's buffer.
#[must_use]
pub fn private_key_der(private_key: &PrivateKey) -> zeroize::Zeroizing<Vec<u8>> {
    der::encode(private_key)
}

/// A `walletdescriptorkey` value: the DER private key, then the double SHA-256 of the public key's
/// bytes followed by the DER key's.
#[must_use]
pub fn encode_descriptor_key_value(
    public_key: &PublicKey,
    private_key: &PrivateKey,
) -> zeroize::Zeroizing<Vec<u8>> {
    let der_key = private_key_der(private_key);
    let checksum = key_pair_checksum(public_key, &der_key);
    // All its room at once: a value that grew would leave the key in the place that it had before.
    let size_bytes = MOST_LENGTH_BYTES + der_key.len() + checksum.len();
    let mut value = zeroize::Zeroizing::new(Vec::with_capacity(size_bytes));
    write_var_bytes(&mut value, &der_key);
    value.extend_from_slice(&checksum);
    value
}

/// The checksum of a key pair (`Hash(pubkey, privkey)`): the double SHA-256 of the public key's
/// bytes then the DER private key's, without lengths.
fn key_pair_checksum(public_key: &PublicKey, der_key: &[u8]) -> [u8; HASH_BYTES] {
    let mut hashed = zeroize::Zeroizing::new(public_key.to_bytes());
    hashed.extend_from_slice(der_key);
    double_sha256(&hashed)
}

/// The private key of a `walletdescriptorkey` value, checked against its checksum and its public
/// key (which recomputes `Hash(pubkey, pkey)`).
///
/// # Errors
///
/// [`RecordError`].
pub fn decode_descriptor_key_value(
    bytes: &[u8],
    public_key: &PublicKey,
) -> Result<PrivateKey, RecordError> {
    let read = |reader: &mut ByteReader<'_>| -> Result<(Vec<u8>, [u8; HASH_BYTES]), DecodeError> {
        let der_key = read_var_bytes(reader)?.to_vec();
        let checksum = reader.read_array::<HASH_BYTES>()?;
        Ok((der_key, checksum))
    };
    let (der_key, checksum) = read_whole(bytes, prefix::DESCRIPTOR_KEY, read)?;
    let der_key = zeroize::Zeroizing::new(der_key);
    if key_pair_checksum(public_key, &der_key) != checksum {
        return Err(RecordError::KeyMismatch);
    }
    let private_key =
        der::decode(&der_key, public_key.is_compressed()).ok_or(RecordError::KeyMismatch)?;
    if private_key.public_key() != *public_key {
        return Err(RecordError::KeyMismatch);
    }
    Ok(private_key)
}

/// The private key of a `key` record of a legacy wallet, checked against its public key: the DER key, then the checksum that the oldest
/// wallets did not write.
///
/// # Errors
///
/// [`RecordError`].
pub fn decode_legacy_key_value(
    bytes: &[u8],
    public_key: &PublicKey,
) -> Result<PrivateKey, RecordError> {
    const LEGACY_KEY: &str = "key";
    let mut reader = ByteReader::new(bytes);
    let der_key = read_var_bytes(&mut reader).map_err(|_| malformed(LEGACY_KEY))?;
    if reader.unread_byte_count() > 0 {
        let checksum = reader
            .read_array::<HASH_BYTES>()
            .map_err(|_| malformed(LEGACY_KEY))?;
        if key_pair_checksum(public_key, der_key) != checksum {
            return Err(RecordError::KeyMismatch);
        }
    }
    let private_key =
        der::decode(der_key, public_key.is_compressed()).ok_or(RecordError::KeyMismatch)?;
    if private_key.public_key() != *public_key {
        return Err(RecordError::KeyMismatch);
    }
    Ok(private_key)
}

/// The key of a cache record: `walletdescriptorcache` or `walletdescriptorlhcache`, the descriptor,
/// the key expression's index, and for a derived key its position.
#[must_use]
pub fn cache_record_key(
    record_prefix: &str,
    descriptor_id: &DescriptorId,
    key_index: u32,
    position: Option<u32>,
) -> Vec<u8> {
    let mut suffix = descriptor_id.0.to_vec();
    suffix.extend_from_slice(&key_index.to_le_bytes());
    if let Some(position) = position {
        suffix.extend_from_slice(&position.to_le_bytes());
    }
    record_key(record_prefix, &suffix)
}

/// The descriptor, key index and position (for a derived key) of a cache record's key.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_cache_suffix(
    suffix: &[u8],
    record_prefix: &str,
) -> Result<(DescriptorId, u32, Option<u32>), RecordError> {
    let read =
        |reader: &mut ByteReader<'_>| -> Result<([u8; HASH_BYTES], u32, Option<u32>), DecodeError> {
            let descriptor_id = reader.read_array::<HASH_BYTES>()?;
            let key_index = reader.read_u32_le()?;
            let position = if reader.unread_byte_count() > 0 {
                Some(reader.read_u32_le()?)
            } else {
                None
            };
            Ok((descriptor_id, key_index, position))
        };
    let (descriptor_id, key_index, position) = read_whole(suffix, record_prefix, read)?;
    Ok((DescriptorId(descriptor_id), key_index, position))
}

/// A cache record's value: the 74-byte extended key behind its length.
#[must_use]
pub fn encode_cache_value(key: &ExtendedPublicKey) -> Vec<u8> {
    let mut value = Vec::new();
    write_var_bytes(&mut value, &key.to_unversioned_bytes());
    value
}

/// The extended key of a cache record's value.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_cache_value(
    bytes: &[u8],
    record_prefix: &str,
) -> Result<ExtendedPublicKey, RecordError> {
    let key_bytes = read_whole(bytes, record_prefix, |reader| {
        read_var_bytes(reader).map(<[u8]>::to_vec)
    })?;
    ExtendedPublicKey::from_unversioned_bytes(&key_bytes).ok_or_else(|| malformed(record_prefix))
}

/// The key of an active descriptor record.
#[must_use]
pub fn active_record_key(is_internal: bool, output_type: OutputType) -> Vec<u8> {
    let record_prefix = if is_internal {
        prefix::ACTIVE_INTERNAL
    } else {
        prefix::ACTIVE_EXTERNAL
    };
    record_key(record_prefix, &[output_type.record_number()])
}

/// The output type of an active descriptor record's key suffix.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_active_suffix(suffix: &[u8], record_prefix: &str) -> Result<OutputType, RecordError> {
    match suffix {
        [number] => OutputType::from_record_number(*number).ok_or_else(|| malformed(record_prefix)),
        _ => Err(malformed(record_prefix)),
    }
}

/// A 32-byte value (a descriptor ID or a hash).
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_hash_value(
    bytes: &[u8],
    record_prefix: &str,
) -> Result<[u8; HASH_BYTES], RecordError> {
    bytes.try_into().map_err(|_| malformed(record_prefix))
}

/// The key of an address book record (`name` or `purpose`).
#[must_use]
pub fn address_record_key(record_prefix: &str, address: &str) -> Vec<u8> {
    let mut suffix = Vec::new();
    write_var_bytes(&mut suffix, address.as_bytes());
    record_key(record_prefix, &suffix)
}

/// A value of raw bytes, behind their length: an encrypted key.
#[must_use]
pub fn encode_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    write_var_bytes(&mut value, bytes);
    value
}

/// A byte string value.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_bytes(bytes: &[u8], record_prefix: &str) -> Result<Vec<u8>, RecordError> {
    read_whole(bytes, record_prefix, |reader| {
        read_var_bytes(reader).map(<[u8]>::to_vec)
    })
}

/// A string value (labels, purposes, addresses in keys).
#[must_use]
pub fn encode_string(text: &str) -> Vec<u8> {
    let mut value = Vec::new();
    write_var_bytes(&mut value, text.as_bytes());
    value
}

/// A string value or key suffix.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_string(bytes: &[u8], record_prefix: &str) -> Result<String, RecordError> {
    read_whole(bytes, record_prefix, read_var_string)?.ok_or_else(|| malformed(record_prefix))
}

/// A little-endian integer value of `N` bytes.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_fixed<const N: usize>(
    bytes: &[u8],
    record_prefix: &str,
) -> Result<[u8; N], RecordError> {
    bytes.try_into().map_err(|_| malformed(record_prefix))
}

/// The key of a locked coin record.
#[must_use]
pub fn locked_output_key(outpoint: &OutPoint) -> Vec<u8> {
    let mut suffix = outpoint.txid.as_hash().as_bytes().to_vec();
    suffix.extend_from_slice(&outpoint.output_index.to_le_bytes());
    record_key(prefix::LOCKED_OUTPUT, &suffix)
}

/// The value of a locked coin record.
#[must_use]
pub fn locked_output_value() -> Vec<u8> {
    vec![LOCKED_OUTPUT_VALUE]
}

/// The coin of a locked coin record's key suffix.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_outpoint(suffix: &[u8], record_prefix: &str) -> Result<OutPoint, RecordError> {
    let read = |reader: &mut ByteReader<'_>| -> Result<OutPoint, DecodeError> {
        let txid_bytes = reader.read_array::<HASH_BYTES>()?;
        let output_index = reader.read_u32_le()?;
        Ok(OutPoint {
            txid: Txid::from_hash(bitcoin2050_primitives::Hash256::from_bytes(txid_bytes)),
            output_index,
        })
    };
    read_whole(suffix, record_prefix, read)
}

/// A block locator value: its dummy version, then its hashes.
#[must_use]
pub fn encode_locator(block_hashes: &[[u8; HASH_BYTES]]) -> Vec<u8> {
    let mut value = LOCATOR_VERSION.to_le_bytes().to_vec();
    write_compact_size(&mut value, block_hashes.len());
    for hash in block_hashes {
        value.extend_from_slice(hash);
    }
    value
}

/// The hashes of a block locator value.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_locator(bytes: &[u8]) -> Result<Vec<[u8; HASH_BYTES]>, RecordError> {
    let read = |reader: &mut ByteReader<'_>| -> Result<Vec<[u8; HASH_BYTES]>, DecodeError> {
        reader.read_i32_le()?;
        let count = reader.read_size_or_count()?;
        let bounded = count.min(reader.unread_byte_count() / HASH_BYTES);
        let mut hashes = Vec::with_capacity(bounded);
        for _ in 0..count {
            hashes.push(reader.read_array::<HASH_BYTES>()?);
        }
        Ok(hashes)
    };
    read_whole(bytes, prefix::BEST_BLOCK_NO_MERKLE, read)
}

/// A `mkey` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMasterKey {
    /// The master key, encrypted under the passphrase's key.
    pub encrypted_key: Vec<u8>,
    /// The passphrase's salt.
    pub salt: Vec<u8>,
    /// The derivation method: 0, `EVP_BytesToKey` with SHA-512.
    pub derivation_method: u32,
    /// The derivation's iterations.
    pub derive_iterations: u32,
    /// Unused parameters, kept as read.
    pub other_derivation_parameters: Vec<u8>,
}

impl StoredMasterKey {
    /// The record's value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut value = Vec::new();
        write_var_bytes(&mut value, &self.encrypted_key);
        write_var_bytes(&mut value, &self.salt);
        value.extend_from_slice(&self.derivation_method.to_le_bytes());
        value.extend_from_slice(&self.derive_iterations.to_le_bytes());
        write_var_bytes(&mut value, &self.other_derivation_parameters);
        value
    }

    /// The value of a record.
    ///
    /// # Errors
    ///
    /// [`RecordError::Malformed`].
    pub fn decode(bytes: &[u8]) -> Result<StoredMasterKey, RecordError> {
        let read = |reader: &mut ByteReader<'_>| -> Result<StoredMasterKey, DecodeError> {
            let encrypted_key = read_var_bytes(reader)?.to_vec();
            let salt = read_var_bytes(reader)?.to_vec();
            let derivation_method = reader.read_u32_le()?;
            let derive_iterations = reader.read_u32_le()?;
            let other_derivation_parameters = read_var_bytes(reader)?.to_vec();
            Ok(StoredMasterKey {
                encrypted_key,
                salt,
                derivation_method,
                derive_iterations,
                other_derivation_parameters,
            })
        };
        read_whole(bytes, prefix::MASTER_KEY, read)
    }
}

/// A `tx` value: the transaction and what the wallet knows of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTransaction {
    /// The transaction, with its witness.
    pub transaction: Transaction,
    /// The block it is in, zero for none, one for abandoned.
    pub block_hash: [u8; HASH_BYTES],
    /// Its position in the block; 0 unconfirmed, -1 abandoned or conflicted.
    pub index_in_block: i32,
    /// The string map (`from`, `message`, `comment`, `to`, `replaces_txid`, `replaced_by_txid`,
    /// `fromaccount`, `n`, `timesmart`), sorted by key.
    pub string_values: Vec<(String, String)>,
    /// Its messages and payment requests.
    pub messages: Vec<(String, String)>,
    /// When the wallet first saw it.
    pub time_received: u32,
}

impl StoredTransaction {
    /// The record's value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut value = self.transaction.encode(TransactionEncoding::WithWitness);
        value.extend_from_slice(&self.block_hash);
        write_compact_size(&mut value, 0);
        value.extend_from_slice(&self.index_in_block.to_le_bytes());
        write_compact_size(&mut value, 0);
        let mut sorted = self.string_values.clone();
        sorted.sort();
        write_string_pairs(&mut value, &sorted);
        write_string_pairs(&mut value, &self.messages);
        value.extend_from_slice(&0_u32.to_le_bytes());
        value.extend_from_slice(&self.time_received.to_le_bytes());
        value.push(0);
        value.push(0);
        value
    }

    /// The value of a record.
    ///
    /// # Errors
    ///
    /// [`RecordError::Malformed`].
    pub fn decode(bytes: &[u8]) -> Result<StoredTransaction, RecordError> {
        let read = |reader: &mut ByteReader<'_>| -> Result<Option<StoredTransaction>, DecodeError> {
            let transaction = Transaction::decode(reader)?;
            let block_hash = reader.read_array::<HASH_BYTES>()?;
            skip_hash_vector(reader)?;
            let index_in_block = reader.read_i32_le()?;
            let previous_transactions = reader.read_size_or_count()?;
            if previous_transactions != 0 {
                return Ok(None);
            }
            let string_values = read_string_pairs(reader)?;
            let messages = read_string_pairs(reader)?;
            reader.read_u32_le()?;
            let time_received = reader.read_u32_le()?;
            reader.read_u8()?;
            reader.read_u8()?;
            Ok(string_values
                .zip(messages)
                .map(|(string_values, messages)| StoredTransaction {
                    transaction,
                    block_hash,
                    index_in_block,
                    string_values,
                    messages,
                    time_received,
                }))
        };
        read_whole(bytes, prefix::TRANSACTION, read)?.ok_or_else(|| malformed(prefix::TRANSACTION))
    }
}

/// The key of a `tx` record.
#[must_use]
pub fn transaction_key(txid: &Txid) -> Vec<u8> {
    record_key(prefix::TRANSACTION, txid.as_hash().as_bytes())
}

/// The key of a `wtxvariant` record.
#[must_use]
pub fn transaction_variant_key(txid: &Txid, wtxid: &bitcoin2050_primitives::Wtxid) -> Vec<u8> {
    let mut suffix = txid.as_hash().as_bytes().to_vec();
    suffix.extend_from_slice(wtxid.as_hash().as_bytes());
    record_key(prefix::TRANSACTION_VARIANT, &suffix)
}

/// The transaction of a `wtxvariant` record, and its txid.
///
/// # Errors
///
/// [`RecordError::Malformed`], or [`RecordError::AnotherTransaction`] for one that `suffix`, the end of the key, does not name.
pub fn decode_form(suffix: &[u8], value: &[u8]) -> Result<(Txid, Transaction), RecordError> {
    let form = read_whole(value, prefix::TRANSACTION_VARIANT, Transaction::decode)?;
    let txid = form.txid();
    let wtxid = form.wtxid();
    if transaction_variant_key(&txid, &wtxid) != record_key(prefix::TRANSACTION_VARIANT, suffix) {
        return Err(RecordError::AnotherTransaction);
    }
    Ok((txid, form))
}

/// The txid of a `tx` record's key suffix.
///
/// # Errors
///
/// [`RecordError::Malformed`].
pub fn decode_txid(suffix: &[u8]) -> Result<Txid, RecordError> {
    let bytes = decode_hash_value(suffix, prefix::TRANSACTION)?;
    Ok(Txid::from_hash(
        bitcoin2050_primitives::Hash256::from_bytes(bytes),
    ))
}

fn write_string_pairs(out: &mut Vec<u8>, pairs: &[(String, String)]) {
    write_compact_size(out, pairs.len());
    for (key, value) in pairs {
        write_var_bytes(out, key.as_bytes());
        write_var_bytes(out, value.as_bytes());
    }
}

fn read_string_pairs(
    reader: &mut ByteReader<'_>,
) -> Result<Option<Vec<(String, String)>>, DecodeError> {
    let count = reader.read_size_or_count()?;
    let mut pairs = Vec::with_capacity(count.min(reader.unread_byte_count() / 2));
    let mut is_text = true;
    for _ in 0..count {
        let key = read_var_string(reader)?;
        let value = read_var_string(reader)?;
        match (key, value) {
            (Some(key), Some(value)) => pairs.push((key, value)),
            _ => is_text = false,
        }
    }
    Ok(is_text.then_some(pairs))
}

fn skip_hash_vector(reader: &mut ByteReader<'_>) -> Result<(), DecodeError> {
    let count = reader.read_size_or_count()?;
    for _ in 0..count {
        reader.read_array::<HASH_BYTES>()?;
    }
    Ok(())
}

/// SEC 1 `ECPrivateKey` DER with secp256k1's explicit parameters.
mod der {
    use zeroize::Zeroizing;

    use super::SECRET_KEY_BYTES;
    use crate::wallet::keys::PrivateKey;

    /// `SEQUENCE { INTEGER 1, OCTET STRING (32 bytes)` for a compressed key's encoding.
    const COMPRESSED_START: [u8; 8] = [0x30, 0x81, 0xd3, 0x02, 0x01, 0x01, 0x04, 0x20];
    /// The same for an uncompressed key's encoding (a longer sequence).
    const UNCOMPRESSED_START: [u8; 9] = [0x30, 0x82, 0x01, 0x13, 0x02, 0x01, 0x01, 0x04, 0x20];
    /// secp256k1's field prime p (SEC 2, 2.4.1).
    const FIELD_PRIME: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff,
        0xfc, 0x2f,
    ];
    /// The generator's X coordinate (SEC 2, 2.4.1).
    const GENERATOR_X: [u8; 32] = [
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ];
    /// The generator's Y coordinate (SEC 2, 2.4.1).
    const GENERATOR_Y: [u8; 32] = [
        0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
        0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10,
        0xd4, 0xb8,
    ];
    /// The curve's order n (SEC 2, 2.4.1).
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    /// The OID of `prime-field` (1.2.840.10045.1.1).
    const PRIME_FIELD_OID: [u8; 9] = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01];

    /// The `[0] ECParameters` part, with the generator in its compressed or uncompressed form, and
    /// the `[1]` public key's header.
    fn parameters(is_compressed: bool) -> Vec<u8> {
        let generator_length: u8 = if is_compressed { 0x21 } else { 0x41 };
        let mut generator = vec![0x04, generator_length];
        if is_compressed {
            generator.push(0x02);
            generator.extend_from_slice(&GENERATOR_X);
        } else {
            generator.push(0x04);
            generator.extend_from_slice(&GENERATOR_X);
            generator.extend_from_slice(&GENERATOR_Y);
        }
        let mut field_id = vec![0x30, 0x2c];
        field_id.extend_from_slice(&PRIME_FIELD_OID);
        field_id.extend_from_slice(&[0x02, 0x21, 0x00]);
        field_id.extend_from_slice(&FIELD_PRIME);
        // Curve a = 0, b = 7.
        let curve = [0x30, 0x06, 0x04, 0x01, 0x00, 0x04, 0x01, 0x07];
        let mut order = vec![0x02, 0x21, 0x00];
        order.extend_from_slice(&ORDER);
        let cofactor = [0x02, 0x01, 0x01];
        let mut inner = vec![0x02, 0x01, 0x01];
        inner.extend_from_slice(&field_id);
        inner.extend_from_slice(&curve);
        inner.extend_from_slice(&generator);
        inner.extend_from_slice(&order);
        inner.extend_from_slice(&cofactor);
        let inner_length = u8::try_from(inner.len()).unwrap_or(0);
        let mut parameters = vec![
            0xa0,
            0x81,
            inner_length.saturating_add(3),
            0x30,
            0x81,
            inner_length,
        ];
        parameters.extend_from_slice(&inner);
        let public_key_length: u8 = if is_compressed { 0x21 } else { 0x41 };
        parameters.extend_from_slice(&[
            0xa1,
            public_key_length + 3,
            0x03,
            public_key_length + 1,
            0x00,
        ]);
        parameters
    }

    pub(super) fn encode(private_key: &PrivateKey) -> Zeroizing<Vec<u8>> {
        let is_compressed = private_key.is_compressed();
        let mut encoded = Zeroizing::new(Vec::with_capacity(279));
        if is_compressed {
            encoded.extend_from_slice(&COMPRESSED_START);
        } else {
            encoded.extend_from_slice(&UNCOMPRESSED_START);
        }
        encoded.extend_from_slice(private_key.secret_bytes().as_ref());
        encoded.extend_from_slice(&parameters(is_compressed));
        encoded.extend_from_slice(&private_key.public_key().to_bytes());
        encoded
    }

    /// The private key of a DER encoding; the rest of the encoding is checked by the caller against
    /// the public key.
    pub(super) fn decode(encoded: &[u8], is_compressed: bool) -> Option<PrivateKey> {
        let start: &[u8] = if is_compressed {
            &COMPRESSED_START
        } else {
            &UNCOMPRESSED_START
        };
        let rest = encoded.strip_prefix(start)?;
        let secret: Zeroizing<[u8; SECRET_KEY_BYTES]> =
            Zeroizing::new(rest.get(..SECRET_KEY_BYTES)?.try_into().ok()?);
        PrivateKey::from_bytes(&secret, is_compressed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|position| u8::from_str_radix(&text[position..position + 2], 16).unwrap())
            .collect()
    }

    fn some_key() -> PrivateKey {
        PrivateKey::from_bytes(&[0x11; 32], true).unwrap()
    }

    #[test]
    fn passing_a_descriptor_key_value_has_the_shape_and_reads_back() {
        let private_key = some_key();
        let public_key = private_key.public_key();
        let value = encode_descriptor_key_value(&public_key, &private_key);
        // 0xd6 = 214 bytes of DER, then a 32-byte checksum: 247 bytes.
        assert_eq!(value.len(), 247);
        assert_eq!(value[0], 0xd6);
        assert_eq!(
            decode_descriptor_key_value(&value, &public_key),
            Ok(private_key)
        );
    }

    #[test]
    fn breaking_a_key_value_with_a_wrong_checksum_or_key_is_refused() {
        let private_key = some_key();
        let public_key = private_key.public_key();
        let mut value = encode_descriptor_key_value(&public_key, &private_key).to_vec();
        let last = value.len() - 1;
        value[last] ^= 1;
        assert_eq!(
            decode_descriptor_key_value(&value, &public_key),
            Err(RecordError::KeyMismatch)
        );
        let other = PrivateKey::from_bytes(&[0x22; 32], true)
            .unwrap()
            .public_key();
        let good = encode_descriptor_key_value(&public_key, &private_key);
        assert_eq!(
            decode_descriptor_key_value(&good, &other),
            Err(RecordError::KeyMismatch)
        );
        assert!(matches!(
            StoredDescriptor::decode(&[0x05, b'a']),
            Err(RecordError::Malformed { .. })
        ));
    }

    #[test]
    fn neutral_the_new_wallet_records_decode() {
        // Values from another node dump.
        assert_eq!(
            decode_fixed::<4>(&decode_hex("64e20400"), prefix::VERSION).map(i32::from_le_bytes),
            Ok(CLIENT_VERSION)
        );
        assert_eq!(decode_locator(&decode_hex("8011010000")), Ok(Vec::new()));
        let locked = decode_outpoint(
            &decode_hex("64fd5f0b5e6fa8b06c19afad2f9c1d04325249eb9721d03687fa4c331a0dae2300000000"),
            prefix::LOCKED_OUTPUT,
        )
        .unwrap();
        assert_eq!(locked.output_index, 0);
        let master = StoredMasterKey::decode(&decode_hex(
            "306efc211f4454a97c91063f5be49cc802b40b77cd66cebdb49b6596b98bf4490d5f7148a197e7d28737dcb3ac89bcb3e008ce1994deaeed839200000000d67a090000",
        ))
        .unwrap();
        assert_eq!(master.derive_iterations, 621_270);
        assert_eq!(master.salt.len(), 8);
    }

    #[test]
    fn derived_the_descriptor_key_records_decode_with_their_checksum() {
        // Every `walletdescriptorkey` of a dumped wallet: the checksum is `Hash(pubkey, privkey)`,
        // the two keys' bytes without lengths.
        let dump = include_str!("../../../tests/data/wallets/descriptor.dump");
        let records = crate::wallet::storage::dump::read_dump(dump).unwrap();
        let mut checked = 0;
        for (key, value) in &records {
            let Some((record_prefix, suffix)) = split_key(key) else {
                continue;
            };
            if record_prefix != prefix::DESCRIPTOR_KEY {
                continue;
            }
            let (_, public_key) =
                decode_descriptor_key_suffix(suffix, prefix::DESCRIPTOR_KEY).unwrap();
            let private_key = decode_descriptor_key_value(value, &public_key).unwrap();
            assert_eq!(
                encode_descriptor_key_value(&public_key, &private_key).to_vec(),
                *value
            );
            checked += 1;
        }
        assert_eq!(checked, 8, "one key per descriptor of a new wallet");
    }

    #[test]
    fn inverse_the_coinbase_wallet_transaction_round_trips_at_the_byte() {
        // A `tx` value from the dump: a regtest coinbase paying the wallet.
        let value = decode_hex(
            "020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff025100feffffff0200f2052a01000000160014a8034c399b87ebf4b5fcbc5fb942c76c2c44c6e20000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf90120000000000000000000000000000000000000000000000000000000000000000000000000e4b342b6433f04032776212ca89bbdea133b1afa446ac2c1afd2d7317527761e000000000000030b66726f6d6163636f756e7400016e01300974696d65736d6172740a313739373633323434370000000000c0b1256b0000",
        );
        let stored = StoredTransaction::decode(&value).unwrap();
        assert_eq!(stored.index_in_block, 0);
        assert_eq!(stored.string_values.len(), 3);
        assert_eq!(stored.encode(), value);
    }

    #[test]
    fn derived_descriptor_and_master_key_values_round_trip() {
        let stored = StoredDescriptor {
            text: "wpkh(tpub/0/*)#checksum".to_owned(),
            creation_time: 1_797_632_410,
            next_index: 3,
            range_start: 0,
            range_end: 1000,
        };
        assert_eq!(
            StoredDescriptor::decode(&stored.encode()),
            Ok(stored.clone())
        );
        assert_eq!(stored.encode().len(), 1 + stored.text.len() + 8 + 12);
        let master = StoredMasterKey {
            encrypted_key: vec![1; 48],
            salt: vec![2; 8],
            derivation_method: 0,
            derive_iterations: 25_000,
            other_derivation_parameters: Vec::new(),
        };
        assert_eq!(StoredMasterKey::decode(&master.encode()), Ok(master));
        assert_eq!(
            split_key(&record_key(prefix::FLAGS, &[])),
            Some((prefix::FLAGS.to_owned(), &[][..]))
        );
    }
}
