//! Where a wallet's records live, behind one interface: a sorted dictionary of byte keys and byte
//! values, written by atomic batches, which is what the wallet asks of its database.

pub mod dump;
mod file_place;
pub mod legacy_wallet;
#[cfg(test)]
#[path = "../../../tests/support/legacy_wallet_file.rs"]
pub(crate) mod legacy_wallet_file;
pub mod log_file;
pub mod memory;
pub mod records;

use std::collections::BTreeMap;
use std::path::Path;

use crate::settings::CLIENT_NAME;
use zeroize::Zeroize;

/// One change of a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordChange {
    /// Sets `key` to `value`.
    Put {
        /// The record's key.
        key: Vec<u8>,
        value: Vec<u8>,
    },
    /// Removes `key`, if present.
    Erase {
        /// The record's key.
        key: Vec<u8>,
    },
}

/// What becomes of the values a batch erases or replaces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErasedValues {
    /// The file may hold them until it is next rewritten.
    #[default]
    MayStayInTheFile,
    /// They are private keys now kept encrypted: once the batch is applied, the file holds them no
    /// more.
    MustLeaveTheFile,
}

/// Changes applied together or not at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordBatch {
    changes: Vec<RecordChange>,
    erased_values: ErasedValues,
}

impl RecordBatch {
    /// An empty batch.
    #[must_use]
    pub fn new() -> RecordBatch {
        RecordBatch::default()
    }

    /// Adds a write.
    pub fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.changes.push(RecordChange::Put { key, value });
    }

    /// Adds an erase.
    pub fn erase(&mut self, key: Vec<u8>) {
        self.changes.push(RecordChange::Erase { key });
    }

    /// Adds the changes of `later` after its own.
    pub fn append(&mut self, later: &RecordBatch) {
        self.changes.extend_from_slice(&later.changes);
        if later.erased_values == ErasedValues::MustLeaveTheFile {
            self.erased_values = ErasedValues::MustLeaveTheFile;
        }
    }

    /// Asks that the values this batch erases leave the file with it.
    pub fn remove_erased_values_from_the_file(&mut self) {
        self.erased_values = ErasedValues::MustLeaveTheFile;
    }

    /// What becomes of the values it erases.
    #[must_use]
    pub fn erased_values(&self) -> ErasedValues {
        self.erased_values
    }

    /// The changes, in order.
    #[must_use]
    pub fn changes(&self) -> &[RecordChange] {
        &self.changes
    }

    /// Whether there is nothing to write.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Applies the changes to `records`, in order; a value replaced or erased is wiped before it
    /// goes, since a record may hold a private key.
    pub fn apply_to(&self, records: &mut BTreeMap<Vec<u8>, Vec<u8>>) {
        for change in &self.changes {
            let left = match change {
                RecordChange::Put { key, value } => records.insert(key.clone(), value.clone()),
                RecordChange::Erase { key } => records.remove(key),
            };
            if let Some(mut left_value) = left {
                left_value.zeroize();
            }
        }
    }
}

/// The values that it wrote may be private keys in the clear: they are wiped with it.
impl Drop for RecordBatch {
    fn drop(&mut self) {
        for change in &mut self.changes {
            if let RecordChange::Put { value, .. } = change {
                value.zeroize();
            }
        }
    }
}

/// Wipes the value of every record: it may hold a private key.
pub(crate) fn wipe_values(records: &mut BTreeMap<Vec<u8>, Vec<u8>>) {
    for value in records.values_mut() {
        value.zeroize();
    }
}

/// Why the store failed.
#[derive(Debug)]
pub enum StoreError {
    /// The file system refused.
    FileSystem(std::io::Error),
    /// The file is not a wallet of this format, with what was found.
    NotAWallet(String),
    /// The file is a wallet of another format: it moves to the node through a dump and its import.
    DescriptorWalletFile,
    /// The file is a wallet of before the descriptors: `migratewallet` makes one of them of it.
    LegacyWalletFile,
    /// The file is a wallet of this node, written by a later version of it.
    TooNew {
        /// The format that it says it is in.
        format_version: u32,
        /// The last one that this version reads.
        last_known: u32,
    },
    /// The file belongs to another chain (its network magic differs).
    WrongChain,
    /// A batch reads neither as sealed nor as the trace of a crash: the file is damaged.
    Corrupt {
        /// The byte offset of the damaged batch.
        offset: u64,
    },
    /// The file no longer holds the end of what was written in it: a copy that was interrupted, or a disk that lost it.
    EndMissing {
        /// The bytes that were written.
        written_bytes: u64,
        /// Those that still read.
        whole_bytes: u64,
    },
    /// Another process holds the wallet.
    Locked,
    /// A batch past the 4 GiB its length field holds.
    BatchTooLarge { body_bytes: usize },
    /// The file was replaced, its change with it, and the disk did not confirm that it keeps the new one: only a power cut could bring the old one back.
    NotConfirmed(std::io::Error),
    /// An earlier write failed and could not be undone.
    ClosedUntilReopened,
    /// The copy asked for would take the place of a wallet in use.
    CopyOverAWalletInUse,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::FileSystem(error) => write!(formatter, "{error}"),
            StoreError::NotAWallet(found) => write!(formatter, "not a wallet file: {found}"),
            StoreError::DescriptorWalletFile => formatter.write_str(
                "this is a wallet of another node: dump it with the tool that made it, then import the dump",
            ),
            StoreError::LegacyWalletFile => formatter.write_str(
                "The wallet appears to be a Legacy wallet, please use the wallet migration tool (migratewallet RPC).",
            ),
            StoreError::TooNew {
                format_version,
                last_known,
            } => write!(
                formatter,
                "Wallet requires newer version of {CLIENT_NAME}: its file says that it is in format {format_version}, and this version reads up to {last_known}. Nothing in it was changed"
            ),
            StoreError::WrongChain => formatter.write_str("the wallet belongs to another chain"),
            StoreError::Corrupt { offset } => {
                write!(
                    formatter,
                    "the wallet file is damaged at byte {offset}. Restore the wallet from a backup; without one, `bitcoin2050-wallet dump` saves what still reads"
                )
            }
            StoreError::EndMissing {
                written_bytes,
                whole_bytes,
            } => write!(
                formatter,
                "the wallet file lost its end: {written_bytes} bytes were written, and {whole_bytes} still read. Restore the wallet from a backup; without one, `bitcoin2050-wallet dump` saves what is left"
            ),
            StoreError::Locked => formatter.write_str(
                "Unable to obtain an exclusive lock on the database, is it being used by another instance?",
            ),
            StoreError::BatchTooLarge { body_bytes } => write!(
                formatter,
                "a batch of {body_bytes} bytes, past the 4 GiB a batch holds"
            ),
            StoreError::NotConfirmed(error) => write!(
                formatter,
                "the wallet file was written, and the disk did not confirm it: {error}. Unload the wallet and load it again"
            ),
            StoreError::ClosedUntilReopened => formatter.write_str(
                "an earlier write failed and could not be undone: unload the wallet and load it again",
            ),
            StoreError::CopyOverAWalletInUse => {
                formatter.write_str("the copy would take the place of a wallet in use")
            }
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> StoreError {
        StoreError::FileSystem(error)
    }
}

/// A wallet's storage.
pub trait WalletStore: Send {
    /// Every record, by key.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn records(&self) -> &BTreeMap<Vec<u8>, Vec<u8>>;

    /// Applies `batch` durably: when this returns, the changes survive a crash.
    ///
    /// # Errors
    ///
    /// [`StoreError`]; the records are then unchanged.
    fn apply(&mut self, batch: &RecordBatch) -> Result<(), StoreError>;

    /// Writes a consistent copy of the wallet to `destination`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    fn backup(&self, destination: &Path) -> Result<(), StoreError>;

    /// The format's name, as `getwalletinfo` reports it.
    fn format_name(&self) -> &'static str;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_batch_applies_its_writes() {
        let mut batch = RecordBatch::new();
        batch.put(b"a".to_vec(), b"1".to_vec());
        let mut records = BTreeMap::new();
        batch.apply_to(&mut records);
        assert_eq!(records.get(b"a".as_slice()), Some(&b"1".to_vec()));
    }

    #[test]
    fn breaking_an_erase_of_a_missing_key_changes_nothing() {
        let mut batch = RecordBatch::new();
        batch.erase(b"missing".to_vec());
        let mut records = BTreeMap::new();
        records.insert(b"kept".to_vec(), b"1".to_vec());
        batch.apply_to(&mut records);
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn neutral_an_empty_batch_is_empty() {
        assert!(RecordBatch::new().is_empty());
    }

    #[test]
    fn inverse_a_put_then_an_erase_leaves_nothing() {
        let mut batch = RecordBatch::new();
        batch.put(b"key".to_vec(), b"value".to_vec());
        batch.erase(b"key".to_vec());
        let mut records = BTreeMap::new();
        batch.apply_to(&mut records);
        assert!(records.is_empty());
    }
}
