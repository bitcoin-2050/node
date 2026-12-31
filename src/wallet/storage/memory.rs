//! A wallet store in memory: of a wallet that is being made from another one, before it has a file, and of the tests.

use std::collections::BTreeMap;
use std::path::Path;

use super::{RecordBatch, StoreError, WalletStore, wipe_values};

/// The records, in memory only.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    records: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> MemoryStore {
        MemoryStore::default()
    }
}

/// Its records may hold private keys in the clear.
impl Drop for MemoryStore {
    fn drop(&mut self) {
        wipe_values(&mut self.records);
    }
}

impl WalletStore for MemoryStore {
    fn records(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        &self.records
    }

    fn apply(&mut self, batch: &RecordBatch) -> Result<(), StoreError> {
        batch.apply_to(&mut self.records);
        Ok(())
    }

    fn backup(&self, _destination: &Path) -> Result<(), StoreError> {
        Err(StoreError::NotAWallet(
            "a wallet in memory has no file to copy".to_owned(),
        ))
    }

    fn format_name(&self) -> &'static str {
        "memory"
    }
}
