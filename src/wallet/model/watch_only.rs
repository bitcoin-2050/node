//! A wallet without its private keys: what it receives and what it did, and nothing that spends.

use super::descriptor_manager::{DescriptorKeys, DescriptorManager, write_cache_items};
use super::{Wallet, WalletError, WalletFlags};
use crate::wallet::descriptor::{ChecksumRequirement, parse};
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::storage::RecordBatch;
use crate::wallet::storage::records::{active_record_key, prefix, record_key, split_key};

/// The records that the copy has its own of, or must not have.
const NOT_COPIED: [&str; 9] = [
    prefix::DESCRIPTOR,
    prefix::DESCRIPTOR_KEY,
    prefix::DESCRIPTOR_CRYPTED_KEY,
    prefix::DESCRIPTOR_CACHE,
    prefix::DESCRIPTOR_LAST_HARDENED_CACHE,
    prefix::ACTIVE_EXTERNAL,
    prefix::ACTIVE_INTERNAL,
    prefix::FLAGS,
    prefix::MASTER_KEY,
];

impl Wallet {
    /// The records of a wallet that watches what this one owns: its descriptors from the public keys
    /// that lead to every address, its payments and its labels. No record of a private key, encrypted
    /// or not, is ever in it.
    ///
    /// # Errors
    ///
    /// [`WalletError`]: a descriptor whose public side cannot be written.
    pub(crate) fn watch_only_records(&self) -> Result<RecordBatch, WalletError> {
        let mut batch = RecordBatch::new();
        for (key, value) in self.records() {
            let is_copied =
                split_key(key).is_some_and(|(prefix, _)| !NOT_COPIED.contains(&prefix.as_str()));
            if is_copied {
                batch.put(key.clone(), value.clone());
            }
        }
        let flags = self.flags.0 | WalletFlags::DISABLE_PRIVATE_KEYS;
        batch.put(record_key(prefix::FLAGS, &[]), flags.to_le_bytes().to_vec());
        for (descriptor_id, manager) in &self.managers {
            let copy = self.public_side_of(manager)?;
            copy.write_descriptor(&mut batch);
            if !copy.descriptor().can_self_expand() {
                write_cache_items(&copy.descriptor_id(), manager.cache(), &mut batch);
            }
            let role = self
                .active_role(descriptor_id)
                .zip(manager.descriptor().output_type());
            if let Some((is_internal, output_type)) = role {
                batch.put(
                    active_record_key(is_internal, output_type),
                    copy.descriptor_id().0.to_vec(),
                );
            }
        }
        Ok(batch)
    }

    /// Takes its encryption key from a wallet that has no private key: older programs let its owner encrypt it, and it would
    /// ask for a passphrase that protects nothing. One that still holds an encrypted key, against what it says of itself, is
    /// left as it is.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub(super) fn erase_useless_master_keys(&mut self) -> Result<(), WalletError> {
        let has_no_private_key = self.flags.has(WalletFlags::DISABLE_PRIVATE_KEYS)
            && !self
                .managers
                .values()
                .any(DescriptorManager::has_encrypted_keys);
        if self.master_keys.is_empty() || !has_no_private_key {
            return Ok(());
        }
        log_wallet(
            WalletLogCategory::Default,
            &self.name,
            "Detected extraneous encryption keys in this wallet without private keys. Removing extraneous encryption keys.",
        );
        let mut batch = RecordBatch::new();
        for master_key_id in self.master_keys.keys() {
            batch.erase(record_key(prefix::MASTER_KEY, &master_key_id.to_le_bytes()));
        }
        self.write(&batch)?;
        self.master_keys.clear();
        Ok(())
    }

    /// `manager` with its keys written from the last one that needs a private key to be found.
    fn public_side_of(
        &self,
        manager: &DescriptorManager,
    ) -> Result<DescriptorManager, WalletError> {
        let unreadable =
            |what: &str| WalletError::Corrupt(format!("the public side of a descriptor: {what}"));
        let signing_keys = self.all_signing_keys().ok();
        let text = manager
            .descriptor_string(signing_keys.as_ref())
            .ok_or_else(|| unreadable("a key is missing"))?;
        let parsed = parse(&text, self.chain, ChecksumRequirement::Required)
            .map_err(|error| unreadable(&error.message))?;
        let descriptor = parsed.descriptors.into_iter().next();
        let descriptor = descriptor.ok_or_else(|| unreadable("it is empty"))?;
        let range = (
            manager.range_start(),
            manager.range_end(),
            manager.next_index(),
        );
        Ok(DescriptorManager::new(
            descriptor,
            self.chain,
            DescriptorKeys::None,
            manager.creation_time,
            range,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::test_wallet;
    use super::*;
    use crate::chain::ChainName;
    use crate::wallet::options::WalletOptions;
    use crate::wallet::storage::WalletStore;
    use crate::wallet::storage::memory::MemoryStore;

    const PASSPHRASE: &[u8] = b"a passphrase for nothing";
    const NOW_SECONDS: u64 = 1_800_000_000;

    fn encrypted_wallet() -> Wallet {
        let mut wallet = test_wallet();
        wallet.encrypt_wallet(PASSPHRASE, NOW_SECONDS).unwrap();
        wallet
    }

    /// The records of the encryption keys of `wallet`.
    fn master_key_records(wallet: &Wallet) -> RecordBatch {
        let mut batch = RecordBatch::new();
        for (key, value) in wallet.records() {
            if split_key(key).is_some_and(|(found, _)| found == prefix::MASTER_KEY) {
                batch.put(key.clone(), value.clone());
            }
        }
        batch
    }

    fn loaded(batches: &[RecordBatch]) -> Wallet {
        let mut store = MemoryStore::new();
        for batch in batches {
            store.apply(batch).unwrap();
        }
        let options = WalletOptions::default();
        Wallet::load("loaded", ChainName::Regtest, Box::new(store), options).unwrap()
    }

    /// The copy of a wallet that watches it, once encrypted by an older program: it has nothing to protect.
    #[test]
    fn passing_a_wallet_without_private_keys_loses_its_encryption_key() {
        let encrypted = encrypted_wallet();
        let watching = encrypted.watch_only_records().unwrap();

        let wallet = loaded(&[watching, master_key_records(&encrypted)]);

        assert!(!wallet.is_encrypted());
        assert!(master_key_records(&wallet).is_empty());
    }

    /// It says that it has no private key, and has some, encrypted: without their key they would be lost.
    #[test]
    fn breaking_an_encrypted_key_that_should_not_be_there_keeps_its_encryption_key() {
        let encrypted = encrypted_wallet();
        let mut all = RecordBatch::new();
        for (key, value) in encrypted.records() {
            all.put(key.clone(), value.clone());
        }
        let flags = encrypted.flags.0 | WalletFlags::DISABLE_PRIVATE_KEYS;
        all.put(record_key(prefix::FLAGS, &[]), flags.to_le_bytes().to_vec());

        let wallet = loaded(&[all]);

        assert!(wallet.is_encrypted());
        assert!(!master_key_records(&wallet).is_empty());
    }

    #[test]
    fn neutral_an_encrypted_wallet_keeps_its_encryption_key() {
        let encrypted = encrypted_wallet();
        let mut all = RecordBatch::new();
        for (key, value) in encrypted.records() {
            all.put(key.clone(), value.clone());
        }
        let wallet = loaded(&[all]);
        assert!(wallet.is_encrypted());
        assert_eq!(wallet.records(), encrypted.records());
    }
}
