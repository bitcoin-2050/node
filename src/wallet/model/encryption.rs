//! Encrypting, unlocking and locking a wallet.

use std::time::Duration;

use super::descriptor_manager::DescriptorManager;
use super::{Wallet, WalletError};
use crate::clock::since_1970;
use crate::wallet::crypter::{
    MasterKey, decrypt_master_key, encrypt_master_key, new_master_key, new_master_key_template,
};
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::storage::records::{prefix, record_key};
use crate::wallet::storage::{RecordBatch, StoreError};

/// Why a passphrase operation failed, as the RPCs report it.
#[derive(Debug, PartialEq, Eq)]
pub enum PassphraseError {
    /// The wallet is already encrypted (`encryptwallet` on an encrypted wallet).
    AlreadyEncrypted,
    /// The wallet is not encrypted (`walletpassphrase` on a clear wallet).
    NotEncrypted,
    /// The passphrase does not open the master key.
    Incorrect,
    /// Encryption failed (random source, calibration, store).
    Failed(String),
    /// The wallet is encrypted, in its file too, and the disk did not confirm that it keeps that file, with what it answered.
    NotConfirmed(String),
}

impl From<WalletError> for PassphraseError {
    fn from(refusal: WalletError) -> PassphraseError {
        match refusal {
            WalletError::Store(StoreError::NotConfirmed(error)) => {
                PassphraseError::NotConfirmed(error.to_string())
            }
            WalletError::Store(_)
            | WalletError::Corrupt(_)
            | WalletError::Descriptor(_)
            | WalletError::Randomness
            | WalletError::Locked => PassphraseError::Failed(refusal.to_string()),
        }
    }
}

impl Wallet {
    /// Whether the wallet has a master key.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        !self.master_keys.is_empty()
    }

    /// Encrypted and no master key in memory.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.is_encrypted() && self.unlocked_master_key.is_none()
    }

    /// When the wallet locks again, in whole seconds since 1970, 0 when locked.
    #[must_use]
    pub fn relock_time(&self) -> i64 {
        i64::try_from(self.closes_at().as_secs()).unwrap_or(i64::MAX)
    }

    /// The very moment the wallet locks again, since 1970; zero when locked.
    #[must_use]
    pub fn closes_at(&self) -> Duration {
        self.closes_at.unwrap_or_default()
    }

    /// Encrypts every private key under a new master key, which `passphrase` opens.
    ///
    /// # Errors
    ///
    /// [`PassphraseError`].
    pub fn encrypt_wallet(&mut self, passphrase: &[u8], now: u64) -> Result<(), PassphraseError> {
        if self.is_encrypted() {
            return Err(PassphraseError::AlreadyEncrypted);
        }
        let master_key =
            new_master_key().map_err(|error| PassphraseError::Failed(error.to_string()))?;
        let template = new_master_key_template()
            .map_err(|error| PassphraseError::Failed(error.to_string()))?;
        let stored = encrypt_master_key(passphrase, &master_key, &template)
            .map_err(|error| PassphraseError::Failed(error.to_string()))?;
        log_wallet(
            WalletLogCategory::Default,
            &self.name,
            &format!(
                "The wallet has a password; trying one takes {} rounds",
                stored.derive_iterations
            ),
        );
        let master_key_id: u32 = 1;
        let mut batch = RecordBatch::new();
        batch.put(
            record_key(prefix::MASTER_KEY, &master_key_id.to_le_bytes()),
            stored.encode(),
        );
        for manager in self.managers.values_mut() {
            manager.encrypt(&master_key, &mut batch);
        }
        self.master_keys.insert(master_key_id, stored);
        self.unlocked_master_key = Some(master_key);
        let encrypted = match self.add_generation(now, &mut batch) {
            Ok(()) => self.write(&batch),
            Err(failure) => Err(self.undo_after(failure)),
        };
        self.lock();
        encrypted?;
        Ok(())
    }

    /// Opens the master key, checked against every descriptor's keys, and keeps it until `relock_time`, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// [`PassphraseError::NotEncrypted`] or [`PassphraseError::Incorrect`].
    pub fn unlock(&mut self, passphrase: &[u8], relock_time: i64) -> Result<(), PassphraseError> {
        if !self.is_encrypted() {
            return Err(PassphraseError::NotEncrypted);
        }
        let master_key = self.open_master_key(passphrase)?;
        self.unlocked_master_key = Some(master_key);
        self.closes_at = Some(Duration::from_secs(
            u64::try_from(relock_time).unwrap_or_default(),
        ));
        if let Err(error) = self.encrypt_keys_left_in_the_clear() {
            log_wallet(
                WalletLogCategory::Default,
                &self.name,
                &format!("error: private keys stay in the clear in the wallet file: {error}"),
            );
        }
        // The node upgrades the caches once unlocked, before `walletpassphrase` tops up.
        self.upgrade_descriptor_cache()
            .map_err(|error| PassphraseError::Failed(error.to_string()))?;
        // The keys topped up while locked could not derive hardened positions.
        if self.top_up_keypool(None).is_err() {
            log_wallet(
                WalletLogCategory::Default,
                &self.name,
                "Keypool top up failed after unlocking",
            );
        }
        Ok(())
    }

    /// The master key `passphrase` opens, checked against every descriptor (`Unlock`).
    fn open_master_key(&self, passphrase: &[u8]) -> Result<MasterKey, PassphraseError> {
        for stored in self.master_keys.values() {
            let Ok(master_key) = decrypt_master_key(passphrase, stored) else {
                continue;
            };
            if self.is_opened_by(&master_key) {
                return Ok(master_key);
            }
        }
        Err(PassphraseError::Incorrect)
    }

    /// Whether `master_key` opens every encrypted key.
    fn is_opened_by(&self, master_key: &MasterKey) -> bool {
        let mut has_encrypted_keys = false;
        let mut has_clear_keys = false;
        for manager in self.managers.values() {
            has_clear_keys |= manager.has_clear_keys();
            if manager.has_encrypted_keys() {
                has_encrypted_keys = true;
                if !manager.opens_with(master_key) {
                    return false;
                }
            }
        }
        has_encrypted_keys || !has_clear_keys
    }

    /// The keys an encrypted wallet still holds in the clear, encrypted and taken out of its file.
    fn encrypt_keys_left_in_the_clear(&mut self) -> Result<(), WalletError> {
        let Some(master_key) = self.unlocked_master_key.clone() else {
            return Err(WalletError::Locked);
        };
        if !self
            .managers
            .values()
            .any(DescriptorManager::has_clear_keys)
        {
            return Ok(());
        }
        let mut batch = RecordBatch::new();
        for manager in self.managers.values_mut() {
            manager.encrypt(&master_key, &mut batch);
        }
        self.write(&batch)?;
        log_wallet(
            WalletLogCategory::Default,
            &self.name,
            "Encrypted the private keys this wallet still held in the clear",
        );
        Ok(())
    }

    /// `Lock`: the master key wiped from memory. The secret nonces of the payments that wait for other signers stay: they may answer days later, and a
    /// wallet that forgot its nonces each time it is locked would never sign with them. A nonce alone gives no key away, before it has signed.
    pub fn lock(&mut self) {
        // Dropping the key wipes it (`Zeroizing`).
        self.unlocked_master_key = None;
        self.closes_at = None;
    }

    /// Keeps an open wallet open for `duration` from now.
    pub fn stay_open_for(&mut self, duration: Duration) {
        if self.unlocked_master_key.is_some() {
            self.closes_at = Some(since_1970().saturating_add(duration));
        }
    }

    /// Locks the wallet if the time it was opened for is up at `now`, since 1970: whether it did.
    pub fn relock_if_expired(&mut self, now: Duration) -> bool {
        let is_expired = self.closes_at.is_some_and(|closes_at| now >= closes_at);
        if is_expired {
            self.lock();
        }
        is_expired
    }

    /// The master key re-encrypted under the new passphrase, with iterations measured again; the
    /// wallet left locked or not as it was.
    ///
    /// # Errors
    ///
    /// [`PassphraseError`].
    pub fn change_passphrase(
        &mut self,
        old_passphrase: &[u8],
        new_passphrase: &[u8],
    ) -> Result<(), PassphraseError> {
        if !self.is_encrypted() {
            return Err(PassphraseError::NotEncrypted);
        }
        let master_key = self.open_master_key(old_passphrase)?;
        let mut batch = RecordBatch::new();
        let mut updated = Vec::new();
        for (descriptor_id, stored) in &self.master_keys {
            let reencrypted = encrypt_master_key(new_passphrase, &master_key, stored)
                .map_err(|error| PassphraseError::Failed(error.to_string()))?;
            log_wallet(
                WalletLogCategory::Default,
                &self.name,
                &format!(
                    "The wallet has another password; trying one takes {} rounds",
                    reencrypted.derive_iterations
                ),
            );
            batch.put(
                record_key(prefix::MASTER_KEY, &descriptor_id.to_le_bytes()),
                reencrypted.encode(),
            );
            updated.push((*descriptor_id, reencrypted));
        }
        self.write(&batch)?;
        for (descriptor_id, stored) in updated {
            self.master_keys.insert(descriptor_id, stored);
        }
        Ok(())
    }
}
