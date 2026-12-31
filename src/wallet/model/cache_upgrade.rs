//! The descriptor caches of an older wallet completed when it loads or unlocks: another program opens the wallet with them alone.

use super::{Wallet, WalletError, WalletFlags};
use crate::wallet::storage::RecordBatch;

/// The text for a descriptor that does not expand, which ends the load as `DBErrors::CORRUPT`.
const UNEXPANDABLE_DESCRIPTOR: &str = "Unable to expand descriptor";

impl Wallet {
    /// Nothing for a wallet without descriptors, locked, or already flagged; otherwise every
    /// descriptor's cache completed, then the flag set, in one batch.
    ///
    /// # Errors
    ///
    /// [`WalletError::Corrupt`] when a descriptor does not expand, [`WalletError::Store`] when the
    /// store refuses.
    pub(super) fn upgrade_descriptor_cache(&mut self) -> Result<(), WalletError> {
        let is_skipped = !self.flags.has(WalletFlags::DESCRIPTORS)
            || self.is_locked()
            || self.flags.has(WalletFlags::LAST_HARDENED_XPUB_CACHED);
        if is_skipped {
            return Ok(());
        }
        let mut batch = RecordBatch::new();
        let master_key = self.unlocked_master_key.as_ref();
        for manager in self.managers.values_mut() {
            // The wallet is said to be damaged, and nothing more.
            manager
                .upgrade_cache(master_key, &mut batch)
                .map_err(|_| WalletError::Corrupt(UNEXPANDABLE_DESCRIPTOR.to_owned()))?;
        }
        self.flags = self.flags | WalletFlags::LAST_HARDENED_XPUB_CACHED;
        self.write_flags(&mut batch);
        self.write(&batch)
    }

    /// Every descriptor's cache completed with the keys that need no private one, locked or not; nothing is written when none lacks any.
    ///
    /// # Errors
    ///
    /// [`WalletError::Corrupt`] when a descriptor does not expand, [`WalletError::Store`] when the store refuses.
    pub(super) fn complete_public_caches(&mut self) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        for manager in self.managers.values_mut() {
            manager
                .complete_public_cache(&mut batch)
                .map_err(|_| WalletError::Corrupt(UNEXPANDABLE_DESCRIPTOR.to_owned()))?;
        }
        if batch.is_empty() {
            return Ok(());
        }
        self.write(&batch)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::super::addresses::DescriptorImport;
    use super::super::test_support::test_wallet;
    use super::super::{CreateOptions, InitialContents, Wallet, WalletError, WalletFlags};
    use crate::chain::ChainName;
    use crate::wallet::descriptor::parse::{ChecksumRequirement, parse};
    use crate::wallet::keys::extended::ExtendedPrivateKey;
    use crate::wallet::options::WalletOptions;
    use crate::wallet::storage::dump::read_dump;
    use crate::wallet::storage::memory::MemoryStore;
    use crate::wallet::storage::records::{prefix, record_key, split_key};
    use crate::wallet::storage::{RecordBatch, WalletStore};

    /// The records of a wallet of another format.
    const KNOWN_DUMP: &str = include_str!("../../../tests/data/wallets/descriptor.dump");
    /// The passphrase of the encrypted wallet of these tests.
    const PASSPHRASE: &[u8] = b"cache upgrade passphrase";
    /// When the encrypted wallet of these tests is encrypted, and stays unlocked until.
    const NOW_SECONDS: u64 = 1_800_000_000;
    const RELOCK_TIME_SECONDS: i64 = 1_800_000_600;

    type Records = BTreeMap<Vec<u8>, Vec<u8>>;

    fn dumped_records() -> Records {
        read_dump(KNOWN_DUMP).unwrap()
    }

    fn is_record_of(key: &[u8], record_prefix: &str) -> bool {
        split_key(key).is_some_and(|(found_prefix, _)| found_prefix == record_prefix)
    }

    fn flags_of(records: &Records) -> u64 {
        let value = records.get(&record_key(prefix::FLAGS, &[])).unwrap();
        u64::from_le_bytes(value.as_slice().try_into().unwrap())
    }

    fn last_hardened_records(records: &Records) -> Records {
        let mut kept = records.clone();
        kept.retain(|key, _| is_record_of(key, prefix::DESCRIPTOR_LAST_HARDENED_CACHE));
        kept
    }

    /// `records` with no key at a last hardened step, and the flag as `flag_state` says.
    fn without_last_hardened_cache(records: &Records, flag_state: FlagState) -> Records {
        let mut older = records.clone();
        older.retain(|key, _| !is_record_of(key, prefix::DESCRIPTOR_LAST_HARDENED_CACHE));
        let flags = match flag_state {
            FlagState::Cleared => flags_of(records) & !WalletFlags::LAST_HARDENED_XPUB_CACHED,
            FlagState::Kept => flags_of(records),
        };
        older.insert(record_key(prefix::FLAGS, &[]), flags.to_le_bytes().to_vec());
        older
    }

    /// What becomes of the flag `last_hardened_xpub_cached` in a wallet made older.
    #[derive(Clone, Copy)]
    enum FlagState {
        Cleared,
        Kept,
    }

    fn store_of(records: &Records) -> MemoryStore {
        let mut store = MemoryStore::new();
        let mut batch = RecordBatch::new();
        for (key, value) in records {
            batch.put(key.clone(), value.clone());
        }
        store.apply(&batch).unwrap();
        store
    }

    fn loaded(records: &Records) -> Result<Wallet, WalletError> {
        let store = Box::new(store_of(records));
        Wallet::load("older", ChainName::Regtest, store, WalletOptions::default())
    }

    /// The records come back, byte for byte, from a copy of them without the keys at the last
    /// hardened steps and without the flag.
    #[test]
    fn passing_an_older_wallet_gets_the_cache_records_back_at_load() {
        let older = without_last_hardened_cache(&dumped_records(), FlagState::Cleared);

        let wallet = loaded(&older).unwrap();

        assert_eq!(wallet.records(), &dumped_records());
        assert!(wallet.flags().has(WalletFlags::LAST_HARDENED_XPUB_CACHED));
    }

    /// The node skips the upgrade once the flag is set, even if a cache lacks its key.
    #[test]
    fn neutral_a_wallet_with_the_flag_set_loads_without_a_write() {
        let flagged = without_last_hardened_cache(&dumped_records(), FlagState::Kept);

        let wallet = loaded(&flagged).unwrap();

        assert_eq!(wallet.records(), &flagged);
    }

    /// A wallet locked by its passphrase cannot expand its hardened steps
    #[test]
    fn inverse_a_locked_wallet_is_upgraded_when_it_unlocks() {
        let mut encrypted = test_wallet();
        encrypted.encrypt_wallet(PASSPHRASE, NOW_SECONDS).unwrap();
        let complete = encrypted.records().clone();
        let older = without_last_hardened_cache(&complete, FlagState::Cleared);

        let mut wallet = loaded(&older).unwrap();
        assert!(last_hardened_records(wallet.records()).is_empty());
        assert!(!wallet.flags().has(WalletFlags::LAST_HARDENED_XPUB_CACHED));

        wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS).unwrap();

        assert_eq!(
            last_hardened_records(wallet.records()),
            last_hardened_records(&complete)
        );
        assert_eq!(flags_of(wallet.records()), flags_of(&complete));
    }

    /// Without its private keys, a descriptor with hardened steps cannot expand: the load then ends
    /// as `DBErrors::CORRUPT`.
    #[test]
    fn breaking_a_descriptor_that_cannot_expand_fails_the_load_as_corrupt() {
        let mut older = without_last_hardened_cache(&dumped_records(), FlagState::Cleared);
        older.retain(|key, _| !is_record_of(key, prefix::DESCRIPTOR_KEY));

        let outcome = loaded(&older);

        assert!(
            matches!(&outcome, Err(WalletError::Corrupt(message)) if message == "Unable to expand descriptor"),
            "{outcome:?}"
        );
    }

    /// One key per descriptor of a new wallet, then nothing more: a second load of the upgraded
    /// wallet writes nothing.
    #[test]
    fn derived_the_upgrade_writes_each_key_once() {
        let older = without_last_hardened_cache(&dumped_records(), FlagState::Cleared);
        let upgraded = loaded(&older).unwrap().records().clone();
        assert_eq!(last_hardened_records(&upgraded).len(), 8);

        let reloaded = loaded(&upgraded).unwrap();

        assert_eq!(reloaded.records(), &upgraded);
    }

    fn key_text(byte: u8) -> String {
        let key = ExtendedPrivateKey::from_seed(&[byte; 16]).unwrap();
        key.encode(ChainName::Regtest).into_string()
    }

    /// A wallet with no other descriptor than `text`, where `$1` and `$2` stand for two master keys.
    fn wallet_of(text: &str) -> Wallet {
        let create = CreateOptions {
            contents: InitialContents::Blank,
            ..CreateOptions::default()
        };
        let store = Box::new(MemoryStore::new());
        let options = WalletOptions::default();
        let mut wallet =
            Wallet::create("public", ChainName::Regtest, store, options, &create).unwrap();
        let text = text.replace("$1", &key_text(1)).replace("$2", &key_text(2));
        let mut parsed = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
        let import = DescriptorImport {
            descriptor: parsed.descriptors.remove(0),
            keys: parsed.keys,
            range: (0, 5, 0),
            creation_time: 0,
            label: String::new(),
            is_internal: false,
        };
        wallet.import_descriptor(&import).unwrap();
        wallet
    }

    fn cache_record_count(records: &Records) -> usize {
        let keys = records.keys();
        keys.filter(|key| is_record_of(key, prefix::DESCRIPTOR_CACHE))
            .count()
    }

    fn without_cache(records: &Records) -> Records {
        let mut older = records.clone();
        older.retain(|key, _| !is_record_of(key, prefix::DESCRIPTOR_CACHE));
        older
    }

    /// One key for each key of the descriptor, and one more for the key that several make together: as many as the wallets of other nodes write,
    /// which open no descriptor without them.
    #[test]
    fn passing_the_keys_of_a_descriptor_without_hardened_steps_are_in_the_file() {
        for (text, key_count) in [
            ("wpkh($1/1/*)", 1),
            ("pkh($1/7)", 1),
            ("pkh($1)", 1),
            ("wsh(multi(1,$1/1/*,$2/1/*))", 2),
            ("tr($2/2/*,pk($1/2/*))", 2),
            ("wsh(or_d(pk($1/4/*),and_v(v:pkh($2/4/*),older(5))))", 2),
            ("tr(musig($1,$2)/0/*)", 3),
            ("tr(musig($1/5/*,$2/5/*))", 2),
        ] {
            let wallet = wallet_of(text);

            assert_eq!(cache_record_count(wallet.records()), key_count, "{text}");
        }
    }

    /// A wallet written without them is given them as it loads, and is then what it would have been.
    #[test]
    fn breaking_a_wallet_written_without_these_keys_is_given_them_at_load() {
        let whole = wallet_of("wsh(multi(1,$1/1/*,$2/1/*))").records().clone();

        let wallet = loaded(&without_cache(&whole)).unwrap();

        assert_eq!(wallet.records(), &whole);
        assert_eq!(loaded(&whole).unwrap().records(), &whole);
    }

    /// Its passphrase is not needed: the public keys give them.
    #[test]
    fn inverse_a_locked_wallet_is_given_the_public_keys_it_lacks() {
        let mut encrypted = wallet_of("wpkh($1/1/*)");
        encrypted.encrypt_wallet(PASSPHRASE, NOW_SECONDS).unwrap();
        let whole = encrypted.records().clone();

        let wallet = loaded(&without_cache(&whole)).unwrap();

        assert!(wallet.is_locked());
        assert_eq!(
            cache_record_count(wallet.records()),
            cache_record_count(&whole)
        );
    }

    /// A key without a derivation is its own: there is nothing to keep beside it.
    #[test]
    fn derived_a_plain_key_adds_nothing_to_the_cache() {
        let plain = "pkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
        let wallet = wallet_of(plain);

        assert_eq!(cache_record_count(wallet.records()), 0);
        assert_eq!(
            loaded(wallet.records()).unwrap().records(),
            wallet.records()
        );
    }
}
