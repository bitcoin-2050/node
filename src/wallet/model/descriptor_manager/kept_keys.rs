//! The public keys that a wallet keeps beside its private ones, to give addresses while it is locked. A wallet saved from a damaged file may have lost one,
//! or hold another in its place, whose addresses nobody could spend from: they are made again from what the wallet still has.

use super::{DescriptorCache, DescriptorKeys, DescriptorManager, DescriptorManagerError};
use crate::wallet::descriptor::expand::{ExpandError, ExpandedOutput};
use crate::wallet::descriptor::{KeyExpression, KeySource, SigningKeys};
use crate::wallet::keys::extended::ExtendedPublicKey;
use crate::wallet::keys::path::ChildNumber;

impl DescriptorManager {
    /// Puts back each key that comes before the positions, when it is lost or is not the one that the others give.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError::KeptKeysDisagree`] when two kept keys do not go together and the private ones, encrypted, cannot say which is right.
    pub(super) fn mend_kept_keys(&mut self) -> Result<(), DescriptorManagerError> {
        if self.range_start >= self.range_end || !self.has_extended_keys() {
            return Ok(());
        }
        if let Some(computed) = self.compute_kept_keys() {
            self.put_right(&computed);
            return Ok(());
        }
        for (key_index, parent) in self.parents_from_last_hardened_keys()? {
            match self.cache.parent_keys.get(&key_index) {
                Some(kept) if *kept == parent => {}
                Some(_) => return Err(DescriptorManagerError::KeptKeysDisagree),
                None => {
                    self.cache.parent_keys.insert(key_index, parent.clone());
                    self.mended.parent_keys.insert(key_index, parent);
                }
            }
        }
        Ok(())
    }

    /// The descriptor at `position` from the kept keys, or from the private ones when the key of this very position is lost.
    pub(super) fn expand_or_mend(
        &mut self,
        position: i32,
    ) -> Result<ExpandedOutput, DescriptorManagerError> {
        let from_kept_keys = self.expand_from_cache(position);
        if !matches!(
            from_kept_keys,
            Err(DescriptorManagerError::CannotExpand(
                ExpandError::PrivateKeyNeeded
            ))
        ) {
            return from_kept_keys;
        }
        let DescriptorKeys::Plain(keys) = &self.keys else {
            return Err(DescriptorManagerError::KeptKeyLost);
        };
        let position = u32::try_from(position)
            .map_err(|_| DescriptorManagerError::CannotExpand(ExpandError::DerivationFailed))?;
        let (output, computed) = self
            .descriptor
            .expand(position, Some(keys), None)
            .map_err(|_| DescriptorManagerError::KeptKeyLost)?;
        self.put_right(&computed);
        Ok(output)
    }

    fn has_extended_keys(&self) -> bool {
        let keys = self.descriptor.key_expressions();
        keys.iter()
            .any(|key| !matches!(key.source, KeySource::Single { .. }))
    }

    /// The keys to keep, computed from the descriptor alone or from the private keys; `None` when these are encrypted, or are not all here.
    fn compute_kept_keys(&self) -> Option<DescriptorCache> {
        let no_keys = SigningKeys::new();
        let keys = match &self.keys {
            DescriptorKeys::Plain(keys) => keys,
            DescriptorKeys::None | DescriptorKeys::Encrypted(_) => &no_keys,
        };
        let position = u32::try_from(self.range_start).ok()?;
        let expanded = self.descriptor.expand(position, Some(keys), None);
        expanded.ok().map(|(_output, computed)| computed)
    }

    fn put_right(&mut self, computed: &DescriptorCache) {
        for (key_index, key) in &computed.parent_keys {
            if self.cache.parent_keys.get(key_index) != Some(key) {
                self.cache.parent_keys.insert(*key_index, key.clone());
                self.mended.parent_keys.insert(*key_index, key.clone());
            }
        }
        for (place, key) in &computed.derived_keys {
            if self.cache.derived_keys.get(place) != Some(key) {
                self.cache.derived_keys.insert(*place, key.clone());
                self.mended.derived_keys.insert(*place, key.clone());
            }
        }
        for (key_index, key) in &computed.last_hardened_keys {
            // An older wallet has none, and is given them by the upgrade of its cache.
            let is_another = |kept: &ExtendedPublicKey| kept != key;
            if self
                .cache
                .last_hardened_keys
                .get(key_index)
                .is_some_and(is_another)
            {
                self.cache
                    .last_hardened_keys
                    .insert(*key_index, key.clone());
                self.mended
                    .last_hardened_keys
                    .insert(*key_index, key.clone());
            }
        }
    }

    /// For each key whose path has a hardened step, the key before the positions, from the one kept at its last hardened step.
    fn parents_from_last_hardened_keys(
        &self,
    ) -> Result<Vec<(u32, ExtendedPublicKey)>, DescriptorManagerError> {
        let mut parents = Vec::new();
        for key in self.descriptor.key_expressions() {
            let last_hardened = self.cache.last_hardened_keys.get(&key.expression_index);
            if let (Some(last_hardened), Some(steps)) = (last_hardened, steps_after_hardened(key)) {
                let parent = last_hardened.derive_path(steps).map_err(|_| {
                    DescriptorManagerError::CannotExpand(ExpandError::DerivationFailed)
                })?;
                parents.push((key.expression_index, parent));
            }
        }
        Ok(parents)
    }
}

/// The steps of the path of `key` after its last hardened one.
fn steps_after_hardened(key: &KeyExpression) -> Option<&[ChildNumber]> {
    let KeySource::Extended { path, .. } = &key.source else {
        return None;
    };
    let last_hardened = path.last_hardened_position()?;
    path.steps().get(last_hardened.saturating_add(1)..)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "in a test, a failure is the test failure, with its location"
    )]

    use std::collections::BTreeMap;

    use crate::chain::ChainName;
    use crate::wallet::descriptor::parse::{ChecksumRequirement, parse};
    use crate::wallet::keys::extended::ExtendedPrivateKey;
    use crate::wallet::model::addresses::DescriptorImport;
    use crate::wallet::model::test_support::test_wallet;
    use crate::wallet::model::{CreateOptions, InitialContents, Wallet, WalletError};
    use crate::wallet::options::WalletOptions;
    use crate::wallet::storage::memory::MemoryStore;
    use crate::wallet::storage::records::{prefix, split_key};
    use crate::wallet::storage::{RecordBatch, WalletStore};

    const PASSPHRASE: &[u8] = b"kept keys passphrase";
    const NOW_SECONDS: u64 = 1_800_000_000;
    /// The key before the positions, and the one at the last hardened step.
    const KEPT_KEYS: [&str; 2] = [
        prefix::DESCRIPTOR_CACHE,
        prefix::DESCRIPTOR_LAST_HARDENED_CACHE,
    ];

    type Records = BTreeMap<Vec<u8>, Vec<u8>>;

    fn locked_wallet() -> Wallet {
        let mut wallet = test_wallet();
        wallet.encrypt_wallet(PASSPHRASE, NOW_SECONDS).unwrap();
        wallet
    }

    fn is_record_of(key: &[u8], record_prefix: &str) -> bool {
        split_key(key).is_some_and(|(found_prefix, _)| found_prefix == record_prefix)
    }

    fn without(records: &Records, lost_prefixes: &[&str]) -> Records {
        let is_kept = |key: &[u8]| !lost_prefixes.iter().any(|lost| is_record_of(key, lost));
        let records = records.clone().into_iter();
        records.filter(|(key, _value)| is_kept(key)).collect()
    }

    /// `records` with the first key before the positions in the place of the last one: it reads as well, and is not the key of that descriptor.
    fn with_the_key_of_another_descriptor(records: &Records) -> Records {
        let mut damaged = records.clone();
        let is_kept_key = |key: &&Vec<u8>| is_record_of(key, prefix::DESCRIPTOR_CACHE);
        let first = records.keys().find(is_kept_key).unwrap();
        let last = records.keys().rfind(is_kept_key).unwrap();
        let of_the_first = records.get(first).unwrap().clone();
        assert_ne!(Some(&of_the_first), records.get(last));
        damaged.insert(last.clone(), of_the_first);
        damaged
    }

    fn loaded(records: &Records) -> Result<Wallet, WalletError> {
        let mut store = MemoryStore::new();
        let mut batch = RecordBatch::new();
        for (key, value) in records {
            batch.put(key.clone(), value.clone());
        }
        store.apply(&batch).unwrap();
        let options = WalletOptions::default();
        Wallet::load("saved", ChainName::Regtest, Box::new(store), options)
    }

    /// What a wallet that does not load says after the descriptor it names.
    fn refusal_of(records: &Records) -> String {
        let Err(WalletError::Corrupt(found)) = loaded(records) else {
            panic!("the wallet loads");
        };
        let (named, reason) = found.split_once(": ").unwrap();
        assert!(named.starts_with("descriptor "), "{found}");
        reason.to_owned()
    }

    #[test]
    fn breaking_a_lost_key_is_computed_again_from_the_private_ones() {
        let whole = test_wallet().records().clone();

        let wallet = loaded(&without(&whole, &[prefix::DESCRIPTOR_CACHE])).unwrap();

        assert_eq!(wallet.records(), &whole);
    }

    /// Its addresses would be those of nobody.
    #[test]
    fn breaking_a_key_that_is_not_that_of_the_private_ones_is_put_right() {
        let whole = test_wallet().records().clone();

        let wallet = loaded(&with_the_key_of_another_descriptor(&whole)).unwrap();

        assert_eq!(wallet.records(), &whole);
    }

    /// The passphrase is not needed: the key at the last hardened step gives it.
    #[test]
    fn inverse_a_locked_wallet_gets_its_lost_key_from_the_last_hardened_one() {
        let whole = locked_wallet().records().clone();

        let wallet = loaded(&without(&whole, &[prefix::DESCRIPTOR_CACHE])).unwrap();

        assert!(wallet.is_locked());
        assert_eq!(wallet.records(), &whole);
    }

    #[test]
    fn breaking_a_locked_wallet_that_cannot_compute_its_key_says_where_it_is() {
        let whole = locked_wallet().records().clone();

        assert_eq!(
            refusal_of(&without(&whole, &KEPT_KEYS)),
            "a public key kept for its addresses is lost, and its private keys, which would give it back, are encrypted or not there. Any copy of this wallet has it, even an old one"
        );
        assert_eq!(
            refusal_of(&with_the_key_of_another_descriptor(&whole)),
            "a public key kept for its addresses is damaged, and its private keys, which would give it back, are encrypted or not there. Any copy of this wallet has it, even an old one"
        );
    }

    /// Hardened positions have a key each.
    #[test]
    fn derived_the_lost_key_of_a_single_position_is_computed_again() {
        let master_key = ExtendedPrivateKey::from_seed(&[7; 16]).unwrap();
        let written_key = master_key.encode(ChainName::Regtest).into_string();
        let text = format!("wpkh({written_key}/3h/*h)");
        let mut parsed = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
        let contents = CreateOptions {
            contents: InitialContents::Blank,
            ..CreateOptions::default()
        };
        let store = Box::new(MemoryStore::new());
        let options = WalletOptions::default();
        let mut wallet =
            Wallet::create("hardened", ChainName::Regtest, store, options, &contents).unwrap();
        wallet
            .import_descriptor(&DescriptorImport {
                descriptor: parsed.descriptors.remove(0),
                keys: parsed.keys,
                range: (0, 5, 0),
                creation_time: 0,
                label: String::new(),
                is_internal: false,
            })
            .unwrap();
        let whole = wallet.records().clone();
        let mut damaged = whole.clone();
        let is_kept_key = |key: &&Vec<u8>| is_record_of(key, prefix::DESCRIPTOR_CACHE);
        let third = whole.keys().filter(is_kept_key).nth(2).unwrap();
        damaged.remove(third);

        assert_eq!(loaded(&damaged).unwrap().records(), &whole);
    }
}
