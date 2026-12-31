//! The extended keys (BIP32) of a wallet, and the descriptors that use them.

use std::collections::BTreeMap;

use super::{ActiveRole, Wallet, WalletError};
use crate::wallet::descriptor::display::StringForm;
use crate::wallet::descriptor::{Descriptor, KeySource, OutputType};
use crate::wallet::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use crate::wallet::keys::{KeyId, PrivateKey};
use crate::wallet::model::descriptor_manager::{DescriptorManager, compute_descriptor_id};
use crate::wallet::storage::RecordBatch;
use crate::wallet::storage::records::DescriptorId;

/// Which extended keys are looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HdKeyFilter {
    All,
    /// Those of the descriptors that give new addresses.
    Active,
    /// Those kept for later, in `unused()`.
    Unused,
}

/// An extended key of the wallet, and the descriptors that use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HdKeyUse {
    pub(crate) key: ExtendedPublicKey,
    pub(crate) descriptors: Vec<DescriptorId>,
}

impl Wallet {
    /// The extended keys that `filter` lets through, in the order of their public keys.
    pub(crate) fn hd_keys(&self, filter: HdKeyFilter) -> Vec<HdKeyUse> {
        let mut found: BTreeMap<(Vec<u8>, [u8; 32]), HdKeyUse> = BTreeMap::new();
        for (descriptor_id, manager) in self.managers() {
            let is_wanted = match filter {
                HdKeyFilter::All => true,
                HdKeyFilter::Active => self.active_role(descriptor_id).is_some(),
                HdKeyFilter::Unused => !manager.descriptor().has_scripts(),
            };
            if !is_wanted {
                continue;
            }
            for expression in manager.descriptor().key_expressions() {
                let KeySource::Extended { root, .. } = &expression.source else {
                    continue;
                };
                let place = (root.public_key.to_bytes(), *root.chain_code.as_bytes());
                let key_use = found.entry(place).or_insert_with(|| HdKeyUse {
                    key: root.clone(),
                    descriptors: Vec::new(),
                });
                if !key_use.descriptors.contains(descriptor_id) {
                    key_use.descriptors.push(*descriptor_id);
                }
            }
        }
        found.into_values().collect()
    }

    /// Whether the wallet has `descriptor`, however it is written.
    pub(crate) fn has_descriptor(&self, descriptor: &Descriptor) -> bool {
        let canonical = |one: &Descriptor| one.to_string_form(StringForm::Canonical, self.chain);
        let wanted = canonical(descriptor);
        let mut known = self.managers.values();
        known.any(|manager| canonical(manager.descriptor()) == wanted)
    }

    /// Whether the wallet has the private key of `key_id`, encrypted or not.
    pub(crate) fn has_private_key_of(&self, key_id: &KeyId) -> bool {
        let mut managers = self.managers.values();
        managers.any(|manager| manager.has_private_key_of(key_id))
    }

    /// The private side of `key`, `None` when the wallet does not have it.
    ///
    /// # Errors
    ///
    /// [`WalletError::Locked`].
    pub(crate) fn private_hd_key(
        &self,
        key: &ExtendedPublicKey,
    ) -> Result<Option<ExtendedPrivateKey>, WalletError> {
        let keys = self.all_signing_keys()?;
        let private_key: Option<&PrivateKey> = keys.get(&key.public_key.key_id());
        Ok(private_key.map(|private_key| ExtendedPrivateKey {
            place: key.place,
            chain_code: key.chain_code.clone(),
            private_key: private_key.clone(),
        }))
    }

    /// The descriptor of `output_type` that `master` gives, made active; `None` when the wallet has it
    /// already.
    ///
    /// # Errors
    ///
    /// [`WalletError`]: nothing is then added.
    pub(crate) fn add_generated_descriptor(
        &mut self,
        master: &ExtendedPrivateKey,
        output_type: OutputType,
        is_internal: bool,
        now: u64,
    ) -> Result<Option<DescriptorId>, WalletError> {
        if self.is_locked() {
            return Err(WalletError::Locked);
        }
        let manager =
            DescriptorManager::generate(master, output_type, is_internal, self.chain, now)?;
        let descriptor_id = compute_descriptor_id(manager.descriptor(), self.chain);
        if self.managers.contains_key(&descriptor_id) {
            return Ok(None);
        }
        let role = ActiveRole {
            output_type,
            is_internal,
        };
        let mut batch = RecordBatch::new();
        self.activate_generated(manager, role, &mut batch)
            .map_err(|failure| self.undo_after(failure))?;
        self.note_birth_time(now);
        self.write(&batch)?;
        Ok(Some(descriptor_id))
    }

    /// Sets or clears `flag`, written at once.
    ///
    /// # Errors
    ///
    /// [`WalletError`]: the flag is then as it was.
    pub(crate) fn change_flag(&mut self, flag: u64, is_set: bool) -> Result<(), WalletError> {
        if is_set {
            self.flags.0 |= flag;
        } else {
            self.flags.0 &= !flag;
        }
        let mut batch = RecordBatch::new();
        self.write_flags(&mut batch);
        self.write(&batch)
    }
}
