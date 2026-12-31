//! New addresses, the address book, and descriptors imported into the wallet.

use super::descriptor_manager::{
    DescriptorKeys, DescriptorManager, DescriptorManagerError, KeyProtection,
    compute_descriptor_id, write_cache_items,
};
use super::{Wallet, WalletError};
use crate::rpc::addresses::encode_destination;
use crate::rpc::script_display::extract_destination;
use crate::wallet::crypter::MasterKey;
use crate::wallet::descriptor::display::StringForm;
use crate::wallet::descriptor::{Descriptor, OutputType, SigningKeys};
use crate::wallet::storage::RecordBatch;
use crate::wallet::storage::records::{
    DescriptorId, active_record_key, address_record_key, encode_string, prefix,
};

/// Why a locked wallet takes no private key: it could only keep it in the clear.
const LOCKED_WALLET: &str = "the wallet is locked, and a private key is only added encrypted";

/// The purpose of an address book entry (`AddressPurpose`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPurpose {
    /// An address of the wallet's own.
    Receive,
    /// An address paid to.
    Send,
}

impl AddressPurpose {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            AddressPurpose::Receive => "receive",
            AddressPurpose::Send => "send",
        }
    }
}

/// Why a new address could not be given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewAddressError {
    /// "Error: No `<type>` addresses available."
    NoActiveDescriptor(OutputType),
    /// The descriptor's own refusal.
    Descriptor(DescriptorManagerError),
    /// The store refused.
    Store(String),
}

impl NewAddressError {
    /// The text of the refusal.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            NewAddressError::NoActiveDescriptor(output_type) => {
                format!("Error: No {} addresses available.", output_type.name())
            }
            NewAddressError::Descriptor(DescriptorManagerError::NoAddressesAvailable) => {
                "No addresses available".to_owned()
            }
            NewAddressError::Descriptor(_) => {
                "Error: Keypool ran out, please call keypoolrefill first".to_owned()
            }
            NewAddressError::Store(text) => text.clone(),
        }
    }
}

/// `error` as the RPCs show it: the store's own words when it refused a write.
fn text_of(error: &WalletError) -> String {
    match error {
        WalletError::Store(refusal) => refusal.to_string(),
        WalletError::Descriptor(_)
        | WalletError::Corrupt(_)
        | WalletError::Randomness
        | WalletError::Locked => error.to_string(),
    }
}

/// The private keys of `import` added to `manager`, encrypted when the wallet is.
fn add_imported_keys(
    manager: &mut DescriptorManager,
    import: &DescriptorImport,
    master_key: Option<&MasterKey>,
    batch: &mut RecordBatch,
) -> Result<(), String> {
    let protection = KeyProtection::of_unlocked_wallet(master_key);
    for (_, private_key) in import.keys.iter() {
        manager
            .add_key(private_key.clone(), protection, batch)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

impl Wallet {
    /// Whether the wallet has an active change descriptor of `output_type`.
    #[must_use]
    pub fn has_active_change_descriptor(&self, output_type: OutputType) -> bool {
        self.active_internal.contains_key(&output_type)
    }
}

/// A descriptor to import.
#[derive(Debug, Clone)]
pub struct DescriptorImport {
    pub descriptor: Descriptor,
    /// Its private keys.
    pub keys: SigningKeys,
    /// `[range_start, range_end)` and `next_index`.
    pub range: (i32, i32, i32),
    /// When its keys were created.
    pub creation_time: u64,
    /// Its label, for an unranged receiving descriptor.
    pub label: String,
    /// Whether it is a change descriptor.
    pub is_internal: bool,
}

impl Wallet {
    /// The active descriptor of `output_type`.
    #[must_use]
    pub fn active_descriptor(
        &self,
        output_type: OutputType,
        is_internal: bool,
    ) -> Option<DescriptorId> {
        let active = if is_internal {
            &self.active_internal
        } else {
            &self.active_external
        };
        active.get(&output_type).copied()
    }

    /// The next receiving script of the active descriptor of `output_type`, recorded in the address
    /// book with `label` and purpose `receive`.
    ///
    /// # Errors
    ///
    /// [`NewAddressError`].
    pub fn new_receiving_script(
        &mut self,
        output_type: OutputType,
        label: &str,
    ) -> Result<Vec<u8>, NewAddressError> {
        let script = self.take_next_script(output_type, false)?;
        if let Some(destination) = extract_destination(&script) {
            let address = encode_destination(&destination, self.chain);
            self.set_address_book(&address, Some(label), Some(AddressPurpose::Receive))
                .map_err(|error| NewAddressError::Store(error.to_string()))?;
        }
        Ok(script)
    }

    /// The next change script of `output_type`; change is never written to the address book.
    ///
    /// # Errors
    ///
    /// [`NewAddressError`].
    pub fn new_change_script(
        &mut self,
        output_type: OutputType,
    ) -> Result<Vec<u8>, NewAddressError> {
        self.take_next_script(output_type, true)
    }

    fn take_next_script(
        &mut self,
        output_type: OutputType,
        is_internal: bool,
    ) -> Result<Vec<u8>, NewAddressError> {
        let descriptor_id = self
            .active_descriptor(output_type, is_internal)
            .ok_or(NewAddressError::NoActiveDescriptor(output_type))?;
        let keypool_size = self.options.keypool_size;
        let mut batch = RecordBatch::new();
        let master_key = self.unlocked_master_key.clone();
        let manager = self
            .managers
            .get_mut(&descriptor_id)
            .ok_or(NewAddressError::NoActiveDescriptor(output_type))?;
        let script = manager
            .take_next_script(keypool_size, master_key.as_ref(), &mut batch)
            .map_err(NewAddressError::Descriptor)?;
        self.write(&batch)
            .map_err(|error| NewAddressError::Store(text_of(&error)))?;
        Ok(script)
    }

    /// A change script given by [`Wallet::new_change_script`] for a transaction that was not made
    /// is given again for the next one.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn return_change_script(&mut self, script: &[u8]) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        let internal_ids: Vec<DescriptorId> = self.active_internal.values().copied().collect();
        for descriptor_id in internal_ids {
            let Some(manager) = self.managers.get_mut(&descriptor_id) else {
                continue;
            };
            if manager.return_script(script, &mut batch) {
                break;
            }
        }
        self.write(&batch)
    }

    /// The label (when given) and the purpose (when given) of `address`.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn set_address_book(
        &mut self,
        address: &str,
        label: Option<&str>,
        purpose: Option<AddressPurpose>,
    ) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        self.put_address_book_entry(address, label, purpose, &mut batch);
        self.write(&batch)
    }

    /// [`Wallet::set_address_book`], its records added to `batch`.
    fn put_address_book_entry(
        &mut self,
        address: &str,
        label: Option<&str>,
        purpose: Option<AddressPurpose>,
        batch: &mut RecordBatch,
    ) {
        let entry = self.address_book.entry(address.to_owned()).or_default();
        if let Some(label) = label {
            entry.label = Some(label.to_owned());
            batch.put(
                address_record_key(prefix::NAME, address),
                encode_string(label),
            );
        }
        if let Some(purpose) = purpose {
            entry.purpose = Some(purpose.name().to_owned());
            batch.put(
                address_record_key(prefix::PURPOSE, address),
                encode_string(purpose.name()),
            );
        }
    }

    /// Whether a descriptor of the wallet derived `script`.
    #[must_use]
    pub fn is_mine(&self, script: &[u8]) -> bool {
        self.managers
            .values()
            .any(|manager| manager.is_mine(script))
    }

    /// The descriptors that derived `script`.
    #[must_use]
    pub fn managers_of(&self, script: &[u8]) -> Vec<&DescriptorManager> {
        self.managers
            .values()
            .filter(|manager| manager.is_mine(script))
            .collect()
    }

    /// A script of the wallet without a labelled address book entry.
    #[must_use]
    pub fn is_change_script(&self, script: &[u8]) -> bool {
        if !self.is_mine(script) {
            return false;
        }
        let Some(destination) = extract_destination(script) else {
            return true;
        };
        let address = encode_destination(&destination, self.chain);
        let has_labelled_entry = self
            .address_book
            .get(&address)
            .is_some_and(|entry| entry.label.is_some());
        !has_labelled_entry
    }

    /// Every active descriptor topped up to `size` (the keypool size when `None`).
    ///
    /// # Errors
    ///
    /// [`WalletError`]: a locked wallet whose descriptors need their keys.
    pub fn top_up_keypool(&mut self, size: Option<u32>) -> Result<(), WalletError> {
        let target = size.unwrap_or(self.options.keypool_size);
        let active_ids: Vec<DescriptorId> = self
            .active_external
            .values()
            .chain(self.active_internal.values())
            .copied()
            .collect();
        let master_key = self.unlocked_master_key.clone();
        let mut batch = RecordBatch::new();
        let mut outcome = Ok(());
        for descriptor_id in active_ids {
            let Some(manager) = self.managers.get_mut(&descriptor_id) else {
                continue;
            };
            if let Err(error) = manager.top_up(target, master_key.as_ref(), &mut batch) {
                outcome = Err(WalletError::Descriptor(error));
            }
        }
        self.write(&batch)?;
        outcome
    }

    /// A new descriptor, or the update of a canonically equal one (its range widened, its keys
    /// added).
    ///
    /// # Errors
    ///
    /// The message of the "Could not add descriptor" error.
    pub fn import_descriptor(&mut self, import: &DescriptorImport) -> Result<DescriptorId, String> {
        if self.is_locked() && !import.keys.is_empty() {
            return Err(LOCKED_WALLET.to_owned());
        }
        let mut batch = RecordBatch::new();
        let added = self.add_import(import, &mut batch);
        let descriptor_id = match added {
            Ok(descriptor_id) => descriptor_id,
            Err(message) => {
                self.return_to_stored_records()
                    .map_err(|error| format!("{message}, then {}", text_of(&error)))?;
                return Err(message);
            }
        };
        self.write(&batch).map_err(|error| text_of(&error))?;
        Ok(descriptor_id)
    }

    /// [`Wallet::import_descriptor`], its records added to `batch`: the caller writes them, or
    /// undoes the change.
    fn add_import(
        &mut self,
        import: &DescriptorImport,
        batch: &mut RecordBatch,
    ) -> Result<DescriptorId, String> {
        let canonical = import
            .descriptor
            .to_string_form(StringForm::Canonical, self.chain);
        let existing = self
            .managers
            .iter()
            .find(|(_, manager)| {
                manager
                    .descriptor()
                    .to_string_form(StringForm::Canonical, self.chain)
                    == canonical
            })
            .map(|(descriptor_id, _)| *descriptor_id);
        let master_key = self.unlocked_master_key.clone();
        let descriptor_id = match existing {
            Some(descriptor_id) => self.update_descriptor(descriptor_id, import, batch)?,
            None => compute_descriptor_id(&import.descriptor, self.chain),
        };
        if existing.is_none() {
            let mut manager = DescriptorManager::new(
                import.descriptor.clone(),
                self.chain,
                DescriptorKeys::None,
                import.creation_time,
                import.range,
            );
            add_imported_keys(&mut manager, import, master_key.as_ref(), batch)?;
            manager
                .top_up(self.options.keypool_size, master_key.as_ref(), batch)
                .map_err(|error| error.to_string())?;
            self.managers.insert(descriptor_id, manager);
        }
        self.label_unranged(descriptor_id, import, batch);
        if let Some(manager) = self.managers.get(&descriptor_id) {
            manager.write_descriptor(batch);
            write_cache_items(&descriptor_id, manager.cache(), batch);
        }
        self.note_birth_time(import.creation_time);
        Ok(descriptor_id)
    }

    /// Updates a descriptor, or refuses when it covers another range.
    fn update_descriptor(
        &mut self,
        descriptor_id: DescriptorId,
        import: &DescriptorImport,
        batch: &mut RecordBatch,
    ) -> Result<DescriptorId, String> {
        let master_key = self.unlocked_master_key.clone();
        let keypool_size = self.options.keypool_size;
        let Some(manager) = self.managers.get_mut(&descriptor_id) else {
            return Err("can only update matching descriptor".to_owned());
        };
        let (start, end, next) = import.range;
        if import.descriptor.is_range()
            && (start > manager.range_start() || end < manager.range_end())
        {
            return Err(format!(
                "new range must include current range = [{},{}]",
                manager.range_start(),
                manager.range_end().saturating_sub(1)
            ));
        }
        manager.update_from_import((start, end), import.creation_time);
        manager.set_next_index(next);
        add_imported_keys(manager, import, master_key.as_ref(), batch)?;
        manager
            .top_up(keypool_size, master_key.as_ref(), batch)
            .map_err(|error| error.to_string())?;
        Ok(descriptor_id)
    }

    /// Labels the addresses of an unranged receiving descriptor.
    fn label_unranged(
        &mut self,
        descriptor_id: DescriptorId,
        import: &DescriptorImport,
        batch: &mut RecordBatch,
    ) {
        if !import.descriptor.is_range() && !import.is_internal {
            self.label_addresses_of(descriptor_id, &import.label, batch);
        }
    }

    /// Gives `label` to every address of a descriptor, as addresses to be paid at.
    pub(super) fn label_addresses_of(
        &mut self,
        descriptor_id: DescriptorId,
        label: &str,
        batch: &mut RecordBatch,
    ) {
        let Some(manager) = self.managers.get(&descriptor_id) else {
            return;
        };
        let scripts: Vec<Vec<u8>> = manager
            .scripts()
            .map(|(script, _)| script.clone())
            .collect();
        for script in scripts {
            if let Some(destination) = extract_destination(&script) {
                let address = encode_destination(&destination, self.chain);
                self.put_address_book_entry(
                    &address,
                    Some(label),
                    Some(AddressPurpose::Receive),
                    batch,
                );
            }
        }
    }

    /// `descriptor_id` becomes the active descriptor of its type; the one it replaces is no longer
    /// active.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn activate_descriptor(
        &mut self,
        descriptor_id: DescriptorId,
        output_type: OutputType,
        is_internal: bool,
    ) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        self.set_active(descriptor_id, output_type, is_internal, &mut batch);
        self.write(&batch)
    }

    /// `descriptor_id` is no longer active for its type, if it was.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn deactivate_descriptor(
        &mut self,
        descriptor_id: DescriptorId,
        output_type: OutputType,
        is_internal: bool,
    ) -> Result<(), WalletError> {
        let active = if is_internal {
            &mut self.active_internal
        } else {
            &mut self.active_external
        };
        if active.get(&output_type) != Some(&descriptor_id) {
            return Ok(());
        }
        active.remove(&output_type);
        let mut batch = RecordBatch::new();
        batch.erase(active_record_key(is_internal, output_type));
        self.write(&batch)
    }

    /// The private keys of every descriptor, for signing and `listdescriptors`.
    ///
    /// # Errors
    ///
    /// [`WalletError::Locked`] when encrypted and locked.
    pub fn all_signing_keys(&self) -> Result<SigningKeys, WalletError> {
        let mut keys = SigningKeys::new();
        for manager in self.managers.values() {
            let descriptor_keys = manager
                .signing_keys(self.unlocked_master_key.as_ref())
                .map_err(|error| match error {
                    DescriptorManagerError::Locked => WalletError::Locked,
                    other => WalletError::Descriptor(other),
                })?;
            keys.merge(descriptor_keys);
        }
        Ok(keys)
    }
}
