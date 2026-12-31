//! One descriptor of a wallet and the scripts it gives.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

mod kept_keys;

use crate::chain::ChainName;
use crate::wallet::crypter::{CryptoError, MasterKey, decrypt_private_key, encrypt_private_key};
use crate::wallet::descriptor::display::StringForm;
use crate::wallet::descriptor::expand::{ExpandError, ExpandedOutput};
use crate::wallet::descriptor::taproot::build_output;
use crate::wallet::descriptor::{
    ChecksumRequirement, Descriptor, DescriptorCache, KeySource, OutputType, ScriptExpression,
    SigningKeys, parse,
};
use crate::wallet::hashes::sha256;
use crate::wallet::keys::extended::ExtendedPrivateKey;
use crate::wallet::keys::secret_text::SecretText;
use crate::wallet::keys::{KeyId, PrivateKey, PublicKey};
use crate::wallet::script::{
    pay_to_public_key_hash, pay_to_script_hash, pay_to_taproot, pay_to_witness_public_key_hash,
};
use crate::wallet::storage::RecordBatch;
use crate::wallet::storage::records::{
    DescriptorId, StoredDescriptor, cache_record_key, descriptor_key_record_key,
    encode_cache_value, encode_descriptor_key_value, prefix,
};

/// The position the node expands to complete a cache (`Expand(0, …)`).
const FIRST_POSITION: u32 = 0;

/// The private keys of a descriptor: none (watch-only), in the clear, or encrypted.
#[derive(Debug, Clone)]
pub enum DescriptorKeys {
    /// No private key.
    None,
    /// In the clear.
    Plain(SigningKeys),
    /// Encrypted under the wallet's master key.
    Encrypted(BTreeMap<KeyId, (PublicKey, Vec<u8>)>),
}

/// How the wallet keeps a private key added to one of its descriptors.
#[derive(Debug, Clone, Copy)]
pub enum KeyProtection<'key> {
    /// The wallet is not encrypted.
    InTheClear,
    /// It is, and unlocked: under its master key.
    EncryptedUnder(&'key MasterKey),
}

impl<'key> KeyProtection<'key> {
    /// The protection of a wallet that is not locked, whose master key is `master_key`.
    #[must_use]
    pub fn of_unlocked_wallet(master_key: Option<&'key MasterKey>) -> KeyProtection<'key> {
        match master_key {
            Some(master_key) => KeyProtection::EncryptedUnder(master_key),
            None => KeyProtection::InTheClear,
        }
    }
}

/// Why a descriptor could not give what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorManagerError {
    /// The "No addresses available": not ranged, `combo()`, or nothing left to derive.
    NoAddressesAvailable,
    /// The keys made beforehand are used up.
    KeypoolRanOut,
    /// The keys are encrypted and the wallet is locked.
    Locked,
    /// The cache and the keys cannot derive a position (a damaged wallet).
    CannotExpand(ExpandError),
    /// A public key that the records had is lost, and only the private ones, encrypted or not there, give it back.
    KeptKeyLost,
    /// Two public keys of the records do not go together, and the private ones, encrypted or not there, would say which is right.
    KeptKeysDisagree,
    /// A stored descriptor did not parse, with the message.
    InvalidDescriptor(String),
    /// Decryption failed: the master key is not this wallet's, or the file is damaged.
    Decryption(CryptoError),
}

impl fmt::Display for DescriptorManagerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DescriptorManagerError::NoAddressesAvailable => {
                formatter.write_str("No addresses available")
            }
            DescriptorManagerError::KeypoolRanOut => {
                formatter.write_str("Error: Keypool ran out, please call keypoolrefill first")
            }
            DescriptorManagerError::Locked => formatter.write_str("the wallet is locked"),
            DescriptorManagerError::CannotExpand(error) => {
                write!(formatter, "the descriptor gives no address: {error}")
            }
            DescriptorManagerError::KeptKeyLost => formatter.write_str(
                "a public key kept for its addresses is lost, and its private keys, which would give it back, are encrypted or not there. Any copy of this wallet has it, even an old one",
            ),
            DescriptorManagerError::KeptKeysDisagree => formatter.write_str(
                "a public key kept for its addresses is damaged, and its private keys, which would give it back, are encrypted or not there. Any copy of this wallet has it, even an old one",
            ),
            DescriptorManagerError::InvalidDescriptor(message) => {
                write!(formatter, "a stored descriptor is not valid: {message}")
            }
            DescriptorManagerError::Decryption(error) => {
                write!(formatter, "the private keys: {error}")
            }
        }
    }
}

impl std::error::Error for DescriptorManagerError {}

/// A wallet descriptor.
#[derive(Debug, Clone)]
pub struct DescriptorManager {
    descriptor_id: DescriptorId,
    chain: ChainName,
    descriptor: Descriptor,
    /// When it was created or imported, in seconds since 1970.
    pub creation_time: u64,
    next_index: i32,
    range_start: i32,
    range_end: i32,
    cache: DescriptorCache,
    /// What was put right in the cache, and is not in the records yet.
    mended: DescriptorCache,
    keys: DescriptorKeys,
    /// The scripts derived so far, by position.
    script_positions: HashMap<Vec<u8>, i32>,
    /// How a key alone gives the script of its position, when it does.
    only_key: Option<OnlyKey>,
    /// The keys derived so far, each with its first position: a stranger may name any key, and is answered without a derivation. Empty when a
    /// key gives its script.
    key_positions: HashMap<KeyId, i32>,
    /// One past the last position whose scripts are known.
    derived_end: i32,
}

/// The descriptors of one key and one script for each position: the key gives its script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnlyKey {
    PublicKeyHash,
    WitnessKeyHash,
    NestedWitnessKeyHash,
    Taproot,
}

impl OnlyKey {
    /// `None` when a position has several keys or scripts.
    fn of_descriptor(descriptor: &Descriptor) -> Option<OnlyKey> {
        match descriptor.root() {
            ScriptExpression::Pkh(_) => Some(OnlyKey::PublicKeyHash),
            ScriptExpression::Wpkh(_) => Some(OnlyKey::WitnessKeyHash),
            ScriptExpression::ScriptHash(inner)
                if matches!(inner.as_ref(), ScriptExpression::Wpkh(_)) =>
            {
                Some(OnlyKey::NestedWitnessKeyHash)
            }
            // A key that several make together is not alone: each of them has one.
            ScriptExpression::Taproot {
                internal_key,
                leaves,
            } if leaves.is_empty() && !matches!(internal_key.source, KeySource::Musig(_)) => {
                Some(OnlyKey::Taproot)
            }
            ScriptExpression::Taproot { .. }
            | ScriptExpression::ScriptHash(_)
            | ScriptExpression::RawTr(_)
            | ScriptExpression::Unused(_)
            | ScriptExpression::PublicKey(_)
            | ScriptExpression::Combo(_)
            | ScriptExpression::Multi { .. }
            | ScriptExpression::MultiA { .. }
            | ScriptExpression::Miniscript(_)
            | ScriptExpression::Wsh(_)
            | ScriptExpression::Addr(_)
            | ScriptExpression::Raw(_) => None,
        }
    }

    /// The script of the position whose key is `public_key`.
    fn script_of(self, public_key: &PublicKey) -> Option<Vec<u8>> {
        let key_hash = public_key.key_id().0;
        match self {
            OnlyKey::PublicKeyHash => Some(pay_to_public_key_hash(&key_hash)),
            OnlyKey::WitnessKeyHash => Some(pay_to_witness_public_key_hash(&key_hash)),
            OnlyKey::NestedWitnessKeyHash => {
                let witness_program = pay_to_witness_public_key_hash(&key_hash);
                Some(pay_to_script_hash(&witness_program))
            }
            OnlyKey::Taproot => {
                let output = build_output(&public_key.x_only(), &[]).ok()?;
                Some(pay_to_taproot(&output.output_key))
            }
        }
    }
}

/// The most positions that the range of a descriptor may have.
pub const MAX_RANGE_SPAN: i64 = 1_000_000;

/// Whether the descriptor `stored` is the one that `descriptor_id` names, with a range that a wallet may have: nothing else tells that a record saved from
/// a damaged file is right.
#[must_use]
pub fn is_descriptor_of(
    descriptor_id: DescriptorId,
    stored: &StoredDescriptor,
    chain: ChainName,
) -> bool {
    let Ok(parsed) = parse(&stored.text, chain, ChecksumRequirement::Required) else {
        return false;
    };
    let is_named = parsed
        .descriptors
        .first()
        .is_some_and(|descriptor| compute_descriptor_id(descriptor, chain) == descriptor_id);
    let position_count = i64::from(stored.range_end) - i64::from(stored.range_start);
    is_named && (0..=MAX_RANGE_SPAN).contains(&position_count)
}

/// SHA-256 of the compatible string with its checksum.
#[must_use]
pub fn compute_descriptor_id(descriptor: &Descriptor, chain: ChainName) -> DescriptorId {
    let compatible = descriptor.to_string_form(StringForm::Compatible, chain);
    DescriptorId(sha256(compatible.as_bytes()))
}

/// The coin type of BIP44 paths: 0 on the mainnet, 1 on the test chains.
const fn coin_type(chain: ChainName) -> u32 {
    match chain {
        ChainName::Mainnet => 0,
        ChainName::Testnet3
        | ChainName::Testnet4
        | ChainName::Signet
        | ChainName::Regtest
        | ChainName::TunedRegtest(_)
        | ChainName::OwnSignet(_)
        | ChainName::Own(_) => 1,
    }
}

/// The text of the descriptor the node generates for `output_type`: BIP44, 49, 84 or 86 from the
/// master key, account 0, `/0/*` or `/1/*`.
#[must_use]
pub fn generated_descriptor_text(
    master_public_text: &str,
    output_type: OutputType,
    is_internal: bool,
    chain: ChainName,
) -> String {
    let coin = coin_type(chain);
    let branch = u8::from(is_internal);
    let key_path = |purpose: u32| format!("{master_public_text}/{purpose}h/{coin}h/0h/{branch}/*");
    match output_type {
        OutputType::Legacy => format!("pkh({})", key_path(44)),
        OutputType::P2shSegwit => format!("sh(wpkh({}))", key_path(49)),
        OutputType::Bech32 => format!("wpkh({})", key_path(84)),
        OutputType::Bech32m => format!("tr({})", key_path(86)),
    }
}

impl DescriptorManager {
    /// A new single-key descriptor from `master`, its master private key kept, not yet topped up.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError::InvalidDescriptor`] (never for a valid master key).
    pub fn generate(
        master: &ExtendedPrivateKey,
        output_type: OutputType,
        is_internal: bool,
        chain: ChainName,
        creation_time: u64,
    ) -> Result<DescriptorManager, DescriptorManagerError> {
        let master_public_text = master.to_public().encode(chain);
        let text = generated_descriptor_text(&master_public_text, output_type, is_internal, chain);
        let parsed = parse(&text, chain, ChecksumRequirement::Optional)
            .map_err(|error| DescriptorManagerError::InvalidDescriptor(error.message))?;
        let descriptor = parsed
            .descriptors
            .into_iter()
            .next()
            .ok_or_else(|| DescriptorManagerError::InvalidDescriptor(String::new()))?;
        let mut keys = SigningKeys::new();
        keys.insert(master.private_key.clone());
        Ok(DescriptorManager::new(
            descriptor,
            chain,
            DescriptorKeys::Plain(keys),
            creation_time,
            (0, 0, 0),
        ))
    }

    /// A descriptor with `keys`, its range `(start, end, next)`.
    #[must_use]
    pub fn new(
        descriptor: Descriptor,
        chain: ChainName,
        keys: DescriptorKeys,
        creation_time: u64,
        range: (i32, i32, i32),
    ) -> DescriptorManager {
        let (range_start, range_end, next_index) = range;
        DescriptorManager {
            descriptor_id: compute_descriptor_id(&descriptor, chain),
            chain,
            only_key: OnlyKey::of_descriptor(&descriptor),
            descriptor,
            creation_time,
            next_index,
            range_start,
            range_end,
            cache: DescriptorCache::default(),
            mended: DescriptorCache::default(),
            keys,
            script_positions: HashMap::new(),
            key_positions: HashMap::new(),
            derived_end: range_start,
        }
    }

    /// A descriptor read back from its records (`Load`): the positions of its range expanded from
    /// its cache, made whole again first when the records lost a part of it.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError`]: the text does not parse, or the cache does not cover the range.
    pub fn load(
        descriptor_id: DescriptorId,
        stored: &StoredDescriptor,
        chain: ChainName,
        keys: DescriptorKeys,
        cache: DescriptorCache,
    ) -> Result<DescriptorManager, DescriptorManagerError> {
        let parsed = parse(&stored.text, chain, ChecksumRequirement::Required)
            .map_err(|error| DescriptorManagerError::InvalidDescriptor(error.message))?;
        let descriptor = parsed
            .descriptors
            .into_iter()
            .next()
            .ok_or_else(|| DescriptorManagerError::InvalidDescriptor(String::new()))?;
        let mut manager = DescriptorManager {
            descriptor_id,
            chain,
            only_key: OnlyKey::of_descriptor(&descriptor),
            descriptor,
            creation_time: stored.creation_time,
            next_index: stored.next_index,
            range_start: stored.range_start,
            range_end: stored.range_end,
            cache,
            mended: DescriptorCache::default(),
            keys,
            script_positions: HashMap::new(),
            key_positions: HashMap::new(),
            derived_end: stored.range_start,
        };
        manager.mend_kept_keys()?;
        for position in stored.range_start..stored.range_end {
            let output = manager.expand_or_mend(position)?;
            manager.record_position(position, &output);
        }
        manager.derived_end = stored.range_end.max(stored.range_start);
        Ok(manager)
    }

    /// Its ID.
    #[must_use]
    pub fn descriptor_id(&self) -> DescriptorId {
        self.descriptor_id
    }

    #[must_use]
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    #[must_use]
    pub fn cache(&self) -> &DescriptorCache {
        &self.cache
    }

    /// The next position to hand out.
    #[must_use]
    pub fn next_index(&self) -> i32 {
        self.next_index
    }

    /// The first position of its range.
    #[must_use]
    pub fn range_start(&self) -> i32 {
        self.range_start
    }

    /// One past the last position derived.
    #[must_use]
    pub fn range_end(&self) -> i32 {
        self.range_end
    }

    /// Its `walletdescriptor` record.
    #[must_use]
    pub fn stored(&self) -> StoredDescriptor {
        StoredDescriptor {
            text: self.descriptor.to_string_public(self.chain),
            creation_time: self.creation_time,
            next_index: self.next_index,
            range_start: self.range_start,
            range_end: self.range_end,
        }
    }

    /// Writes its record to `batch`.
    pub fn write_descriptor(&self, batch: &mut RecordBatch) {
        let key =
            crate::wallet::storage::records::record_key(prefix::DESCRIPTOR, &self.descriptor_id.0);
        batch.put(key, self.stored().encode());
    }

    /// Writes its private keys to `batch`, in the clear or encrypted.
    pub fn write_keys(&self, batch: &mut RecordBatch) {
        match &self.keys {
            DescriptorKeys::None => {}
            DescriptorKeys::Plain(keys) => {
                for (_, private_key) in keys.iter() {
                    let public_key = private_key.public_key();
                    let key = descriptor_key_record_key(
                        prefix::DESCRIPTOR_KEY,
                        &self.descriptor_id,
                        &public_key,
                    );
                    let value = encode_descriptor_key_value(&public_key, private_key);
                    batch.put(key, value.to_vec());
                }
            }
            DescriptorKeys::Encrypted(encrypted) => {
                for (public_key, ciphertext) in encrypted.values() {
                    let key = descriptor_key_record_key(
                        prefix::DESCRIPTOR_CRYPTED_KEY,
                        &self.descriptor_id,
                        public_key,
                    );
                    batch.put(
                        key,
                        crate::wallet::storage::records::encode_bytes(ciphertext),
                    );
                }
            }
        }
    }

    /// Whether it holds private keys, encrypted or not.
    #[must_use]
    pub fn has_private_keys(&self) -> bool {
        match &self.keys {
            DescriptorKeys::None => false,
            DescriptorKeys::Plain(keys) => !keys.is_empty(),
            DescriptorKeys::Encrypted(encrypted) => !encrypted.is_empty(),
        }
    }

    /// Whether it holds the private key of `key_id`, encrypted or not.
    #[must_use]
    pub fn has_private_key_of(&self, key_id: &KeyId) -> bool {
        match &self.keys {
            DescriptorKeys::None => false,
            DescriptorKeys::Plain(keys) => keys.get(key_id).is_some(),
            DescriptorKeys::Encrypted(encrypted) => encrypted.contains_key(key_id),
        }
    }

    /// Whether its keys are encrypted.
    #[must_use]
    pub fn has_encrypted_keys(&self) -> bool {
        matches!(&self.keys, DescriptorKeys::Encrypted(encrypted) if !encrypted.is_empty())
    }

    /// Whether it holds private keys in the clear.
    #[must_use]
    pub fn has_clear_keys(&self) -> bool {
        matches!(&self.keys, DescriptorKeys::Plain(keys) if !keys.is_empty())
    }

    /// Its private keys in the clear: as held, or decrypted with `master_key`.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError::Locked`] when encrypted without a master key.
    pub fn signing_keys(
        &self,
        master_key: Option<&MasterKey>,
    ) -> Result<SigningKeys, DescriptorManagerError> {
        match &self.keys {
            DescriptorKeys::None => Ok(SigningKeys::new()),
            DescriptorKeys::Plain(keys) => Ok(keys.clone()),
            DescriptorKeys::Encrypted(encrypted) => {
                let master_key = master_key.ok_or(DescriptorManagerError::Locked)?;
                let mut keys = SigningKeys::new();
                for (public_key, ciphertext) in encrypted.values() {
                    let private_key = decrypt_private_key(master_key, ciphertext, public_key)
                        .map_err(DescriptorManagerError::Decryption)?;
                    keys.insert(private_key);
                }
                Ok(keys)
            }
        }
    }

    /// Whether `master_key` opens every encrypted key.
    #[must_use]
    pub fn opens_with(&self, master_key: &MasterKey) -> bool {
        match &self.keys {
            DescriptorKeys::Encrypted(_) => self.signing_keys(Some(master_key)).is_ok(),
            DescriptorKeys::None => true,
            DescriptorKeys::Plain(keys) => keys.is_empty(),
        }
    }

    /// `Encrypt`: the keys encrypted under `master_key`, written to `batch` in place of the clear
    /// ones, which leave the file with it.
    pub fn encrypt(&mut self, master_key: &MasterKey, batch: &mut RecordBatch) {
        let DescriptorKeys::Plain(keys) = &self.keys else {
            return;
        };
        batch.remove_erased_values_from_the_file();
        let mut encrypted = BTreeMap::new();
        for (key_id, private_key) in keys.iter() {
            let public_key = private_key.public_key();
            let ciphertext = encrypt_private_key(master_key, private_key);
            batch.erase(descriptor_key_record_key(
                prefix::DESCRIPTOR_KEY,
                &self.descriptor_id,
                &public_key,
            ));
            batch.put(
                descriptor_key_record_key(
                    prefix::DESCRIPTOR_CRYPTED_KEY,
                    &self.descriptor_id,
                    &public_key,
                ),
                crate::wallet::storage::records::encode_bytes(&ciphertext),
            );
            encrypted.insert(*key_id, (public_key, ciphertext));
        }
        self.keys = DescriptorKeys::Encrypted(encrypted);
    }

    /// Adds a private key, kept as `protection` says. A descriptor whose keys are encrypted never
    /// goes back to keys in the clear.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError::Locked`] for a key in the clear given to such a descriptor.
    pub fn add_key(
        &mut self,
        private_key: PrivateKey,
        protection: KeyProtection<'_>,
        batch: &mut RecordBatch,
    ) -> Result<(), DescriptorManagerError> {
        match protection {
            KeyProtection::EncryptedUnder(master_key) => {
                self.add_encrypted_key(&private_key, master_key, batch);
                Ok(())
            }
            KeyProtection::InTheClear => self.add_clear_key(private_key, batch),
        }
    }

    fn add_encrypted_key(
        &mut self,
        private_key: &PrivateKey,
        master_key: &MasterKey,
        batch: &mut RecordBatch,
    ) {
        self.encrypt(master_key, batch);
        let public_key = private_key.public_key();
        let ciphertext = encrypt_private_key(master_key, private_key);
        batch.put(
            descriptor_key_record_key(
                prefix::DESCRIPTOR_CRYPTED_KEY,
                &self.descriptor_id,
                &public_key,
            ),
            crate::wallet::storage::records::encode_bytes(&ciphertext),
        );
        let added = (public_key.key_id(), (public_key, ciphertext));
        match &mut self.keys {
            DescriptorKeys::Encrypted(encrypted) => {
                encrypted.insert(added.0, added.1);
            }
            DescriptorKeys::None | DescriptorKeys::Plain(_) => {
                self.keys = DescriptorKeys::Encrypted(BTreeMap::from([added]));
            }
        }
    }

    fn add_clear_key(
        &mut self,
        private_key: PrivateKey,
        batch: &mut RecordBatch,
    ) -> Result<(), DescriptorManagerError> {
        if matches!(self.keys, DescriptorKeys::Encrypted(_)) {
            return Err(DescriptorManagerError::Locked);
        }
        let public_key = private_key.public_key();
        batch.put(
            descriptor_key_record_key(prefix::DESCRIPTOR_KEY, &self.descriptor_id, &public_key),
            encode_descriptor_key_value(&public_key, &private_key).to_vec(),
        );
        if let DescriptorKeys::Plain(keys) = &mut self.keys {
            keys.insert(private_key);
            return Ok(());
        }
        let mut keys = SigningKeys::new();
        keys.insert(private_key);
        self.keys = DescriptorKeys::Plain(keys);
        Ok(())
    }

    /// Whether `script` is one of its derived scripts.
    #[must_use]
    pub fn is_mine(&self, script: &[u8]) -> bool {
        self.script_positions.contains_key(script)
    }

    /// The position of `script`, if derived.
    #[must_use]
    pub fn position_of(&self, script: &[u8]) -> Option<i32> {
        self.script_positions.get(script).copied()
    }

    /// The first position whose keys include `public_key`, if derived.
    #[must_use]
    pub(crate) fn position_of_key(&self, public_key: &PublicKey) -> Option<i32> {
        match self.only_key {
            Some(only_key) => self.position_of(&only_key.script_of(public_key)?),
            None => self.key_positions.get(&public_key.key_id()).copied(),
        }
    }

    /// Every derived script, with its position.
    pub fn scripts(&self) -> impl ExactSizeIterator<Item = (&Vec<u8>, &i32)> {
        self.script_positions.iter()
    }

    /// Single type, ranged, and private keys or positions left or a self-expanding descriptor.
    #[must_use]
    pub fn can_get_addresses(&self) -> bool {
        let has_room = self.has_private_keys()
            || self.next_index < self.range_end
            || self.descriptor.can_self_expand();
        self.descriptor.is_single_type() && self.descriptor.is_range() && has_room
    }

    /// `script`, handed out and not used after all, is the next one again if it was the last handed
    /// out; whether it was.
    pub fn return_script(&mut self, script: &[u8], batch: &mut RecordBatch) -> bool {
        let is_last_handed_out = self
            .position_of(script)
            .is_some_and(|position| position.checked_add(1) == Some(self.next_index));
        if is_last_handed_out {
            self.next_index -= 1;
            self.write_descriptor(batch);
        }
        is_last_handed_out
    }

    /// Positions derived but not handed out.
    #[must_use]
    pub fn keypool_size(&self) -> u32 {
        u32::try_from(self.range_end.saturating_sub(self.next_index)).unwrap_or(0)
    }

    /// The descriptor at `position`, from the cache only.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError::CannotExpand`].
    pub fn expand_from_cache(
        &self,
        position: i32,
    ) -> Result<ExpandedOutput, DescriptorManagerError> {
        let position = u32::try_from(position)
            .map_err(|_| DescriptorManagerError::CannotExpand(ExpandError::DerivationFailed))?;
        let cache_attempt = self.descriptor.expand(position, None, Some(&self.cache));
        match cache_attempt {
            Ok((output, _)) => Ok(output),
            Err(ExpandError::PrivateKeyNeeded) if self.descriptor.can_self_expand() => {
                let (output, _) = self
                    .descriptor
                    .expand(position, None, None)
                    .map_err(DescriptorManagerError::CannotExpand)?;
                Ok(output)
            }
            Err(error) => Err(DescriptorManagerError::CannotExpand(error)),
        }
    }

    /// The descriptor at `position`, from the keys of its cache alone; `None` when it lacks one.
    fn expand_from_kept_keys(&self, position: i32) -> Option<ExpandedOutput> {
        let position = u32::try_from(position).ok()?;
        let expanded = self.descriptor.expand(position, None, Some(&self.cache));
        expanded.ok().map(|(output, _written)| output)
    }

    /// Derives up to `next_index + target_size` (1 for an unranged descriptor), the new cache
    /// entries and the descriptor written to `batch`.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError`] when a position needs a private key that is locked.
    pub fn top_up(
        &mut self,
        target_size: u32,
        master_key: Option<&MasterKey>,
        batch: &mut RecordBatch,
    ) -> Result<Vec<Vec<u8>>, DescriptorManagerError> {
        let new_end = self.end_to_derive(target_size);
        let mut signing_keys: Option<SigningKeys> = None;
        let mut new_scripts = Vec::new();
        for position in self.derived_end..new_end {
            let output = if let Some(output) = self.expand_from_kept_keys(position) {
                output
            } else {
                if signing_keys.is_none() && !self.descriptor.can_self_expand() {
                    signing_keys = Some(self.signing_keys(master_key)?);
                }
                self.expand_and_cache(position, signing_keys.as_ref(), batch)?
            };
            new_scripts.extend(output.script_pubkeys.iter().cloned());
            self.record_position(position, &output);
            self.derived_end = position.saturating_add(1);
        }
        self.range_end = new_end.max(self.range_end);
        self.write_descriptor(batch);
        Ok(new_scripts)
    }

    /// Where the derived positions end once there are `target_size` of them past the next one.
    fn end_to_derive(&self, target_size: u32) -> i32 {
        if !self.descriptor.is_range() {
            return 1;
        }
        let target = i32::try_from(target_size).unwrap_or(i32::MAX);
        self.next_index.saturating_add(target).max(self.range_end)
    }

    /// Adds to the cache the last hardened keys an older wallet did not write.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError`] when the keys are locked or the descriptor does not expand.
    pub fn upgrade_cache(
        &mut self,
        master_key: Option<&MasterKey>,
        batch: &mut RecordBatch,
    ) -> Result<(), DescriptorManagerError> {
        if !self.cache.last_hardened_keys.is_empty() {
            return Ok(());
        }
        let signing_keys = self.signing_keys(master_key)?;
        let (_, written) = self
            .descriptor
            .expand(FIRST_POSITION, Some(&signing_keys), None)
            .map_err(DescriptorManagerError::CannotExpand)?;
        let added = self.cache.merge_new(&written);
        write_cache_items(&self.descriptor_id, &added, batch);
        Ok(())
    }

    /// Adds to the cache the keys that the public ones give alone, when it lacks them: this wallet does without, and others take a descriptor
    /// without them for damaged.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError`] when the descriptor does not expand.
    pub fn complete_public_cache(
        &mut self,
        batch: &mut RecordBatch,
    ) -> Result<(), DescriptorManagerError> {
        let mended = std::mem::take(&mut self.mended);
        write_cache_items(&self.descriptor_id, &mended, batch);
        let has_positions = self.range_start < self.range_end;
        let is_whole = self.expand_from_kept_keys(self.range_start).is_some();
        if is_whole || !has_positions || !self.descriptor.can_self_expand() {
            return Ok(());
        }
        self.expand_and_cache(self.range_start, None, batch)
            .map(drop)
    }

    /// Expands `position` with the private keys, which one that derives without them does not need, and caches what the node caches.
    fn expand_and_cache(
        &mut self,
        position: i32,
        signing_keys: Option<&SigningKeys>,
        batch: &mut RecordBatch,
    ) -> Result<ExpandedOutput, DescriptorManagerError> {
        let position_u32 = u32::try_from(position)
            .map_err(|_| DescriptorManagerError::CannotExpand(ExpandError::DerivationFailed))?;
        let (output, written) = self
            .descriptor
            .expand(position_u32, signing_keys, None)
            .map_err(DescriptorManagerError::CannotExpand)?;
        let added = self.cache.merge_new(&written);
        write_cache_items(&self.descriptor_id, &added, batch);
        Ok(output)
    }

    /// Remembers the scripts and the keys of `position`: positions come in their order.
    fn record_position(&mut self, position: i32, output: &ExpandedOutput) {
        for script in &output.script_pubkeys {
            self.script_positions.insert(script.clone(), position);
        }
        if self.only_key.is_none() {
            for key_id in output.keys.keys() {
                self.key_positions.entry(*key_id).or_insert(position);
            }
        }
    }

    /// The script at `next_index`, which then moves; the range topped up to `keypool_size` first.
    ///
    /// # Errors
    ///
    /// [`DescriptorManagerError`] with the cases.
    pub fn take_next_script(
        &mut self,
        keypool_size: u32,
        master_key: Option<&MasterKey>,
        batch: &mut RecordBatch,
    ) -> Result<Vec<u8>, DescriptorManagerError> {
        if !self.can_get_addresses() {
            return Err(DescriptorManagerError::NoAddressesAvailable);
        }
        // A locked wallet hands out what is already derived.
        let topped_up = self.top_up(keypool_size, master_key, batch);
        if self.next_index >= self.range_end {
            return Err(match topped_up {
                Err(DescriptorManagerError::Decryption(error)) => {
                    DescriptorManagerError::Decryption(error)
                }
                Ok(_) | Err(_) => DescriptorManagerError::KeypoolRanOut,
            });
        }
        let output = self
            .expand_from_cache(self.next_index)
            .map_err(|_| DescriptorManagerError::KeypoolRanOut)?;
        let script = output
            .script_pubkeys
            .into_iter()
            .next()
            .ok_or(DescriptorManagerError::KeypoolRanOut)?;
        self.next_index = self.next_index.saturating_add(1);
        self.write_descriptor(batch);
        Ok(script)
    }

    /// A payment to `script` at or past `next_index` moves it past that position, then the range is
    /// topped up. Returns whether it moved. A payment to an address already behind changes nothing, and
    /// nothing is written for it: a transaction may pay the same address thousands of times.
    pub fn mark_used(
        &mut self,
        script: &[u8],
        keypool_size: u32,
        master_key: Option<&MasterKey>,
        batch: &mut RecordBatch,
    ) -> bool {
        let Some(position) = self.position_of(script) else {
            return false;
        };
        let moved = position >= self.next_index;
        if moved {
            self.next_index = position.saturating_add(1);
        }
        let end = self.end_to_derive(keypool_size);
        if !moved && self.derived_end >= end && self.range_end >= end {
            return false;
        }
        // A locked wallet cannot always top up
        if self.top_up(keypool_size, master_key, batch).is_err() {
            self.write_descriptor(batch);
        }
        moved
    }

    /// The first script of each position from `first_position` to the last one marked as used.
    pub(crate) fn first_scripts_from(&self, first_position: i32) -> Vec<Vec<u8>> {
        let mut scripts = Vec::new();
        for position in first_position..self.next_index {
            // A position is marked as used only once it is derived, so its keys are in the cache.
            let expanded = self.expand_from_cache(position).ok();
            scripts
                .extend(expanded.and_then(|expanded| expanded.script_pubkeys.into_iter().next()));
        }
        scripts
    }

    /// The string `listdescriptors` shows, without any private key; `None` when it cannot be built.
    #[must_use]
    pub fn descriptor_string(&self, keys: Option<&SigningKeys>) -> Option<String> {
        self.descriptor
            .to_normalized_string(keys, Some(&self.cache), self.chain)
    }

    /// The same with the master private keys; `None` when `keys` has none of them.
    #[must_use]
    pub fn private_descriptor_string(&self, keys: &SigningKeys) -> Option<SecretText> {
        self.descriptor.private_text(keys, self.chain)
    }

    /// The address type of its scripts, if single.
    #[must_use]
    pub fn output_type(&self) -> Option<OutputType> {
        self.descriptor.output_type()
    }

    #[must_use]
    pub fn chain(&self) -> ChainName {
        self.chain
    }

    /// Sets the next position to hand out (an import's `next_index`).
    pub fn set_next_index(&mut self, next_index: i32) {
        self.next_index = next_index;
    }

    /// Updates the range and metadata from an import of the same descriptor: the range grows, the
    /// next position never goes back.
    pub fn update_from_import(&mut self, range: (i32, i32), creation_time: u64) {
        let (start, end) = range;
        self.range_start = self.range_start.min(start);
        self.range_end = self.range_end.max(end);
        self.creation_time = creation_time;
        self.derived_end = self.derived_end.min(self.range_start);
    }
}

/// Writes the cache records for `items`.
pub fn write_cache_items(
    descriptor_id: &DescriptorId,
    items: &DescriptorCache,
    batch: &mut RecordBatch,
) {
    for (key_index, key) in &items.parent_keys {
        batch.put(
            cache_record_key(prefix::DESCRIPTOR_CACHE, descriptor_id, *key_index, None),
            encode_cache_value(key),
        );
    }
    for ((key_index, position), key) in &items.derived_keys {
        batch.put(
            cache_record_key(
                prefix::DESCRIPTOR_CACHE,
                descriptor_id,
                *key_index,
                Some(*position),
            ),
            encode_cache_value(key),
        );
    }
    for (key_index, key) in &items.last_hardened_keys {
        batch.put(
            cache_record_key(
                prefix::DESCRIPTOR_LAST_HARDENED_CACHE,
                descriptor_id,
                *key_index,
                None,
            ),
            encode_cache_value(key),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::addresses::encode_destination;
    use crate::rpc::script_display::extract_destination;
    use crate::wallet::keys::extended::CHILDREN_DERIVED;

    fn master() -> ExtendedPrivateKey {
        let seed: Vec<u8> = (0_u8..32).collect();
        ExtendedPrivateKey::from_seed(&seed).unwrap()
    }

    fn address_of(script: &[u8]) -> String {
        encode_destination(&extract_destination(script).unwrap(), ChainName::Regtest)
    }

    #[test]
    fn passing_a_generated_descriptor_hands_out_successive_addresses() {
        let mut manager = DescriptorManager::generate(
            &master(),
            OutputType::Bech32,
            false,
            ChainName::Regtest,
            0,
        )
        .unwrap();
        let mut batch = RecordBatch::new();
        let first = manager.take_next_script(10, None, &mut batch).unwrap();
        let second = manager.take_next_script(10, None, &mut batch).unwrap();
        assert_ne!(first, second);
        assert!(address_of(&first).starts_with("bcrt1q"));
        assert_eq!(manager.next_index(), 2);
        // Topped up before each address: max(next + 10, end) = 11.
        assert_eq!(manager.range_end(), 11);
        assert_eq!(manager.position_of(&second), Some(1));
    }

    #[test]
    fn breaking_an_unranged_descriptor_gives_no_address() {
        let parsed = parse(
            "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)",
            ChainName::Regtest,
            ChecksumRequirement::Optional,
        )
        .unwrap();
        let mut manager = DescriptorManager::new(
            parsed.descriptors[0].clone(),
            ChainName::Regtest,
            DescriptorKeys::None,
            0,
            (0, 0, 0),
        );
        let mut batch = RecordBatch::new();
        assert_eq!(
            manager.take_next_script(10, None, &mut batch),
            Err(DescriptorManagerError::NoAddressesAvailable)
        );
    }

    #[test]
    fn neutral_a_reloaded_descriptor_knows_the_same_scripts_without_its_keys() {
        let mut manager = DescriptorManager::generate(
            &master(),
            OutputType::Bech32m,
            true,
            ChainName::Regtest,
            7,
        )
        .unwrap();
        let mut batch = RecordBatch::new();
        manager.top_up(5, None, &mut batch).unwrap();
        let reloaded = DescriptorManager::load(
            manager.descriptor_id(),
            &manager.stored(),
            ChainName::Regtest,
            DescriptorKeys::None,
            manager.cache().clone(),
        )
        .unwrap();
        for (script, position) in manager.scripts() {
            assert_eq!(reloaded.position_of(script), Some(*position));
        }
        assert_eq!(reloaded.descriptor_id(), manager.descriptor_id());
    }

    /// Two keys for each position, one of them the same everywhere, `position_count` of them derived.
    fn multisig(position_count: u32) -> DescriptorManager {
        const EVERYWHERE: &str =
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let text = format!(
            "wsh(multi(1,{}/*,{EVERYWHERE}))",
            master().to_public().encode(ChainName::Regtest)
        );
        topped_up(&text, position_count)
    }

    fn topped_up(text: &str, position_count: u32) -> DescriptorManager {
        let parsed = parse(text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
        let mut manager = DescriptorManager::new(
            parsed.descriptors[0].clone(),
            ChainName::Regtest,
            DescriptorKeys::None,
            0,
            (0, 0, 0),
        );
        let mut batch = RecordBatch::new();
        manager.top_up(position_count, None, &mut batch).unwrap();
        manager
    }

    /// What `ask` gives, and how many keys it derived.
    fn counted<Answer>(ask: impl FnOnce() -> Answer) -> (Answer, usize) {
        let before = CHILDREN_DERIVED.get();
        let answer = ask();
        (answer, CHILDREN_DERIVED.get() - before)
    }

    /// The keys of `position`, the one that is there everywhere last.
    fn keys_of(manager: &DescriptorManager, position: i32) -> Vec<PublicKey> {
        let output = manager.expand_from_cache(position).unwrap();
        let mut keys: Vec<PublicKey> = output.keys.values().map(|(key, _)| *key).collect();
        keys.sort_by_key(|key| key.to_bytes().starts_with(&[0x02, 0x79, 0xbe]));
        keys
    }

    #[test]
    fn passing_a_key_of_several_gives_its_position_without_a_derivation() {
        let manager = multisig(40);
        for position in [0, 17, 39] {
            let [key, _everywhere] = keys_of(&manager, position)[..] else {
                panic!("two keys for each position");
            };
            assert_eq!(
                counted(|| manager.position_of_key(&key)),
                (Some(position), 0)
            );
        }
    }

    #[test]
    fn breaking_a_key_of_nobody_is_refused_without_a_derivation() {
        let manager = multisig(40);
        let far = multisig(41);
        let not_derived_here = keys_of(&far, 40)[0];

        assert_eq!(
            counted(|| manager.position_of_key(&not_derived_here)),
            (None, 0)
        );
    }

    /// The key that every position has is known by the first one; and where a key gives its script, no key is kept beside the scripts.
    #[test]
    fn neutral_a_key_is_kept_once_or_not_at_all() {
        let manager = multisig(40);
        let everywhere = keys_of(&manager, 9)[1];
        assert_eq!(manager.position_of_key(&everywhere), Some(0));
        assert_eq!(manager.key_positions.len(), 41);

        for output_type in [
            OutputType::Legacy,
            OutputType::P2shSegwit,
            OutputType::Bech32,
            OutputType::Bech32m,
        ] {
            let chain = ChainName::Regtest;
            let alone = DescriptorManager::generate(&master(), output_type, false, chain, 0);
            let mut alone = alone.unwrap();
            alone.top_up(5, None, &mut RecordBatch::new()).unwrap();
            let key = keys_of(&alone, 3)[0];
            assert_eq!(counted(|| alone.position_of_key(&key)), (Some(3), 0));
            assert!(alone.key_positions.is_empty());
        }
    }

    #[test]
    fn inverse_a_reloaded_descriptor_finds_the_same_keys() {
        let manager = multisig(12);

        let reloaded = DescriptorManager::load(
            manager.descriptor_id(),
            &manager.stored(),
            ChainName::Regtest,
            DescriptorKeys::None,
            manager.cache().clone(),
        )
        .unwrap();

        assert_eq!(reloaded.key_positions, manager.key_positions);
        assert_eq!(reloaded.key_positions.len(), 13);
    }

    /// The key of a signer is found whether the common key is alone or has a leaf beside it: another node may name it for a coin of its own.
    #[test]
    fn passing_the_key_of_a_signer_is_found_beside_the_one_that_it_makes() {
        let key_text = |byte: u8| {
            let master = ExtendedPrivateKey::from_seed(&[byte; 16]).unwrap();
            master.to_public().encode(ChainName::Regtest)
        };
        for leaf in [String::new(), format!(",pk({}/*)", key_text(3))] {
            let text = format!("tr(musig({}/*,{}/*){leaf})", key_text(1), key_text(2));
            let manager = topped_up(&text, 12);

            let output = manager.expand_from_cache(7).unwrap();
            let keys: Vec<PublicKey> = output.keys.values().map(|(key, _)| *key).collect();

            assert!(keys.len() > 2, "{text}");
            for key in keys {
                assert_eq!(manager.position_of_key(&key), Some(7), "{text}");
            }
        }
    }

    #[test]
    fn inverse_encrypting_then_decrypting_gives_the_same_keys() {
        let mut manager = DescriptorManager::generate(
            &master(),
            OutputType::Legacy,
            false,
            ChainName::Regtest,
            0,
        )
        .unwrap();
        let clear = manager.signing_keys(None).unwrap();
        let master_key = MasterKey::of_equal_bytes(5);
        let mut batch = RecordBatch::new();
        manager.encrypt(&master_key, &mut batch);
        assert!(manager.has_encrypted_keys());
        assert_eq!(
            manager.signing_keys(None),
            Err(DescriptorManagerError::Locked)
        );
        assert_eq!(manager.signing_keys(Some(&master_key)), Ok(clear));
        assert!(manager.opens_with(&master_key));
        assert!(!manager.opens_with(&MasterKey::of_equal_bytes(6)));
    }

    #[test]
    fn derived_a_payment_past_next_index_moves_it_and_the_id_is_the_compatible_hash() {
        let mut manager = DescriptorManager::generate(
            &master(),
            OutputType::P2shSegwit,
            false,
            ChainName::Regtest,
            0,
        )
        .unwrap();
        let mut batch = RecordBatch::new();
        manager.top_up(20, None, &mut batch).unwrap();
        let later = manager.expand_from_cache(7).unwrap().script_pubkeys[0].clone();
        assert!(manager.mark_used(&later, 20, None, &mut batch));
        assert_eq!(manager.next_index(), 8);
        assert_eq!(manager.range_end(), 28);
        let compatible = manager
            .descriptor()
            .to_string_form(StringForm::Compatible, ChainName::Regtest);
        assert!(compatible.contains("/49'/1'/0'/0/*"));
        assert_eq!(
            manager.descriptor_id(),
            DescriptorId(sha256(compatible.as_bytes()))
        );
    }

    /// Every wallet that receives again on one address would otherwise write its descriptor at each payment.
    #[test]
    fn neutral_a_payment_to_an_address_already_used_writes_nothing() {
        const KEYPOOL_SIZE: u32 = 20;
        let mut manager = DescriptorManager::generate(
            &master(),
            OutputType::Bech32,
            false,
            ChainName::Regtest,
            0,
        )
        .unwrap();
        let mut batch = RecordBatch::new();
        manager.top_up(KEYPOOL_SIZE, None, &mut batch).unwrap();
        let script_at =
            |position| manager.expand_from_cache(position).unwrap().script_pubkeys[0].clone();
        let (used, earlier) = (script_at(7), script_at(3));
        manager.mark_used(&used, KEYPOOL_SIZE, None, &mut batch);

        let mut later_batch = RecordBatch::new();
        for script in [&used, &earlier] {
            assert!(!manager.mark_used(script, KEYPOOL_SIZE, None, &mut later_batch));
        }
        assert!(later_batch.is_empty());

        // A larger keypool is still filled at the next payment, whatever its address.
        assert!(!manager.mark_used(&earlier, 2 * KEYPOOL_SIZE, None, &mut later_batch));
        assert_eq!(manager.range_end(), 48);
        assert!(!later_batch.is_empty());
    }
}
