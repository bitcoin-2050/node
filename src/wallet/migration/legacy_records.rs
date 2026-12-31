//! What the records of a legacy wallet hold: its keys, the scripts it knows, those it watches, and the seeds its keys came from.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

use bitcoin2050_primitives::{ByteReader, DecodeError};
use zeroize::Zeroize;

use super::MigrationError;
use crate::rpc::script_display::{OutputType, solve};
use crate::wallet::crypter::{MasterKey, decrypt_master_key, decrypt_private_key};
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::descriptor::expand::ExpandedOutput;
use crate::wallet::hashes::{HASH160_BYTES, double_sha256, hash160};
use crate::wallet::keys::path::{ChildNumber, KeyPath, parse_key_path};
use crate::wallet::keys::{KeyId, PrivateKey, PublicKey};
use crate::wallet::model::WalletFlags;
use crate::wallet::script::pay_to_witness_public_key_hash;
use crate::wallet::serialize::{read_var_bytes, read_var_string};
use crate::wallet::storage::legacy_wallet::WalletRecord;
use crate::wallet::storage::records::{
    StoredMasterKey, decode_fixed, decode_legacy_key_value, prefix, split_key,
};

/// The kinds of records that only a legacy wallet has: none of them stays in the new one.
mod legacy_prefix {
    pub(super) const KEY: &str = "key";
    pub(super) const CRYPTED_KEY: &str = "ckey";
    /// A key kept with a date and a comment: nothing reads it any more.
    pub(super) const OLD_KEY: &str = "wkey";
    pub(super) const KEY_METADATA: &str = "keymeta";
    pub(super) const SCRIPT: &str = "cscript";
    pub(super) const WATCHED_SCRIPT: &str = "watchs";
    pub(super) const WATCHED_SCRIPT_METADATA: &str = "watchmeta";
    pub(super) const HD_CHAIN: &str = "hdchain";
    pub(super) const DEFAULT_KEY: &str = "defaultkey";
    pub(super) const POOL: &str = "pool";
}

/// The longest script that can be behind a hash: a longer one can never be spent (`MAX_SCRIPT_ELEMENT_SIZE`).
const MOST_REDEEM_SCRIPT_BYTES: usize = 520;
/// What a watched script's record holds.
const WATCHED: u8 = b'1';
/// The first version of a key's metadata that names its seed, and the first that names its origin in full.
const METADATA_WITH_SEED: i32 = 10;
const METADATA_WITH_ORIGIN: i32 = 12;
/// The first version of an HD chain that has keys of its own for the change.
const HD_CHAIN_WITH_CHANGE: i32 = 2;
/// The paths of a seed itself.
const SEED_PATHS: [&str; 2] = ["s", "m"];
/// Of a key from a seed: `m/0'/0'/i'`, or `m/0'/1'/i'` for the change.
const STEPS_OF_AN_HD_KEY: usize = 3;
const NO_SEED: [u8; HASH160_BYTES] = [0; HASH160_BYTES];

/// A private key as its record has it.
#[derive(Debug, Clone)]
pub(super) enum StoredKey {
    Clear(PrivateKey),
    Encrypted(Vec<u8>),
}

/// What a wallet wrote beside a key or a watched script.
#[derive(Debug, Clone, Default)]
pub(super) struct Metadata {
    pub(super) creation_time: u64,
    path: String,
    seed: [u8; HASH160_BYTES],
    origin: Option<KeyOrigin>,
}

impl Metadata {
    fn is_of_a_seed(&self) -> bool {
        SEED_PATHS.contains(&self.path.as_str())
    }
}

/// The keys that came from one seed: how many for the addresses given out, and for the change.
#[derive(Debug, Clone, Default)]
pub(super) struct HdChain {
    pub(super) seed: [u8; HASH160_BYTES],
    pub(super) external_count: u32,
    pub(super) internal_count: u32,
    has_change: bool,
}

/// A legacy wallet, read whole.
#[derive(Debug, Default)]
pub(super) struct LegacyWallet {
    flags: u64,
    keys: BTreeMap<KeyId, (PublicKey, StoredKey)>,
    key_metadata: BTreeMap<KeyId, Metadata>,
    /// Those behind a hash, by their HASH160, with the witness program of each key.
    scripts: BTreeMap<[u8; HASH160_BYTES], Vec<u8>>,
    watched_scripts: BTreeSet<Vec<u8>>,
    /// The keys of the watched scripts that pay to a key itself.
    watched_keys: BTreeMap<KeyId, PublicKey>,
    script_metadata: BTreeMap<[u8; HASH160_BYTES], Metadata>,
    hd_chain: Option<HdChain>,
    master_keys: BTreeMap<u32, StoredMasterKey>,
    has_legacy_records: bool,
    /// The records that a wallet of descriptors has too: they stay as they are.
    kept: Vec<WalletRecord>,
    /// All its keys, for the scripts that name one by its hash: gathered once, when the first of them is read.
    keys_by_hash: OnceCell<ExpandedOutput>,
}

fn corrupt(what: &str) -> MigrationError {
    MigrationError::Corrupt(what.to_owned())
}

/// Reads `bytes` with `read`; what follows is left alone, as a later version may have added to it.
fn read_start<Value>(
    bytes: &[u8],
    what: &str,
    read: impl FnOnce(&mut ByteReader<'_>) -> Result<Value, DecodeError>,
) -> Result<Value, MigrationError> {
    read(&mut ByteReader::new(bytes)).map_err(|_| corrupt(what))
}

fn read_bytes(bytes: &[u8], what: &str) -> Result<Vec<u8>, MigrationError> {
    read_start(bytes, what, |reader| {
        read_var_bytes(reader).map(<[u8]>::to_vec)
    })
}

fn public_key_in(suffix: &[u8], what: &str) -> Result<PublicKey, MigrationError> {
    PublicKey::from_slice(&read_bytes(suffix, what)?).ok_or_else(|| corrupt(what))
}

impl LegacyWallet {
    /// The wallet that `records` hold. Their values, private keys among them, are wiped once they are read.
    pub(super) fn read(mut records: Vec<WalletRecord>) -> Result<LegacyWallet, MigrationError> {
        let read = LegacyWallet::gather(&mut records);
        for (_, value) in &mut records {
            value.zeroize();
        }
        read
    }

    fn gather(records: &mut [WalletRecord]) -> Result<LegacyWallet, MigrationError> {
        let mut wallet = LegacyWallet::default();
        for (key, value) in records {
            let Some((record_prefix, suffix)) = split_key(key) else {
                return Err(corrupt("a record without a kind"));
            };
            if wallet.take_legacy_record(&record_prefix, suffix, value)? {
                wallet.has_legacy_records = true;
                continue;
            }
            wallet.note_kept_record(&record_prefix, suffix, value)?;
            let kept = (std::mem::take(key), std::mem::take(value));
            wallet.kept.push(kept);
        }
        Ok(wallet)
    }

    /// Takes the record in when it is one that only a legacy wallet has; whether it is.
    fn take_legacy_record(
        &mut self,
        record_prefix: &str,
        suffix: &[u8],
        value: &[u8],
    ) -> Result<bool, MigrationError> {
        match record_prefix {
            legacy_prefix::KEY => self.take_key(suffix, value)?,
            legacy_prefix::CRYPTED_KEY => self.take_encrypted_key(suffix, value)?,
            legacy_prefix::KEY_METADATA => {
                let key_bytes = read_bytes(suffix, record_prefix)?;
                let metadata = read_metadata(value)?;
                self.key_metadata
                    .insert(KeyId(hash160(&key_bytes)), metadata);
            }
            legacy_prefix::SCRIPT => self.take_script(read_bytes(value, record_prefix)?),
            legacy_prefix::WATCHED_SCRIPT => {
                if value.first() == Some(&WATCHED) {
                    self.watch(read_bytes(suffix, record_prefix)?);
                }
            }
            legacy_prefix::WATCHED_SCRIPT_METADATA => {
                let script = read_bytes(suffix, record_prefix)?;
                self.script_metadata
                    .insert(hash160(&script), read_metadata(value)?);
            }
            legacy_prefix::HD_CHAIN => self.hd_chain = Some(read_hd_chain(value)?),
            legacy_prefix::DEFAULT_KEY => {
                public_key_in(value, "the default key")?;
            }
            legacy_prefix::OLD_KEY => return Err(MigrationError::OldKeyRecord),
            legacy_prefix::POOL => {}
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn note_kept_record(
        &mut self,
        record_prefix: &str,
        suffix: &[u8],
        value: &[u8],
    ) -> Result<(), MigrationError> {
        match record_prefix {
            prefix::FLAGS => {
                let flags = decode_fixed::<8>(value, prefix::FLAGS)?;
                self.flags = u64::from_le_bytes(flags);
            }
            prefix::MASTER_KEY => {
                let number = decode_fixed::<4>(suffix, prefix::MASTER_KEY)?;
                let stored = StoredMasterKey::decode(value)?;
                self.master_keys.insert(u32::from_le_bytes(number), stored);
            }
            _ => {}
        }
        Ok(())
    }

    fn take_key(&mut self, suffix: &[u8], value: &[u8]) -> Result<(), MigrationError> {
        let public_key = public_key_in(suffix, "a public key")?;
        let private_key = decode_legacy_key_value(value, &public_key)?;
        self.keep_key(public_key, StoredKey::Clear(private_key));
        Ok(())
    }

    fn take_encrypted_key(&mut self, suffix: &[u8], value: &[u8]) -> Result<(), MigrationError> {
        let public_key = public_key_in(suffix, "a public key")?;
        let (ciphertext, checksum) = read_start(value, "an encrypted key", |reader| {
            let ciphertext = read_var_bytes(reader)?.to_vec();
            let has_checksum = reader.unread_byte_count() > 0;
            let checksum = has_checksum.then(|| reader.read_array::<32>());
            Ok((ciphertext, checksum.transpose()?))
        })?;
        if checksum.is_some_and(|checksum| double_sha256(&ciphertext) != checksum) {
            return Err(corrupt("an encrypted key"));
        }
        self.keep_key(public_key, StoredKey::Encrypted(ciphertext));
        Ok(())
    }

    fn keep_key(&mut self, public_key: PublicKey, stored: StoredKey) {
        self.learn_witness_program_of(&public_key);
        self.keys.insert(public_key.key_id(), (public_key, stored));
    }

    /// Whoever knows a compressed key knows the script behind its P2SH-P2WPKH address.
    fn learn_witness_program_of(&mut self, public_key: &PublicKey) {
        if public_key.is_compressed() {
            let program = pay_to_witness_public_key_hash(&public_key.key_id().0);
            self.scripts.insert(hash160(&program), program);
        }
    }

    fn take_script(&mut self, script: Vec<u8>) {
        if script.len() <= MOST_REDEEM_SCRIPT_BYTES {
            self.scripts.insert(hash160(&script), script);
        }
    }

    fn watch(&mut self, script: Vec<u8>) {
        if let OutputType::PublicKey(key_bytes) = solve(&script)
            && let Some(public_key) = PublicKey::from_slice(&key_bytes)
        {
            self.learn_witness_program_of(&public_key);
            self.watched_keys.insert(public_key.key_id(), public_key);
        }
        self.watched_scripts.insert(script);
    }

    /// Whether it has anything that a wallet of descriptors does not: an empty one has nothing to turn into them.
    pub(super) fn has_legacy_records(&self) -> bool {
        self.has_legacy_records
    }

    pub(super) fn flags(&self) -> WalletFlags {
        WalletFlags(self.flags)
    }

    pub(super) fn has_no_private_keys_by_choice(&self) -> bool {
        self.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS)
    }

    pub(super) fn into_kept_records(self) -> Vec<WalletRecord> {
        self.kept
    }

    pub(super) fn has_key(&self, key_id: &KeyId) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Those that it has the private key of.
    pub(super) fn public_keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.keys.values().map(|(public_key, _)| public_key)
    }

    /// The key of this hash, its own or a watched one.
    pub(super) fn public_key(&self, key_id: &KeyId) -> Option<&PublicKey> {
        let own = self.keys.get(key_id).map(|(public_key, _)| public_key);
        own.or_else(|| self.watched_keys.get(key_id))
    }

    /// All its keys, its own and the watched ones, each as if it came from nowhere else.
    pub(super) fn keys_by_hash(&self) -> &ExpandedOutput {
        self.keys_by_hash.get_or_init(|| {
            let mut gathered = ExpandedOutput::default();
            for public_key in self.public_keys().chain(self.watched_keys.values()) {
                let key_id = public_key.key_id();
                gathered
                    .keys
                    .insert(key_id, (*public_key, origin_of_a_lone_key(&key_id)));
            }
            gathered
        })
    }

    /// The script behind this HASH160.
    pub(super) fn script(&self, hash: &[u8; HASH160_BYTES]) -> Option<&Vec<u8>> {
        self.scripts.get(hash)
    }

    pub(super) fn known_scripts(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.scripts.values()
    }

    pub(super) fn watched_scripts(&self) -> &BTreeSet<Vec<u8>> {
        &self.watched_scripts
    }

    /// When the wallet began to know `script`, in seconds since 1970; 0 when it does not say.
    pub(super) fn creation_time_of_script(&self, script: &[u8]) -> u64 {
        let metadata = self.script_metadata.get(&hash160(script));
        metadata.map_or(0, |metadata| metadata.creation_time)
    }

    pub(super) fn creation_time_of_key(&self, key_id: &KeyId) -> u64 {
        let metadata = self.key_metadata.get(key_id);
        metadata.map_or(0, |metadata| metadata.creation_time)
    }

    /// Where a key comes from: itself, for one that says no more; `None` for one that nothing was written about.
    pub(super) fn origin_of(&self, key_id: &KeyId) -> Option<KeyOrigin> {
        let metadata = self.key_metadata.get(key_id)?;
        let origin = metadata.origin.clone();
        Some(origin.unwrap_or_else(|| origin_of_a_lone_key(key_id)))
    }

    /// The seeds of the wallet and how many keys came from each, the one in use first.
    pub(super) fn hd_chains(&self) -> Vec<HdChain> {
        let mut chains: Vec<HdChain> = self.hd_chain_in_use().cloned().into_iter().collect();
        let in_use = chains.first().map_or(NO_SEED, |chain| chain.seed);
        let earlier = self.chains_told_by_the_keys().into_values();
        chains.extend(earlier.filter(|chain| chain.seed != in_use));
        chains
    }

    pub(super) fn hd_chain_in_use(&self) -> Option<&HdChain> {
        self.hd_chain.as_ref().filter(|chain| chain.seed != NO_SEED)
    }

    /// Whether the change has keys of its own: the chain in use says it for all of them.
    pub(super) fn has_change_keys(&self) -> bool {
        self.hd_chain.as_ref().is_some_and(|chain| chain.has_change)
    }

    /// A seed that was replaced has no record left: the metadata of its keys tells how many there are.
    fn chains_told_by_the_keys(&self) -> BTreeMap<[u8; HASH160_BYTES], HdChain> {
        let mut chains: BTreeMap<[u8; HASH160_BYTES], HdChain> = BTreeMap::new();
        for metadata in self.key_metadata.values() {
            if metadata.seed == NO_SEED || metadata.path.is_empty() {
                continue;
            }
            let place = if metadata.is_of_a_seed() {
                Some(HdPlace {
                    is_change: false,
                    index: 0,
                })
            } else {
                HdPlace::of_a_key(metadata)
            };
            let Some(place) = place else {
                continue;
            };
            let chain = chains.entry(metadata.seed).or_default();
            chain.seed = metadata.seed;
            let count = if place.is_change {
                &mut chain.internal_count
            } else {
                &mut chain.external_count
            };
            *count = (*count).max(place.index.saturating_add(1));
        }
        chains
    }

    /// The keys that no seed of the wallet gives, the seeds themselves among them: each has its own descriptor.
    pub(super) fn keys_without_a_seed(&self) -> Vec<KeyId> {
        let seeds: BTreeSet<[u8; HASH160_BYTES]> =
            self.hd_chains().iter().map(|chain| chain.seed).collect();
        let comes_from_a_seed = |key_id: &KeyId| {
            let metadata = self.key_metadata.get(key_id);
            metadata
                .is_some_and(|metadata| !metadata.is_of_a_seed() && seeds.contains(&metadata.seed))
        };
        let keys = self.keys.keys().copied();
        keys.filter(|key_id| !comes_from_a_seed(key_id)).collect()
    }

    /// The master key that `passphrase` opens, checked against every key; `None` for a wallet that is not encrypted.
    pub(super) fn open(
        &self,
        passphrase: Option<&[u8]>,
    ) -> Result<Option<MasterKey>, MigrationError> {
        if self.master_keys.is_empty() {
            return Ok(None);
        }
        let given = passphrase.unwrap_or_default();
        for stored in self.master_keys.values() {
            let Ok(master_key) = decrypt_master_key(given, stored) else {
                continue;
            };
            if self.is_opened_by(&master_key)? {
                return Ok(Some(master_key));
            }
        }
        Err(MigrationError::WrongPassphrase {
            has_a_null_character: given.contains(&0),
        })
    }

    /// Whether `master_key` opens the encrypted keys. One that opens some of them and not all is right, and the file is damaged.
    fn is_opened_by(&self, master_key: &MasterKey) -> Result<bool, MigrationError> {
        let mut opened_count: usize = 0;
        let mut closed_count: usize = 0;
        for (public_key, stored) in self.keys.values() {
            let StoredKey::Encrypted(ciphertext) = stored else {
                continue;
            };
            match decrypt_private_key(master_key, ciphertext, public_key) {
                Ok(_) => opened_count += 1,
                Err(_) => closed_count += 1,
            }
            if opened_count > 0 && closed_count > 0 {
                return Err(MigrationError::SomeKeysDoNotOpen);
            }
        }
        Ok(closed_count == 0)
    }

    /// The private key of `key_id`; `None` when the wallet does not have it.
    pub(super) fn private_key(
        &self,
        key_id: &KeyId,
        master_key: Option<&MasterKey>,
    ) -> Result<Option<PrivateKey>, MigrationError> {
        let Some((public_key, stored)) = self.keys.get(key_id) else {
            return Ok(None);
        };
        match (stored, master_key) {
            (StoredKey::Clear(private_key), _) => Ok(Some(private_key.clone())),
            (StoredKey::Encrypted(ciphertext), Some(master_key)) => {
                let private_key = decrypt_private_key(master_key, ciphertext, public_key);
                private_key
                    .map(Some)
                    .map_err(|_| MigrationError::SomeKeysDoNotOpen)
            }
            (StoredKey::Encrypted(_), None) => {
                Err(corrupt("an encrypted key without the key that opens it"))
            }
        }
    }
}

fn origin_of_a_lone_key(key_id: &KeyId) -> KeyOrigin {
    KeyOrigin {
        fingerprint: key_id.fingerprint(),
        path: KeyPath::empty(),
    }
}

/// Which key of its seed a key is.
struct HdPlace {
    is_change: bool,
    index: u32,
}

impl HdPlace {
    /// `None` for a path that no legacy wallet gives.
    fn of_a_key(metadata: &Metadata) -> Option<HdPlace> {
        let path = match &metadata.origin {
            Some(origin) => origin.path.clone(),
            None => parse_key_path(&metadata.path)?,
        };
        let steps: [ChildNumber; STEPS_OF_AN_HD_KEY] = path.steps().try_into().ok()?;
        let [account, branch, index] = steps;
        let is_change = branch == ChildNumber::hardened(1);
        let is_known_branch = is_change || branch == ChildNumber::hardened(0);
        let is_of_a_wallet =
            account == ChildNumber::hardened(0) && is_known_branch && index.is_hardened();
        is_of_a_wallet.then(|| HdPlace {
            is_change,
            index: index.index(),
        })
    }
}

fn read_metadata(value: &[u8]) -> Result<Metadata, MigrationError> {
    read_start(value, "the metadata of a key", |reader| {
        let version = reader.read_i32_le()?;
        let creation_time = u64::try_from(reader.read_i64_le()?).unwrap_or(0);
        let mut metadata = Metadata {
            creation_time,
            ..Metadata::default()
        };
        if version >= METADATA_WITH_SEED {
            metadata.path = read_var_string(reader)?.unwrap_or_default();
            metadata.seed = reader.read_array::<HASH160_BYTES>()?;
        }
        if version >= METADATA_WITH_ORIGIN {
            metadata.origin = read_origin(reader)?;
        }
        Ok(metadata)
    })
}

/// A fingerprint and a path, then whether they mean something.
fn read_origin(reader: &mut ByteReader<'_>) -> Result<Option<KeyOrigin>, DecodeError> {
    let fingerprint = reader.read_array::<4>()?;
    let step_count = reader.read_size_or_count()?;
    let mut path = KeyPath::empty();
    for _ in 0..step_count {
        path.push(ChildNumber::from_encoded(reader.read_u32_le()?));
    }
    let [is_known] = reader.read_array::<1>()?;
    Ok((is_known != 0).then_some(KeyOrigin { fingerprint, path }))
}

fn read_hd_chain(value: &[u8]) -> Result<HdChain, MigrationError> {
    read_start(value, "the seed in use", |reader| {
        let version = reader.read_i32_le()?;
        let external_count = reader.read_u32_le()?;
        let seed = reader.read_array::<HASH160_BYTES>()?;
        let has_change = version >= HD_CHAIN_WITH_CHANGE;
        let internal_count = if has_change { reader.read_u32_le()? } else { 0 };
        Ok(HdChain {
            seed,
            external_count,
            internal_count,
            has_change,
        })
    })
}
