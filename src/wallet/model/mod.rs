//! A wallet: its descriptors, address book, transactions, locked coins and encryption, kept in its
//! store.

pub mod addresses;
mod block_trail;
mod cache_upgrade;
pub mod catch_up;
pub mod coins;
pub mod commit;
pub mod descriptor_manager;
pub mod encryption;
pub(crate) mod from_legacy;
pub(crate) mod hd_keys;
pub mod history;
#[cfg(test)]
mod known_payment_tests;
pub mod load;
#[cfg(test)]
mod many_coins_tests;
#[cfg(test)]
mod many_signers_tests;
mod mempool_conflicts;
#[cfg(test)]
mod musig_answer_tests;
#[cfg(test)]
mod musig_payment_tests;
#[cfg(test)]
mod musig_strangers_tests;
#[cfg(test)]
mod named_keys_tests;
#[cfg(test)]
mod node_behind_tests;
pub(crate) mod psbt;
pub mod signing;
pub mod sync;
#[cfg(test)]
pub(crate) mod test_support;
pub mod transaction;
#[cfg(test)]
mod turning_chain_tests;
pub(crate) mod watch_only;
pub(in crate::wallet) mod watched_scripts;
#[cfg(test)]
mod watched_scripts_tests;
mod witness_forms;

use self::block_trail::BlockTrail;
use self::load::PlaceInABlock;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, OutPoint, Txid};

use self::commit::MempoolExits;
use self::descriptor_manager::{DescriptorKeys, DescriptorManager, DescriptorManagerError};
use self::mempool_conflicts::MempoolConflicts;
use self::transaction::{TransactionState, WalletTransaction};
use crate::chain::ChainName;
use crate::script_signing::musig_shares::SecretNonces;
use crate::wallet::crypter::MasterKey;
use crate::wallet::descriptor::{Descriptor, OutputType};
use crate::wallet::keys::PrivateKey;
use crate::wallet::keys::extended::ExtendedPrivateKey;
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::records::{
    CLIENT_VERSION, DescriptorId, StoredMasterKey, active_record_key, encode_locator, prefix,
    record_key,
};
use crate::wallet::storage::{RecordBatch, StoreError, WalletStore};

/// The wallet flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalletFlags(pub u64);

impl WalletFlags {
    /// Coins received again on an address already spent from are left alone.
    pub const AVOID_REUSE: u64 = 1 << 0;
    /// Every key says which seed and path it comes from.
    pub const KEY_ORIGIN_METADATA: u64 = 1 << 1;
    /// The cache holds the last hardened key of each descriptor.
    pub const LAST_HARDENED_XPUB_CACHED: u64 = 1 << 2;
    /// The wallet watches, and never signs.
    pub const DISABLE_PRIVATE_KEYS: u64 = 1 << 32;
    /// The wallet was created without a key or a script.
    pub const BLANK_WALLET: u64 = 1 << 33;
    /// The wallet holds descriptors.
    pub const DESCRIPTORS: u64 = 1 << 34;
    /// A device signs in the wallet's place.
    pub const EXTERNAL_SIGNER: u64 = 1 << 35;

    /// The names `getwalletinfo` lists, in the map order (ordered by flag value).
    pub const NAMES: [(u64, &'static str); 7] = [
        (Self::AVOID_REUSE, "avoid_reuse"),
        (Self::KEY_ORIGIN_METADATA, "key_origin_metadata"),
        (Self::LAST_HARDENED_XPUB_CACHED, "last_hardened_xpub_cached"),
        (Self::DISABLE_PRIVATE_KEYS, "disable_private_keys"),
        (Self::BLANK_WALLET, "blank"),
        (Self::DESCRIPTORS, "descriptor_wallet"),
        (Self::EXTERNAL_SIGNER, "external_signer"),
    ];

    /// Whether `flag` is set.
    #[must_use]
    pub const fn has(self, flag: u64) -> bool {
        self.0 & flag != 0
    }

    /// The names of the flags set, the lowest bit first.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        let mut names = Vec::new();
        for (flag, name) in Self::NAMES {
            if self.has(flag) {
                names.push(name);
            }
        }
        names
    }
}

/// A descriptor that a device gives, and what it is for.
#[derive(Debug, Clone)]
pub struct SignerDescriptor {
    pub descriptor: Descriptor,
    pub output_type: OutputType,
    /// Whether it gives the addresses of the change.
    pub is_internal: bool,
}

/// What an active descriptor is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveRole {
    output_type: OutputType,
    is_internal: bool,
}

/// An address book entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressBookEntry {
    /// The label, when set (`name` record).
    pub label: Option<String>,
    /// `receive` or `send` (`purpose` record).
    pub purpose: Option<String>,
}

/// The last block the wallet processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastBlock {
    /// Its hash.
    pub block_hash: BlockHash,
    pub height: i32,
}

/// Whether a wallet looked where its transactions are in the chain of its node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Its file names their blocks, and the chain was not asked about them yet: what becomes of a block means nothing to it before.
    Unplaced,
    /// It did, and follows the chain from its last block on.
    Placed,
}

/// Whether a wallet holds private keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivateKeyPolicy {
    /// It holds private keys.
    #[default]
    Enabled,
    /// It never does: a watch-only wallet.
    Disabled,
}

/// What a new wallet starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InitialContents {
    /// A seed and its eight descriptors.
    #[default]
    GeneratedKeys,
    /// Nothing: keys come by import.
    Blank,
}

/// Whether the wallet tracks reused addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReusePolicy {
    /// Coins of reused addresses are spent like the others.
    #[default]
    Allowed,
    /// They are kept apart.
    Avoided,
}

/// Whether the wallet is encrypted at creation (a passphrase given to `createwallet`): its keys are
/// then generated after the encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncryptionAtCreation {
    /// Created in the clear.
    #[default]
    Clear,
    /// Encrypted right after creation.
    BornEncrypted,
}

/// What creating a wallet takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreateOptions {
    /// `disable_private_keys`.
    pub private_keys: PrivateKeyPolicy,
    /// `blank`.
    pub contents: InitialContents,
    /// `avoid_reuse`.
    pub reuse: ReusePolicy,
    /// A passphrase was given.
    pub encryption: EncryptionAtCreation,
    /// The chain's tip, the wallet's first last block.
    pub tip: Option<LastBlock>,
    /// When it is created, in seconds since 1970.
    pub creation_time: u64,
}

/// Why a wallet operation failed.
#[derive(Debug)]
pub enum WalletError {
    /// The store refused.
    Store(StoreError),
    /// A descriptor could not give what was asked.
    Descriptor(DescriptorManagerError),
    /// The wallet's records are damaged, with what was found.
    Corrupt(String),
    /// The operating system's random source failed.
    Randomness,
    /// The wallet is locked.
    Locked,
}

impl fmt::Display for WalletError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalletError::Store(error) => {
                write!(formatter, "{error}")
            }
            WalletError::Descriptor(error) => {
                write!(formatter, "{error}")
            }
            WalletError::Corrupt(found) => {
                write!(formatter, "the wallet's records are damaged: {found}")
            }
            WalletError::Randomness => formatter.write_str("the system's random source failed"),
            WalletError::Locked => formatter.write_str("the wallet is locked"),
        }
    }
}

impl std::error::Error for WalletError {}

impl From<StoreError> for WalletError {
    fn from(error: StoreError) -> WalletError {
        WalletError::Store(error)
    }
}

impl From<DescriptorManagerError> for WalletError {
    fn from(error: DescriptorManagerError) -> WalletError {
        WalletError::Descriptor(error)
    }
}

/// A wallet.
pub struct Wallet {
    name: String,
    chain: ChainName,
    store: Box<dyn WalletStore>,
    /// What waits to be written with the rest of a longer change ([`Wallet::write_together`]).
    gathered: Option<RecordBatch>,
    /// The payments that came or changed, which the operator is told of once they are written (`-walletnotify`).
    untold: Vec<(Txid, TransactionState)>,
    options: WalletOptions,
    flags: WalletFlags,
    managers: BTreeMap<DescriptorId, DescriptorManager>,
    active_external: BTreeMap<OutputType, DescriptorId>,
    active_internal: BTreeMap<OutputType, DescriptorId>,
    address_book: BTreeMap<String, AddressBookEntry>,
    transactions: BTreeMap<Txid, WalletTransaction>,
    /// Where those were whose block is not in the chain, for when it comes back.
    blocks_left: BTreeMap<Txid, PlaceInABlock>,
    /// The order position and the txid of each of them, the first to come first.
    transactions_in_order: BTreeSet<(i64, Txid)>,
    /// The wallet transactions spending each outpoint.
    spends: HashMap<OutPoint, BTreeSet<Txid>>,
    mempool_conflicts: MempoolConflicts,
    /// How often each payment left the mempool other than for a block, since the wallet was loaded.
    mempool_exits: HashMap<Txid, MempoolExits>,
    /// The scripts of the wallet it spent from already, when it avoids reuse
    /// ([`WalletFlags::AVOID_REUSE`]).
    spent_from_scripts: HashSet<Vec<u8>>,
    order_position_next: i64,
    /// Locked coins, and whether each lock is written.
    locked_coins: BTreeMap<OutPoint, bool>,
    master_keys: BTreeMap<u32, StoredMasterKey>,
    unlocked_master_key: Option<MasterKey>,
    /// When the wallet locks itself again, since 1970; none when it is locked.
    closes_at: Option<Duration>,
    /// Every block up to it is processed, and what they changed is written.
    last_block: Option<LastBlock>,
    /// The highest block processed, while the node is behind it and has it to connect again: what the wallet knows of the blocks up to it serves once more,
    /// and it does not read them. They may be gone from a node that prunes.
    read_ahead: Option<LastBlock>,
    standing: Standing,
    /// The blocks behind it, to find the fork should it leave the chain.
    trail: BlockTrail,
    /// The earliest time a key was created, or a payment dated.
    birth_time: Option<u64>,
    /// What this wallet keeps to itself of the signatures that it makes with others, while it is open.
    secret_nonces: Arc<SecretNonces>,
}

impl fmt::Debug for Wallet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Wallet")
            .field("name", &self.name)
            .field("chain", &self.chain)
            .field("descriptors", &self.managers.len())
            .field("transactions", &self.transactions.len())
            .finish_non_exhaustive()
    }
}

impl Wallet {
    /// The secret nonces of the signatures that it makes with others.
    pub(crate) fn secret_nonces(&self) -> &Arc<SecretNonces> {
        &self.secret_nonces
    }

    /// An empty wallet over `store`, before its records are written or read.
    fn empty(
        name: &str,
        chain: ChainName,
        store: Box<dyn WalletStore>,
        options: WalletOptions,
    ) -> Wallet {
        Wallet {
            name: name.to_owned(),
            chain,
            store,
            gathered: None,
            untold: Vec::new(),
            options,
            flags: WalletFlags::default(),
            managers: BTreeMap::new(),
            active_external: BTreeMap::new(),
            active_internal: BTreeMap::new(),
            address_book: BTreeMap::new(),
            transactions: BTreeMap::new(),
            blocks_left: BTreeMap::new(),
            transactions_in_order: BTreeSet::new(),
            spends: HashMap::new(),
            mempool_conflicts: MempoolConflicts::default(),
            mempool_exits: HashMap::new(),
            spent_from_scripts: HashSet::new(),
            order_position_next: 0,
            locked_coins: BTreeMap::new(),
            master_keys: BTreeMap::new(),
            unlocked_master_key: None,
            closes_at: None,
            last_block: None,
            read_ahead: None,
            standing: Standing::Placed,
            trail: BlockTrail::default(),
            birth_time: None,
            secret_nonces: Arc::default(),
        }
    }

    /// A new wallet in `store`: the version and flags written, then, unless blank or without
    /// private keys or about to be encrypted, eight descriptors from a random seed.
    ///
    /// # Errors
    ///
    /// [`WalletError`].
    pub fn create(
        name: &str,
        chain: ChainName,
        store: Box<dyn WalletStore>,
        options: WalletOptions,
        create: &CreateOptions,
    ) -> Result<Wallet, WalletError> {
        let mut wallet = Wallet::empty(name, chain, store, options);
        let mut flags = WalletFlags::DESCRIPTORS | WalletFlags::LAST_HARDENED_XPUB_CACHED;
        if create.private_keys == PrivateKeyPolicy::Disabled {
            flags |= WalletFlags::DISABLE_PRIVATE_KEYS;
        }
        if create.contents == InitialContents::Blank {
            flags |= WalletFlags::BLANK_WALLET;
        }
        if create.reuse == ReusePolicy::Avoided {
            flags |= WalletFlags::AVOID_REUSE;
        }
        let mut batch = RecordBatch::new();
        batch.put(
            record_key(prefix::VERSION, &[]),
            CLIENT_VERSION.to_le_bytes().to_vec(),
        );
        wallet.flags = WalletFlags(flags);
        wallet.write_flags(&mut batch);
        wallet.write(&batch)?;
        if create.encryption == EncryptionAtCreation::Clear {
            wallet.set_up_generation(create.creation_time)?;
        }
        wallet.set_last_block(create.tip)?;
        Ok(wallet)
    }

    /// A new seed and its eight descriptors, unless the wallet is blank or holds no private keys.
    ///
    /// # Errors
    ///
    /// [`WalletError`].
    pub fn set_up_generation(&mut self, now: u64) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        self.add_generation(now, &mut batch)
            .map_err(|failure| self.undo_after(failure))?;
        self.write(&batch)
    }

    /// [`Wallet::set_up_generation`], its records added to `batch`: the caller writes them, or
    /// undoes the change.
    fn add_generation(&mut self, now: u64, batch: &mut RecordBatch) -> Result<(), WalletError> {
        let is_skipped = self.flags.has(WalletFlags::BLANK_WALLET)
            || self.flags.has(WalletFlags::DISABLE_PRIVATE_KEYS);
        if is_skipped {
            return Ok(());
        }
        let seed_key = PrivateKey::random().map_err(|_| WalletError::Randomness)?;
        let master = ExtendedPrivateKey::from_seed(seed_key.secret_bytes().as_ref())
            .map_err(|_| WalletError::Corrupt("master key".to_owned()))?;
        self.add_descriptors_of(&master, now, batch)
    }

    /// The eight descriptors of `master`, one of each type for the addresses given out, then one for
    /// the change, topped up and made active.
    fn add_descriptors_of(
        &mut self,
        master: &ExtendedPrivateKey,
        now: u64,
        batch: &mut RecordBatch,
    ) -> Result<(), WalletError> {
        if self.is_locked() {
            return Err(WalletError::Locked);
        }
        for is_internal in [false, true] {
            for output_type in OutputType::ALL {
                let manager =
                    DescriptorManager::generate(master, output_type, is_internal, self.chain, now)?;
                let role = ActiveRole {
                    output_type,
                    is_internal,
                };
                self.activate_generated(manager, role, batch)?;
            }
        }
        self.note_birth_time(now);
        Ok(())
    }

    /// Makes of this new wallet the one of a device: its `descriptors`, in one write, and the flag that
    /// has the device sign.
    ///
    /// # Errors
    ///
    /// [`WalletError`]: the wallet is then as it was.
    pub(crate) fn use_signer(
        &mut self,
        descriptors: Vec<SignerDescriptor>,
        now: u64,
    ) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        for given in descriptors {
            let manager = DescriptorManager::new(
                given.descriptor,
                self.chain,
                DescriptorKeys::None,
                now,
                (0, 0, 0),
            );
            let role = ActiveRole {
                output_type: given.output_type,
                is_internal: given.is_internal,
            };
            self.activate_generated(manager, role, &mut batch)
                .map_err(|failure| self.undo_after(failure))?;
        }
        self.flags.0 |= WalletFlags::EXTERNAL_SIGNER;
        self.write_flags(&mut batch);
        self.note_birth_time(now);
        self.write(&batch)
    }

    /// `manager`, just generated, encrypted as the wallet is, topped up, and made the one of its
    /// role: the wallet is blank no more, and a password will have it make new keys.
    fn activate_generated(
        &mut self,
        mut manager: DescriptorManager,
        role: ActiveRole,
        batch: &mut RecordBatch,
    ) -> Result<DescriptorId, WalletError> {
        if let Some(master_key) = self.unlocked_master_key.as_ref() {
            manager.encrypt(master_key, batch);
        }
        manager.write_keys(batch);
        manager.write_descriptor(batch);
        manager.top_up(
            self.options.keypool_size,
            self.unlocked_master_key.as_ref(),
            batch,
        )?;
        let descriptor_id = manager.descriptor_id();
        self.managers.insert(descriptor_id, manager);
        self.set_active(descriptor_id, role.output_type, role.is_internal, batch);
        self.flags.0 &= !WalletFlags::BLANK_WALLET;
        self.write_flags(batch);
        Ok(descriptor_id)
    }

    /// Makes `change`, all that it writes going to the store at its end, together or not at all: a block may
    /// bring thousands of payments, and each write waits for the disk. When it fails or the store refuses it,
    /// it is undone in memory too, the last block with it: the next catch-up reads the block again.
    ///
    /// # Errors
    ///
    /// That of `change`, or the store's.
    pub(super) fn write_together<Made>(
        &mut self,
        change: impl FnOnce(&mut Wallet) -> Result<Made, WalletError>,
    ) -> Result<Made, WalletError> {
        debug_assert!(
            self.gathered.is_none(),
            "a change written together within another"
        );
        let last_block = self.last_block;
        let read_ahead = self.read_ahead;
        let trail = self.trail.clone();
        self.gathered = Some(RecordBatch::new());
        let outcome = change(self);
        let gathered = self.gathered.take().unwrap_or_default();
        let written = match outcome {
            Ok(made) => self.write(&gathered).map(|()| made),
            Err(failure) => Err(self.undo_after(failure)),
        };
        if written.is_err() {
            self.last_block = last_block;
            self.read_ahead = read_ahead;
            self.trail = trail;
        }
        written
    }

    /// Writes `batch`, the change just made in memory; when the store refuses it, the change is
    /// undone in memory too. Within [`Wallet::write_together`], it is written with the rest. The operator is told
    /// of the payments in it once it is written.
    pub(super) fn write(&mut self, batch: &RecordBatch) -> Result<(), WalletError> {
        if let Some(gathered) = self.gathered.as_mut() {
            gathered.append(batch);
            return Ok(());
        }
        if let Err(refusal) = self.store.apply(batch) {
            return Err(self.undo_after(WalletError::Store(refusal)));
        }
        self.tell_operator();
        Ok(())
    }

    /// Undoes the changes made in memory and not written, because of `failure`, which is given
    /// back; with the store's own damage when its records no longer read.
    pub(super) fn undo_after(&mut self, failure: WalletError) -> WalletError {
        self.untold.clear();
        match self.return_to_stored_records() {
            Ok(()) => failure,
            Err(unreadable) => WalletError::Corrupt(format!(
                "{failure}, then the stored records did not read: {unreadable}"
            )),
        }
    }

    /// Makes `descriptor_id` the active descriptor of `output_type`.
    fn set_active(
        &mut self,
        descriptor_id: DescriptorId,
        output_type: OutputType,
        is_internal: bool,
        batch: &mut RecordBatch,
    ) {
        let (active, active_elsewhere) = if is_internal {
            (&mut self.active_internal, &mut self.active_external)
        } else {
            (&mut self.active_external, &mut self.active_internal)
        };
        active.insert(output_type, descriptor_id);
        batch.put(
            active_record_key(is_internal, output_type),
            descriptor_id.0.to_vec(),
        );
        // Its addresses are for others or for the change, never for both.
        if active_elsewhere.get(&output_type) == Some(&descriptor_id) {
            active_elsewhere.remove(&output_type);
            batch.erase(active_record_key(!is_internal, output_type));
        }
    }

    fn write_flags(&self, batch: &mut RecordBatch) {
        batch.put(
            record_key(prefix::FLAGS, &[]),
            self.flags.0.to_le_bytes().to_vec(),
        );
    }

    /// Something of the wallet is as old as `time`: a key, or a payment to one.
    pub(super) fn note_birth_time(&mut self, time: u64) {
        let earliest = self.birth_time.map_or(time, |birth| birth.min(time));
        self.birth_time = Some(earliest);
    }

    /// An empty `bestblock`, and the locator in `bestblock_nomerkle` (`block_trail.rs`).
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn set_last_block(&mut self, last_block: Option<LastBlock>) -> Result<(), WalletError> {
        if let Some(block) = last_block {
            self.move_last_block_to(block);
        } else {
            self.last_block = None;
            self.read_ahead = None;
        }
        let mut batch = RecordBatch::new();
        self.write_best_block(&mut batch);
        self.write(&batch)
    }

    /// The last block processed is now `block`, in memory.
    fn move_last_block_to(&mut self, block: LastBlock) {
        self.last_block = Some(block);
        self.read_ahead = self
            .read_ahead
            .filter(|read_ahead| read_ahead.height > block.height);
        self.trail.move_to(block);
    }

    /// The locator starts with the highest block processed, from which the wallet goes on when it is loaded again. It ends with the first block of the chain: other nodes tell by it that a wallet is of theirs.
    fn write_best_block(&self, batch: &mut RecordBatch) {
        let first_block = self.chain.p2p_network().genesis_block_hash();
        let locator = self.read_ahead.or(self.last_block).map(|block| {
            let mut locator = self.trail.locator(block.block_hash);
            locator.retain(|block_hash| *block_hash != first_block);
            locator.push(first_block);
            locator
        });
        let hashes: Vec<[u8; 32]> = locator
            .iter()
            .flatten()
            .map(|block_hash| *block_hash.as_hash().as_bytes())
            .collect();
        batch.put(record_key(prefix::BEST_BLOCK, &[]), encode_locator(&[]));
        batch.put(
            record_key(prefix::BEST_BLOCK_NO_MERKLE, &[]),
            encode_locator(&hashes),
        );
    }

    /// The wallet's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn chain(&self) -> ChainName {
        self.chain
    }

    #[must_use]
    pub fn flags(&self) -> WalletFlags {
        self.flags
    }

    #[must_use]
    pub fn options(&self) -> &WalletOptions {
        &self.options
    }

    /// The store's format name.
    #[must_use]
    pub fn format_name(&self) -> &'static str {
        self.store.format_name()
    }

    /// The last block processed.
    #[must_use]
    pub fn last_block(&self) -> Option<LastBlock> {
        self.last_block
    }

    /// The highest block processed, when the node is behind it and has it to connect again.
    #[must_use]
    pub fn read_ahead(&self) -> Option<LastBlock> {
        self.read_ahead
    }

    /// The wallet's birth time, if any key or descriptor gave one.
    #[must_use]
    pub fn birth_time(&self) -> Option<u64> {
        self.birth_time
    }

    /// Its descriptors.
    #[must_use]
    pub fn managers(&self) -> &BTreeMap<DescriptorId, DescriptorManager> {
        &self.managers
    }

    /// Whether `descriptor_id` is active, and as change or not.
    #[must_use]
    pub fn active_role(&self, descriptor_id: &DescriptorId) -> Option<bool> {
        if self
            .active_external
            .values()
            .any(|active| active == descriptor_id)
        {
            return Some(false);
        }
        if self
            .active_internal
            .values()
            .any(|active| active == descriptor_id)
        {
            return Some(true);
        }
        None
    }

    #[must_use]
    pub fn transactions(&self) -> &BTreeMap<Txid, WalletTransaction> {
        &self.transactions
    }

    #[must_use]
    pub fn address_book(&self) -> &BTreeMap<String, AddressBookEntry> {
        &self.address_book
    }

    /// Applies `batch` to the store.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn apply(&mut self, batch: &RecordBatch) -> Result<(), WalletError> {
        self.write(batch)
    }

    /// Writes a copy of the wallet to `destination`, as of the last block that it has read: loaded, the copy goes on from there, and asks for no older one.
    /// The disk of the wallet may refuse to note that block, full for one. The copy is made all the same, on another disk: this is when its owner needs it
    /// most.
    ///
    /// # Errors
    ///
    /// [`StoreError`], of the copy.
    pub fn back_up_at_the_last_block(
        &mut self,
        destination: &std::path::Path,
    ) -> Result<(), WalletError> {
        if let Err(refusal) = self.keep_last_block() {
            log_wallet(
                WalletLogCategory::Default,
                &self.name,
                &format!(
                    "The last block read is not noted in the wallet: {refusal}. Its copy goes on from an older one: {}",
                    destination.display()
                ),
            );
        }
        self.backup(destination)
    }

    /// Writes a copy of the wallet to `destination`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn backup(&self, destination: &std::path::Path) -> Result<(), WalletError> {
        self.store.backup(destination)?;
        Ok(())
    }

    /// Every record, for the dump.
    #[must_use]
    pub fn records(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        self.store.records()
    }

    /// The keypool size of the active descriptors: external, and internal.
    #[must_use]
    pub fn keypool_sizes(&self) -> (u32, u32) {
        let mut external: u32 = 0;
        let mut internal: u32 = 0;
        for descriptor_id in self.active_external.values() {
            if let Some(manager) = self.managers.get(descriptor_id) {
                external = external.saturating_add(manager.keypool_size());
            }
        }
        for descriptor_id in self.active_internal.values() {
            if let Some(manager) = self.managers.get(descriptor_id) {
                internal = internal.saturating_add(manager.keypool_size());
            }
        }
        (external, internal)
    }

    /// Locked coins and whether each lock is written.
    #[must_use]
    pub fn locked_coins(&self) -> &BTreeMap<OutPoint, bool> {
        &self.locked_coins
    }
}

impl std::ops::BitOr<u64> for WalletFlags {
    type Output = WalletFlags;

    fn bitor(self, flag: u64) -> WalletFlags {
        WalletFlags(self.0 | flag)
    }
}
