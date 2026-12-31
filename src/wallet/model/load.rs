//! A wallet read back from its records. Records of an unknown kind stay in the store untouched.

use std::collections::{BTreeMap, HashMap};

use bitcoin2050_primitives::{BlockHash, Hash256, OutPoint, Transaction, Txid, Wtxid};

use super::block_trail::BlockTrail;
use super::descriptor_manager::{DescriptorKeys, DescriptorManager, is_descriptor_of};
use super::transaction::{TransactionState, WalletTransaction};
use super::{AddressBookEntry, LastBlock, Standing, Wallet, WalletError, WalletFlags};
use crate::chain::ChainName;
use crate::wallet::descriptor::{DescriptorCache, OutputType, SigningKeys};
use crate::wallet::keys::{KeyId, PublicKey};
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::WalletStore;
use crate::wallet::storage::records::{
    DescriptorId, RecordError, StoredDescriptor, StoredMasterKey, StoredTransaction,
    decode_active_suffix, decode_bytes, decode_cache_suffix, decode_cache_value,
    decode_descriptor_key_suffix, decode_descriptor_key_value, decode_fixed, decode_form,
    decode_hash_value, decode_locator, decode_outpoint, decode_string, decode_txid, prefix,
    split_key,
};

/// What the records hold, gathered before the descriptors are built.
#[derive(Default)]
struct GatheredRecords {
    flags: u64,
    descriptors: BTreeMap<DescriptorId, StoredDescriptor>,
    plain_keys: BTreeMap<DescriptorId, SigningKeys>,
    encrypted_keys: BTreeMap<DescriptorId, BTreeMap<KeyId, (PublicKey, Vec<u8>)>>,
    caches: BTreeMap<DescriptorId, DescriptorCache>,
    active_external: BTreeMap<OutputType, DescriptorId>,
    active_internal: BTreeMap<OutputType, DescriptorId>,
    address_book: BTreeMap<String, AddressBookEntry>,
    transactions: Vec<WalletTransaction>,
    /// The forms of these transactions, the one each shows included.
    transaction_forms: Vec<(Txid, Transaction)>,
    order_position_next: i64,
    locked_coins: Vec<OutPoint>,
    master_keys: BTreeMap<u32, StoredMasterKey>,
    /// The stored locator, the last block first.
    locator: Vec<BlockHash>,
}

fn corrupt(error: &RecordError) -> WalletError {
    WalletError::Corrupt(error.to_string())
}

impl Wallet {
    /// The wallet held by `store`: every record read, the descriptors rebuilt from their caches.
    ///
    /// # Errors
    ///
    /// [`WalletError::Corrupt`] when a record does not decode, or a descriptor does not expand from
    /// its cache.
    pub fn load(
        name: &str,
        chain: ChainName,
        store: Box<dyn WalletStore>,
        options: WalletOptions,
    ) -> Result<Wallet, WalletError> {
        let mut wallet = Wallet::empty(name, chain, store, options);
        let locator = wallet.read_stored_records()?;
        wallet.last_block = locator.first().map(|block_hash| LastBlock {
            block_hash: *block_hash,
            height: -1,
        });
        wallet.trail = BlockTrail::from_locator(locator);
        wallet.standing = Standing::Unplaced;
        wallet.upgrade_descriptor_cache()?;
        wallet.complete_public_caches()?;
        wallet.erase_useless_master_keys()?;
        Ok(wallet)
    }

    /// Everything the wallet keeps in its store, read from it again; unchanged when the records do
    /// not read. Returns the locator they hold, the last block first.
    fn read_stored_records(&mut self) -> Result<Vec<BlockHash>, WalletError> {
        let mut gathered = GatheredRecords::default();
        for (key, value) in self.store.records() {
            let Some((record_prefix, suffix)) = split_key(key) else {
                continue;
            };
            gather_record(&mut gathered, &record_prefix, suffix, value)
                .map_err(|error| corrupt(&error))?;
        }
        self.managers = managers_of(&mut gathered, self.chain)?;
        self.birth_time = self
            .managers
            .values()
            .map(|manager| manager.creation_time)
            .min();
        self.flags = WalletFlags(gathered.flags);
        self.active_external = gathered.active_external;
        self.active_internal = gathered.active_internal;
        self.address_book = gathered.address_book;
        self.order_position_next = gathered.order_position_next;
        self.master_keys = gathered.master_keys;
        self.transactions.clear();
        self.transactions_in_order.clear();
        self.spends.clear();
        self.spent_from_scripts.clear();
        for transaction in gathered.transactions {
            self.insert_loaded_transaction(transaction);
        }
        for (txid, form) in gathered.transaction_forms {
            if let Some(known) = self.transactions.get_mut(&txid) {
                known.learn_form(&form);
            }
        }
        self.lock_coins_again(gathered.locked_coins);
        Ok(gathered.locator)
    }

    /// Locks the coins whose locks the file has, once its payments are read: whichever of them spends a coin says that it is not put aside any more.
    fn lock_coins_again(&mut self, written: Vec<OutPoint>) {
        self.locked_coins.clear();
        for outpoint in written {
            if !self.is_spent(&outpoint) {
                self.locked_coins.insert(outpoint, true);
            }
        }
    }

    /// The wallet as its store holds it, after a change the store refused or that could not be
    /// finished: its memory must never hold a key, an address or a state that no file holds.
    pub(super) fn return_to_stored_records(&mut self) -> Result<(), WalletError> {
        let unwritten = UnwrittenState::known_to(self);
        self.read_stored_records()?;
        unwritten.restore_to(self);
        if !self.is_encrypted() {
            self.lock();
        }
        Ok(())
    }

    fn insert_loaded_transaction(&mut self, transaction: WalletTransaction) {
        self.note_spends_of(&transaction.transaction, transaction.txid);
        self.note_birth_time(u64::from(transaction.transaction_time()));
        self.note_scripts_spent_from(&transaction.transaction, transaction.txid);
        self.insert_transaction(transaction);
    }

    /// Looks up the blocks of confirmed and conflicted transactions and of the last block
    /// processed. A block that is not in the chain is remembered: a node cut off comes back behind its wallet, and
    /// is given the same block again. Gives the transactions that are back in theirs, which the file may not say.
    pub fn attach_to_chain(
        &mut self,
        active_height_of: &dyn Fn(&BlockHash) -> Option<i32>,
    ) -> Vec<Txid> {
        if let Some(last_block) = self.last_block.as_mut() {
            last_block.height = active_height_of(&last_block.block_hash).unwrap_or(-1);
        }
        self.trail.place(active_height_of);
        // Asked one block after the other, of a chain that may have moved in between: the first catch-up looks again.
        self.standing = Standing::Unplaced;
        self.place_transactions(active_height_of)
    }

    /// The block that each transaction is in or was in, for all those that have one.
    pub(super) fn blocks_of_transactions(&self) -> Vec<BlockHash> {
        let blocks = self.transactions.values().filter_map(|transaction| {
            let left = || self.blocks_left.get(&transaction.txid)?.state.block_hash();
            transaction.state.block_hash().or_else(left)
        });
        blocks.collect()
    }

    /// The part of [`Wallet::attach_to_chain`] that is about the transactions.
    pub(super) fn place_transactions(
        &mut self,
        active_height_of: &dyn Fn(&BlockHash) -> Option<i32>,
    ) -> Vec<Txid> {
        let mut came_back = Vec::new();
        for (txid, transaction) in &mut self.transactions {
            let left_before = self.blocks_left.remove(txid);
            let had_left = left_before.is_some();
            let place = match transaction.state {
                TransactionState::Confirmed { .. } | TransactionState::BlockConflicted { .. } => {
                    Some(PlaceInABlock {
                        state: transaction.state,
                        wtxid: transaction.wtxid,
                    })
                }
                TransactionState::InMempool | TransactionState::Inactive { .. } => left_before,
            };
            let Some(place) = place else {
                transaction.choose_form(transaction.wtxid);
                continue;
            };
            if let Some(state) = place.state_in(active_height_of) {
                transaction.state = state;
                transaction.choose_form(place.wtxid);
                if had_left {
                    came_back.push(*txid);
                }
                continue;
            }
            if transaction.state == place.state {
                transaction.state = TransactionState::Inactive {
                    is_abandoned: false,
                };
            }
            self.blocks_left.insert(*txid, place);
            // A block that left the chain settles the form no more.
            transaction.choose_form(transaction.wtxid);
        }
        came_back
    }
}

/// What a block made of a transaction, and the form that it holds of it.
#[derive(Debug, Clone, Copy)]
pub(super) struct PlaceInABlock {
    state: TransactionState,
    wtxid: Wtxid,
}

impl PlaceInABlock {
    /// Has `stored`, the record of a transaction now in `state`, name the block that left: the wallet may be loaded again
    /// with that block back. A payment that was abandoned is written as such.
    pub(super) fn keep_in(&self, stored: &mut StoredTransaction, state: TransactionState) {
        let waits = match state {
            TransactionState::InMempool => true,
            TransactionState::Inactive { is_abandoned } => !is_abandoned,
            TransactionState::Confirmed { .. } | TransactionState::BlockConflicted { .. } => false,
        };
        if waits {
            stored.block_hash = self.state.serialized_block_hash();
            stored.index_in_block = self.state.serialized_index();
        }
    }

    /// The state again, at the height where the block is; `None` when it is not in the chain.
    fn state_in(
        &self,
        active_height_of: &dyn Fn(&BlockHash) -> Option<i32>,
    ) -> Option<TransactionState> {
        match self.state {
            TransactionState::Confirmed {
                block_hash,
                position_in_block,
                ..
            } => Some(TransactionState::Confirmed {
                block_hash,
                block_height: active_height_of(&block_hash)?,
                position_in_block,
            }),
            TransactionState::BlockConflicted { block_hash, .. } => {
                Some(TransactionState::BlockConflicted {
                    block_hash,
                    block_height: active_height_of(&block_hash)?,
                })
            }
            TransactionState::InMempool | TransactionState::Inactive { .. } => None,
        }
    }
}

/// What a wallet knows and does not write.
struct UnwrittenState {
    locks: Vec<OutPoint>,
    mempool_txids: Vec<Txid>,
    block_heights: HashMap<BlockHash, i32>,
}

impl UnwrittenState {
    fn known_to(wallet: &Wallet) -> UnwrittenState {
        let mut unwritten = UnwrittenState {
            locks: Vec::new(),
            mempool_txids: Vec::new(),
            block_heights: HashMap::new(),
        };
        for (outpoint, is_written) in &wallet.locked_coins {
            if !is_written {
                unwritten.locks.push(*outpoint);
            }
        }
        for (txid, transaction) in &wallet.transactions {
            match transaction.state {
                TransactionState::InMempool => unwritten.mempool_txids.push(*txid),
                TransactionState::Confirmed {
                    block_hash,
                    block_height,
                    ..
                }
                | TransactionState::BlockConflicted {
                    block_hash,
                    block_height,
                } => {
                    unwritten.block_heights.insert(block_hash, block_height);
                }
                TransactionState::Inactive { .. } => {}
            }
        }
        unwritten
    }

    fn restore_to(self, wallet: &mut Wallet) {
        for outpoint in self.locks {
            wallet.locked_coins.entry(outpoint).or_insert(false);
        }
        place_in_blocks_again(&self.block_heights, wallet);
        for txid in self.mempool_txids {
            let Some(transaction) = wallet.transactions.get_mut(&txid) else {
                continue;
            };
            let is_inactive = transaction.state
                == TransactionState::Inactive {
                    is_abandoned: false,
                };
            if is_inactive {
                transaction.state = TransactionState::InMempool;
            }
        }
    }
}

/// The transactions of `wallet` that its records name a block for, at the height that `block_heights` knew for that block. A block that held none of
/// them in the chain is one that left, whose name the records keep: its transactions wait for it, whatever the change that failed made of them.
fn place_in_blocks_again(block_heights: &HashMap<BlockHash, i32>, wallet: &mut Wallet) {
    for (txid, transaction) in &mut wallet.transactions {
        match &mut transaction.state {
            TransactionState::Confirmed {
                block_hash,
                block_height,
                ..
            }
            | TransactionState::BlockConflicted {
                block_hash,
                block_height,
            } => {
                if let Some(known_height) = block_heights.get(block_hash) {
                    *block_height = *known_height;
                    wallet.blocks_left.remove(txid);
                    continue;
                }
            }
            TransactionState::InMempool | TransactionState::Inactive { .. } => continue,
        }
        let place = PlaceInABlock {
            state: transaction.state,
            wtxid: transaction.wtxid,
        };
        transaction.state = TransactionState::Inactive {
            is_abandoned: false,
        };
        wallet.blocks_left.insert(*txid, place);
    }
}

/// The descriptors the records hold, with their keys and caches.
fn managers_of(
    gathered: &mut GatheredRecords,
    chain: ChainName,
) -> Result<BTreeMap<DescriptorId, DescriptorManager>, WalletError> {
    let descriptors = std::mem::take(&mut gathered.descriptors);
    let mut managers = BTreeMap::new();
    for (descriptor_id, stored) in descriptors {
        let keys = keys_of(gathered, &descriptor_id)?;
        let cache = gathered.caches.remove(&descriptor_id).unwrap_or_default();
        let manager = DescriptorManager::load(descriptor_id, &stored, chain, keys, cache).map_err(
            |error| {
                WalletError::Corrupt(format!("descriptor {}: {error}", checksum_of(&stored.text)))
            },
        )?;
        managers.insert(descriptor_id, manager);
    }
    Ok(managers)
}

/// What `listdescriptors` shows of a descriptor after its `#`: enough to know it again, and none of its keys.
fn checksum_of(text: &str) -> &str {
    text.rsplit_once('#')
        .map_or(text, |(_descriptor, checksum)| checksum)
}

/// The private keys of descriptor `descriptor_id`.
fn keys_of(
    gathered: &mut GatheredRecords,
    descriptor_id: &DescriptorId,
) -> Result<DescriptorKeys, WalletError> {
    let encrypted_keys = gathered.encrypted_keys.remove(descriptor_id);
    let plain_keys = gathered.plain_keys.remove(descriptor_id);
    match (encrypted_keys, plain_keys) {
        (Some(_), Some(_)) => Err(WalletError::Corrupt(
            "a descriptor with keys both encrypted and in the clear".to_owned(),
        )),
        (Some(encrypted), None) => Ok(DescriptorKeys::Encrypted(encrypted)),
        (None, Some(keys)) => Ok(DescriptorKeys::Plain(keys)),
        (None, None) => Ok(DescriptorKeys::None),
    }
}

/// Whether the record of `key` and `value` reads, on `chain`: one saved from a damaged file may not, and a single one would keep the whole wallet from
/// loading.
#[must_use]
pub fn does_record_read(key: &[u8], value: &[u8], chain: ChainName) -> bool {
    let Some((record_prefix, suffix)) = split_key(key) else {
        return false;
    };
    let mut gathered = GatheredRecords::default();
    if gather_record(&mut gathered, &record_prefix, suffix, value).is_err() {
        return false;
    }
    gathered
        .descriptors
        .iter()
        .all(|(descriptor_id, stored)| is_descriptor_of(*descriptor_id, stored, chain))
}

/// One record into `gathered`.
fn gather_record(
    gathered: &mut GatheredRecords,
    record_prefix: &str,
    suffix: &[u8],
    value: &[u8],
) -> Result<(), RecordError> {
    match record_prefix {
        prefix::DESCRIPTOR
        | prefix::DESCRIPTOR_KEY
        | prefix::DESCRIPTOR_CRYPTED_KEY
        | prefix::DESCRIPTOR_CACHE
        | prefix::DESCRIPTOR_LAST_HARDENED_CACHE
        | prefix::ACTIVE_EXTERNAL
        | prefix::ACTIVE_INTERNAL => {
            gather_descriptor_record(gathered, record_prefix, suffix, value)
        }
        _ => gather_wallet_record(gathered, record_prefix, suffix, value),
    }
}

/// A record about a descriptor: the descriptor, its keys, its cache, its activation.
fn gather_descriptor_record(
    gathered: &mut GatheredRecords,
    record_prefix: &str,
    suffix: &[u8],
    value: &[u8],
) -> Result<(), RecordError> {
    match record_prefix {
        prefix::DESCRIPTOR => {
            let descriptor_id = DescriptorId(decode_hash_value(suffix, prefix::DESCRIPTOR)?);
            gathered
                .descriptors
                .insert(descriptor_id, StoredDescriptor::decode(value)?);
        }
        prefix::DESCRIPTOR_KEY => {
            let (descriptor_id, public_key) =
                decode_descriptor_key_suffix(suffix, prefix::DESCRIPTOR_KEY)?;
            let private_key = decode_descriptor_key_value(value, &public_key)?;
            gathered
                .plain_keys
                .entry(descriptor_id)
                .or_default()
                .insert(private_key);
        }
        prefix::DESCRIPTOR_CRYPTED_KEY => {
            let (descriptor_id, public_key) =
                decode_descriptor_key_suffix(suffix, prefix::DESCRIPTOR_CRYPTED_KEY)?;
            let ciphertext = decode_bytes(value, prefix::DESCRIPTOR_CRYPTED_KEY)?;
            gathered
                .encrypted_keys
                .entry(descriptor_id)
                .or_default()
                .insert(public_key.key_id(), (public_key, ciphertext));
        }
        prefix::ACTIVE_EXTERNAL | prefix::ACTIVE_INTERNAL => {
            let output_type = decode_active_suffix(suffix, record_prefix)?;
            let descriptor_id = DescriptorId(decode_hash_value(value, record_prefix)?);
            let active = if record_prefix == prefix::ACTIVE_INTERNAL {
                &mut gathered.active_internal
            } else {
                &mut gathered.active_external
            };
            active.insert(output_type, descriptor_id);
        }
        _ => gather_cache(gathered, record_prefix, suffix, value)?,
    }
    Ok(())
}

/// A record about the wallet itself: flags, address book, transactions, locks, keys, last block; an
/// unknown kind is left in the store.
fn gather_wallet_record(
    gathered: &mut GatheredRecords,
    record_prefix: &str,
    suffix: &[u8],
    value: &[u8],
) -> Result<(), RecordError> {
    match record_prefix {
        prefix::FLAGS => {
            gathered.flags = u64::from_le_bytes(decode_fixed::<8>(value, prefix::FLAGS)?);
        }
        prefix::NAME | prefix::PURPOSE => {
            gather_address_book(gathered, record_prefix, suffix, value)?;
        }
        prefix::TRANSACTION => {
            let txid = decode_txid(suffix)?;
            let transaction = WalletTransaction::from_stored(StoredTransaction::decode(value)?);
            if transaction.txid != txid {
                return Err(RecordError::AnotherTransaction);
            }
            gathered.transactions.push(transaction);
        }
        prefix::TRANSACTION_VARIANT => {
            gathered.transaction_forms.push(decode_form(suffix, value)?);
        }
        prefix::ORDER_POSITION_NEXT => {
            gathered.order_position_next =
                i64::from_le_bytes(decode_fixed::<8>(value, prefix::ORDER_POSITION_NEXT)?);
        }
        prefix::LOCKED_OUTPUT => {
            gathered
                .locked_coins
                .push(decode_outpoint(suffix, prefix::LOCKED_OUTPUT)?);
        }
        prefix::MASTER_KEY => {
            let master_key_id = u32::from_le_bytes(decode_fixed::<4>(suffix, prefix::MASTER_KEY)?);
            gathered
                .master_keys
                .insert(master_key_id, StoredMasterKey::decode(value)?);
        }
        prefix::BEST_BLOCK_NO_MERKLE => {
            for hash in decode_locator(value)? {
                let block_hash = BlockHash::from_hash(Hash256::from_bytes(hash));
                gathered.locator.push(block_hash);
            }
        }
        _ => {}
    }
    Ok(())
}

fn gather_cache(
    gathered: &mut GatheredRecords,
    record_prefix: &str,
    suffix: &[u8],
    value: &[u8],
) -> Result<(), RecordError> {
    let (descriptor_id, key_index, position) = decode_cache_suffix(suffix, record_prefix)?;
    let key = decode_cache_value(value, record_prefix)?;
    let cache = gathered.caches.entry(descriptor_id).or_default();
    match (record_prefix, position) {
        (prefix::DESCRIPTOR_LAST_HARDENED_CACHE, _) => {
            cache.last_hardened_keys.insert(key_index, key);
        }
        (_, Some(position)) => {
            cache.derived_keys.insert((key_index, position), key);
        }
        (_, None) => {
            cache.parent_keys.insert(key_index, key);
        }
    }
    Ok(())
}

fn gather_address_book(
    gathered: &mut GatheredRecords,
    record_prefix: &str,
    suffix: &[u8],
    value: &[u8],
) -> Result<(), RecordError> {
    let address = decode_string(suffix, record_prefix)?;
    let text = decode_string(value, record_prefix)?;
    let entry = gathered.address_book.entry(address).or_default();
    if record_prefix == prefix::NAME {
        entry.label = Some(text);
    } else {
        entry.purpose = Some(text);
    }
    Ok(())
}
