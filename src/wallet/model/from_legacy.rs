//! A wallet of descriptors made from the records of a legacy one.

use std::collections::BTreeMap;

use bitcoin2050_primitives::{BlockHash, Hash256, Txid};

use super::descriptor_manager::{DescriptorManager, write_cache_items};
use super::{LastBlock, Wallet, WalletError, WalletFlags};
use crate::chain::ChainName;
use crate::wallet::crypter::MasterKey;
use crate::wallet::keys::extended::ExtendedPrivateKey;
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::legacy_wallet::WalletRecord;
use crate::wallet::storage::memory::MemoryStore;
use crate::wallet::storage::records::{CLIENT_VERSION, decode_locator, prefix, record_key};
use crate::wallet::storage::{RecordBatch, WalletStore};

/// The label of an address that nobody named.
const NO_NAME: &str = "";
/// The place in the order of a payment whose record gives none, as the oldest wallets wrote them.
const NO_PLACE: i64 = -1;

/// What a wallet made from a legacy one starts with.
pub(crate) struct LegacyParts<'parts> {
    pub(crate) name: &'parts str,
    pub(crate) chain: ChainName,
    pub(crate) options: &'parts WalletOptions,
    pub(crate) flags: WalletFlags,
    /// The records that it has as they were.
    pub(crate) records: Vec<WalletRecord>,
    pub(crate) descriptors: Vec<DescriptorManager>,
    /// The key that opens its private keys, when they are encrypted.
    pub(crate) master_key: Option<&'parts MasterKey>,
}

impl Wallet {
    /// The wallet that `parts` make, in memory, open.
    ///
    /// # Errors
    ///
    /// [`WalletError::Corrupt`] when a record does not read.
    pub(crate) fn from_legacy_parts(parts: LegacyParts<'_>) -> Result<Wallet, WalletError> {
        let mut batch = RecordBatch::new();
        for (key, value) in parts.records {
            batch.put(key, value);
        }
        batch.put(
            record_key(prefix::VERSION, &[]),
            CLIENT_VERSION.to_le_bytes().to_vec(),
        );
        batch.put(
            record_key(prefix::FLAGS, &[]),
            parts.flags.0.to_le_bytes().to_vec(),
        );
        for mut descriptor in parts.descriptors {
            if let Some(master_key) = parts.master_key {
                descriptor.encrypt(master_key, &mut batch);
            }
            descriptor.write_keys(&mut batch);
            descriptor.write_descriptor(&mut batch);
            write_cache_items(&descriptor.descriptor_id(), descriptor.cache(), &mut batch);
        }
        let mut store = MemoryStore::new();
        store.apply(&batch)?;
        let options = parts.options.clone();
        let mut wallet = Wallet::load(parts.name, parts.chain, Box::new(store), options)?;
        wallet.unlocked_master_key = parts.master_key.cloned();
        wallet.start_at_the_first_block_if_unknown()?;
        wallet.place_payments_without_a_place()?;
        Ok(wallet)
    }

    /// Lists every address of its descriptors, without a name, as if each had been imported.
    ///
    /// # Errors
    ///
    /// [`WalletError`].
    pub(crate) fn list_its_addresses(&mut self) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        let descriptor_ids: Vec<_> = self.managers.keys().copied().collect();
        for descriptor_id in descriptor_ids {
            self.label_addresses_of(descriptor_id, NO_NAME, &mut batch);
        }
        self.write(&batch)
    }

    /// Gives it the descriptors of its new addresses: from `seed`, the one it had, or from a new one.
    ///
    /// # Errors
    ///
    /// [`WalletError`].
    pub(crate) fn make_new_addresses_from(
        &mut self,
        seed: Option<&ExtendedPrivateKey>,
        now: u64,
    ) -> Result<(), WalletError> {
        self.flags.0 &= !WalletFlags::BLANK_WALLET;
        let mut batch = RecordBatch::new();
        self.write_flags(&mut batch);
        match seed {
            Some(seed) => self.add_descriptors_of(seed, now, &mut batch)?,
            None => self.add_generation(now, &mut batch)?,
        }
        self.write(&batch)
    }

    /// The oldest wallets wrote their last block in another record. One that never wrote where it stood has every block to read: a wallet
    /// that says nothing would start at the last one.
    fn start_at_the_first_block_if_unknown(&mut self) -> Result<(), WalletError> {
        if self.last_block.is_some() {
            return Ok(());
        }
        let first_block = self.chain.p2p_network().genesis_block_hash();
        let block_hash = self
            .last_block_of_the_oldest_wallets()
            .unwrap_or(first_block);
        self.set_last_block(Some(LastBlock {
            block_hash,
            height: 0,
        }))
    }

    fn last_block_of_the_oldest_wallets(&self) -> Option<BlockHash> {
        let locator = self.records().get(&record_key(prefix::BEST_BLOCK, &[]))?;
        let hashes = decode_locator(locator).ok()?;
        let last_read = hashes.first()?;
        Some(BlockHash::from_hash(Hash256::from_bytes(*last_read)))
    }

    /// Places the payments that have no place in the order by the time when they came, among those that have one, which move up.
    fn place_payments_without_a_place(&mut self) -> Result<(), WalletError> {
        let is_placed = |place: i64| place != NO_PLACE;
        let mut places = self.transactions.values();
        if places.all(|payment| is_placed(payment.order_position)) {
            return Ok(());
        }
        let new_places = places_by_time(self.payments_by_time());
        let mut batch = RecordBatch::new();
        for (txid, place) in &new_places {
            self.move_payment_to(*txid, *place);
            self.put_transaction(txid, &mut batch);
        }
        let next = new_places
            .values()
            .max()
            .map_or(0, |last| last.saturating_add(1));
        self.order_position_next = next.max(self.order_position_next);
        batch.put(
            record_key(prefix::ORDER_POSITION_NEXT, &[]),
            self.order_position_next.to_le_bytes().to_vec(),
        );
        self.write(&batch)
    }

    /// The payments with their places, the first to come first.
    fn payments_by_time(&self) -> Vec<(Txid, i64)> {
        let mut payments: Vec<_> = self.transactions.values().collect();
        payments.sort_by_key(|payment| (payment.time_received, payment.order_position));
        let placed = payments.into_iter();
        placed
            .map(|payment| (payment.txid, payment.order_position))
            .collect()
    }

    fn move_payment_to(&mut self, txid: Txid, place: i64) {
        let Some(payment) = self.transactions.get_mut(&txid) else {
            return;
        };
        self.transactions_in_order
            .remove(&(payment.order_position, txid));
        payment.order_position = place;
        self.transactions_in_order.insert((place, txid));
    }
}

/// The place of each payment once all have one: one that had none comes right after those that came before it, and moves up every later one.
fn places_by_time(payments: Vec<(Txid, i64)>) -> BTreeMap<Txid, i64> {
    let mut places = BTreeMap::new();
    let mut next: i64 = 0;
    let mut added_at: Vec<i64> = Vec::new();
    for (txid, place) in payments {
        let place = if place == NO_PLACE {
            added_at.push(next);
            next
        } else {
            // They were added in growing order.
            let moved_up = added_at.partition_point(|added| *added <= place);
            place.saturating_add(i64::try_from(moved_up).unwrap_or(i64::MAX))
        };
        next = next.max(place.saturating_add(1));
        places.insert(txid, place);
    }
    places
}
