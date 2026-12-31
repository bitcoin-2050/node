//! The wallet following the chain and the mempool.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{BlockHash, Transaction, TransactionEncoding, Txid};

use super::addresses::AddressPurpose;
use super::transaction::{TransactionState, WalletTransaction};
use super::{LastBlock, Wallet, WalletError};
use crate::notify_commands::Told;
use crate::rpc::addresses::encode_destination;
use crate::rpc::script_display::extract_destination;
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::storage::RecordBatch;
use crate::wallet::storage::records::{
    encode_locator, prefix, record_key, split_key, transaction_key, transaction_variant_key,
};

/// The node writes its best block every 144 blocks even without a wallet change.
pub(in crate::wallet) const BEST_BLOCK_WRITE_INTERVAL: i32 = 144;

/// How a payment first seen in a block is dated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDate {
    /// The block joins the chain now: its own time.
    Joining {
        /// In its header.
        time_seconds: u32,
    },
    /// An old block, read from the files: the latest time of the blocks up to it, since a miner's
    /// clock may be behind the one before.
    ReadBack {
        /// In their headers.
        latest_time_seconds: u32,
    },
}

impl BlockDate {
    /// Of a block that the wallet passed over: it dates nothing.
    pub(super) const OF_NO_PAYMENT: BlockDate = BlockDate::ReadBack {
        latest_time_seconds: 0,
    };
}

/// When a transaction reaches the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Arrival {
    /// By the clock.
    pub received_at: u32,
    /// By the block it is in, if it is in one.
    pub block_date: Option<BlockDate>,
}

/// How far ahead of the clock the date of the payment before may be, for the next one to be dated
/// after it.
const FUTURE_DATE_TOLERANCE_SECONDS: u32 = 300;

/// A block as the wallet sees it.
#[derive(Debug, Clone, Copy)]
pub struct BlockFacts<'block> {
    /// Its hash.
    pub block_hash: BlockHash,
    pub height: i32,
    /// Its parent's hash.
    pub previous_hash: BlockHash,
    /// How the payments first seen in it are dated.
    pub date: BlockDate,
    /// Its transactions, in order.
    pub transactions: &'block [Transaction],
}

/// What keeping a transaction changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kept {
    /// Nothing: the wallet held it in that state.
    Unchanged,
    /// The transaction, to be written.
    Changed,
}

impl Wallet {
    /// An output pays the wallet.
    #[must_use]
    pub fn is_mine_transaction(&self, transaction: &Transaction) -> bool {
        transaction
            .outputs
            .iter()
            .any(|output| self.is_mine(&output.script_pubkey))
    }

    /// An input spends an output of the wallet.
    #[must_use]
    pub fn is_from_me(&self, transaction: &Transaction) -> bool {
        transaction.inputs.iter().any(|input| {
            self.transactions
                .get(&input.previous_output.txid)
                .and_then(|parent| {
                    let index = usize::try_from(input.previous_output.output_index).ok()?;
                    parent.transaction.outputs.get(index)
                })
                .is_some_and(|output| self.is_mine(&output.script_pubkey))
        })
    }

    /// `blockConnected`: every transaction of the block synced as confirmed, then the last block
    /// moved to it, in one write.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`]; the last block is then the one before.
    pub fn block_connected(&mut self, block: &BlockFacts<'_>, now: u32) -> Result<(), WalletError> {
        self.write_together(|wallet| wallet.connect_within_a_write(block, now))
    }

    /// What [`Wallet::block_connected`] does, within [`Wallet::write_together`].
    pub(super) fn connect_within_a_write(
        &mut self,
        block: &BlockFacts<'_>,
        now: u32,
    ) -> Result<(), WalletError> {
        let follows_last_block = self
            .last_block
            .is_none_or(|last_block| last_block.block_hash == block.previous_hash);
        let is_updated = self.sync_block_transactions(block, now)?;
        if follows_last_block {
            self.move_last_block_to(LastBlock {
                block_hash: block.block_hash,
                height: block.height,
            });
        }
        if is_updated || block.height % BEST_BLOCK_WRITE_INTERVAL == 0 {
            self.keep_last_block()?;
        }
        Ok(())
    }

    /// Blocks of the active chain read again, in one write: their transactions synced as confirmed, the last block
    /// left where it is. The operator is told of all their payments, those it knows included: a rescan is how it catches up on
    /// what it missed.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn blocks_read_again(
        &mut self,
        blocks: &[BlockFacts<'_>],
        now: u32,
    ) -> Result<(), WalletError> {
        let mut known_already = Vec::new();
        for block in blocks {
            known_already.extend(self.payments_known_in(block));
        }
        self.write_together(|wallet| {
            for block in blocks {
                wallet.sync_block_transactions(block, now)?;
            }
            Ok(())
        })?;
        self.untold.extend(known_already);
        self.tell_operator();
        Ok(())
    }

    /// The payments that the wallet has in `block` already; none when nobody is told of them.
    fn payments_known_in(&self, block: &BlockFacts<'_>) -> Vec<(Txid, TransactionState)> {
        if self.options.at_each_change.is_none() {
            return Vec::new();
        }
        let is_there = |state: &TransactionState| matches!(state, TransactionState::Confirmed { block_hash, .. } if *block_hash == block.block_hash);
        let txids = block.transactions.iter().map(Transaction::txid);
        let known = txids.filter_map(|txid| Some((txid, self.transactions.get(&txid)?.state)));
        known.filter(|(_, state)| is_there(state)).collect()
    }

    /// Syncs every transaction of `block` as confirmed; whether the wallet kept one.
    fn sync_block_transactions(
        &mut self,
        block: &BlockFacts<'_>,
        now: u32,
    ) -> Result<bool, WalletError> {
        let arrival = Arrival {
            received_at: now,
            block_date: Some(block.date),
        };
        let mut is_updated = false;
        for (position, transaction) in block.transactions.iter().enumerate() {
            let state = TransactionState::Confirmed {
                block_hash: block.block_hash,
                block_height: block.height,
                position_in_block: i32::try_from(position).unwrap_or(i32::MAX),
            };
            is_updated |= self.take_in(transaction, state, arrival)?;
        }
        Ok(is_updated)
    }

    /// Writes the last block processed, from which the next scan goes on.
    pub(in crate::wallet) fn keep_last_block(&mut self) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        self.write_best_block(&mut batch);
        self.write(&batch)
    }

    /// `blockDisconnected`: the block's transactions inactive again (the coinbase abandoned),
    /// conflicts with it lifted, the best block its parent, in one write.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn block_disconnected(
        &mut self,
        block: &BlockFacts<'_>,
        now: u32,
    ) -> Result<(), WalletError> {
        self.write_together(|wallet| {
            for (position, transaction) in block.transactions.iter().enumerate() {
                let state = TransactionState::Inactive {
                    is_abandoned: position == 0,
                };
                wallet.sync_transaction(transaction, state, now)?;
                wallet.lift_conflicts_of(transaction, block.height)?;
            }
            if let Some(coinbase) = block.transactions.first() {
                wallet.abandon_with_descendants(coinbase.txid())?;
            }
            wallet.move_last_block_to(LastBlock {
                block_hash: block.previous_hash,
                height: block.height.saturating_sub(1),
            });
            wallet.keep_last_block()
        })
    }

    /// `transactionAddedToMempool`. One that a block settled is told late, by whoever saw the mempool before that block:
    /// it stays where it is until the block leaves.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn transaction_added_to_mempool(
        &mut self,
        transaction: &Transaction,
        now: u32,
    ) -> Result<(), WalletError> {
        if self.is_settled_by_a_block(&transaction.txid()) {
            return Ok(());
        }
        self.sync_transaction(transaction, TransactionState::InMempool, now)?;
        self.note_mempool_rival(transaction);
        Ok(())
    }

    /// Whether a block of the chain has the payment `txid`, or one that conflicts with it.
    fn is_settled_by_a_block(&self, txid: &Txid) -> bool {
        let known = self.transactions.get(txid);
        known.is_some_and(|known| match known.state {
            TransactionState::Confirmed { .. } | TransactionState::BlockConflicted { .. } => true,
            TransactionState::InMempool | TransactionState::Inactive { .. } => false,
        })
    }

    /// The `transactions` of a block that the wallet may have read before it is told of it: none of them is in the mempool
    /// any more.
    pub(in crate::wallet) fn note_left_for_a_block(&mut self, transactions: &[Transaction]) {
        if self.mempool_conflicts.is_empty() {
            return;
        }
        for transaction in transactions {
            self.mempool_conflicts.lift(&transaction.txid());
        }
    }

    /// `transactionRemovedFromMempool` other than by a block: a wallet transaction in the mempool
    /// becomes inactive, and those it kept out may come back.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn transaction_removed_from_mempool(&mut self, txid: &Txid) -> Result<(), WalletError> {
        self.mempool_conflicts.lift(txid);
        let Some(wallet_transaction) = self.transactions.get_mut(txid) else {
            return Ok(());
        };
        self.mempool_exits.entry(*txid).or_default().count_one();
        if wallet_transaction.state != TransactionState::InMempool {
            return Ok(());
        }
        wallet_transaction.state = TransactionState::Inactive {
            is_abandoned: false,
        };
        self.write_transaction(txid)
    }

    /// [`Wallet::transaction_removed_from_mempool`] for one that a block leaves without its coins. The operator, told that it waits, hears
    /// that it does not any more; of one replaced by another payment, it hears of the other.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn transaction_thrown_out_of_mempool(&mut self, txid: &Txid) -> Result<(), WalletError> {
        let known = self.transactions.get(txid);
        if known.is_some_and(|known| known.state == TransactionState::InMempool) {
            let state = TransactionState::Inactive {
                is_abandoned: false,
            };
            self.untold.push((*txid, state));
        }
        self.transaction_removed_from_mempool(txid)
    }

    /// Takes in a transaction: whether the wallet keeps it.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn sync_transaction(
        &mut self,
        transaction: &Transaction,
        state: TransactionState,
        now: u32,
    ) -> Result<bool, WalletError> {
        let arrival = Arrival {
            received_at: now,
            block_date: None,
        };
        self.take_in(transaction, state, arrival)
    }

    /// Keeps `transaction`, which its caller proved to be in a block: the wallet does not look into it.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub(crate) fn keep_told_transaction(
        &mut self,
        transaction: &Transaction,
        state: TransactionState,
        block_date: BlockDate,
        now: u32,
    ) -> Result<(), WalletError> {
        let arrival = Arrival {
            received_at: now,
            block_date: Some(block_date),
        };
        self.add_to_wallet(transaction, state, arrival)
    }

    /// Forgets `txid` and all it says of the coins it spends; whether the wallet knew it.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`]: the wallet is then as it was.
    pub(crate) fn remove_transaction(&mut self, txid: &Txid) -> Result<bool, WalletError> {
        let Some(removed) = self.transactions.get(txid) else {
            return Ok(false);
        };
        let transaction = removed.transaction.clone();
        let place = (removed.order_position, *txid);
        let mut batch = RecordBatch::new();
        for key in self.records().keys() {
            let is_of_it = split_key(key).is_some_and(|(prefix, suffix)| {
                let holds_a_transaction = [prefix::TRANSACTION, prefix::TRANSACTION_VARIANT];
                holds_a_transaction.contains(&prefix.as_str())
                    && suffix.starts_with(txid.as_hash().as_bytes())
            });
            if is_of_it {
                batch.erase(key.clone());
            }
        }
        self.erase_locks_undone_by(&transaction, &mut batch);
        self.write(&batch)?;
        self.transactions.remove(txid);
        self.transactions_in_order.remove(&place);
        for input in &transaction.inputs {
            let outpoint = input.previous_output;
            if let Some(spenders) = self.spends.get_mut(&outpoint) {
                spenders.remove(txid);
                if spenders.is_empty() {
                    self.spends.remove(&outpoint);
                }
            }
        }
        Ok(true)
    }

    /// Takes `transaction` if it is of this wallet: all that it changes goes in one write. Cut between the next address and the book, a wallet would
    /// never list the address that was paid.
    fn take_in(
        &mut self,
        transaction: &Transaction,
        state: TransactionState,
        arrival: Arrival,
    ) -> Result<bool, WalletError> {
        if self.gathered.is_some() {
            return self.take_in_with_the_rest(transaction, state, arrival);
        }
        self.write_together(|wallet| wallet.take_in_with_the_rest(transaction, state, arrival))
    }

    fn take_in_with_the_rest(
        &mut self,
        transaction: &Transaction,
        state: TransactionState,
        arrival: Arrival,
    ) -> Result<bool, WalletError> {
        let txid = transaction.txid();
        if let TransactionState::Confirmed {
            block_hash,
            block_height,
            ..
        } = state
        {
            self.mempool_conflicts.lift(&txid);
            self.mark_conflicts_of(transaction, txid, block_hash, block_height)?;
        }
        let is_known = self.transactions.contains_key(&txid);
        if !is_known && !self.is_mine_transaction(transaction) && !self.is_from_me(transaction) {
            return Ok(false);
        }
        self.mark_outputs_used(transaction)?;
        self.add_to_wallet(transaction, state, arrival)?;
        Ok(true)
    }

    /// Marks the addresses used. A payment past the next address passes over every one up to its own:
    /// those of them that receive are added to the book, where they would have been had this wallet
    /// given them out.
    fn mark_outputs_used(&mut self, transaction: &Transaction) -> Result<(), WalletError> {
        let keypool_size = self.options.keypool_size;
        let master_key = self.unlocked_master_key.clone();
        let mut batch = RecordBatch::new();
        let mut receiving_addresses = Vec::new();
        for output in &transaction.outputs {
            let owners: Vec<_> = self
                .managers
                .iter()
                .filter(|(_, manager)| manager.is_mine(&output.script_pubkey))
                .map(|(descriptor_id, _)| *descriptor_id)
                .collect();
            for descriptor_id in owners {
                let is_internal = self.active_role(&descriptor_id);
                let Some(manager) = self.managers.get_mut(&descriptor_id) else {
                    continue;
                };
                let first_unused = manager.next_index();
                manager.mark_used(
                    &output.script_pubkey,
                    keypool_size,
                    master_key.as_ref(),
                    &mut batch,
                );
                if is_internal == Some(false) {
                    receiving_addresses.extend(manager.first_scripts_from(first_unused));
                }
            }
        }
        self.write(&batch)?;
        for script in receiving_addresses {
            let Some(destination) = extract_destination(&script) else {
                continue;
            };
            let address = encode_destination(&destination, self.chain);
            let has_label = self
                .address_book
                .get(&address)
                .is_some_and(|entry| entry.label.is_some());
            if !has_label {
                self.set_address_book(&address, Some(""), Some(AddressPurpose::Receive))?;
            }
        }
        Ok(())
    }

    /// `AddToWallet`: `transaction` kept in `state`, in one write.
    fn add_to_wallet(
        &mut self,
        transaction: &Transaction,
        state: TransactionState,
        arrival: Arrival,
    ) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        match self.keep_transaction(transaction, state, arrival, &mut batch) {
            Kept::Unchanged => Ok(()),
            Kept::Changed => {
                self.put_transaction(&transaction.txid(), &mut batch);
                self.write(&batch)
            }
        }
    }

    /// [`Wallet::add_to_wallet`] in memory: a new transaction gets its order position and times,
    /// the next position added to `batch`.
    pub(super) fn keep_transaction(
        &mut self,
        transaction: &Transaction,
        state: TransactionState,
        arrival: Arrival,
        batch: &mut RecordBatch,
    ) -> Kept {
        let txid = transaction.txid();
        if let Some(existing) = self.transactions.get_mut(&txid) {
            let keeps_abandoned = existing.state.is_abandoned()
                && matches!(
                    state,
                    TransactionState::Inactive {
                        is_abandoned: false
                    }
                );
            let has_moved = existing.state != state && !keeps_abandoned;
            let is_new_form = existing.learn_form(transaction);
            if !has_moved && !is_new_form {
                return Kept::Unchanged;
            }
            if has_moved {
                existing.state = state;
                self.untold.push((txid, state));
                if state.block_hash().is_some() {
                    self.blocks_left.remove(&txid);
                }
            }
            existing.choose_form(transaction.wtxid());
            return Kept::Changed;
        }
        let mut wallet_transaction =
            WalletTransaction::new(transaction.clone(), state, arrival.received_at);
        wallet_transaction.time_smart = self.date_of_a_new_payment(arrival);
        wallet_transaction.order_position = self.order_position_next;
        self.note_birth_time(u64::from(wallet_transaction.time_smart));
        self.order_position_next = self.order_position_next.saturating_add(1);
        self.note_spends_of(transaction, txid);
        self.note_scripts_spent_from(transaction, txid);
        self.insert_transaction(wallet_transaction);
        self.take_notes_of_the_same_payment(&txid);
        log_wallet(
            WalletLogCategory::Default,
            &self.name,
            &format!(
                "AddToWallet {} new {:?}",
                txid.as_hash().to_display_hex(),
                state
            ),
        );
        batch.put(
            record_key(prefix::ORDER_POSITION_NEXT, &[]),
            self.order_position_next.to_le_bytes().to_vec(),
        );
        self.untold.push((txid, state));
        Kept::Changed
    }

    /// Runs the command of `-walletnotify` for each payment just written.
    pub(super) fn tell_operator(&mut self) {
        let written = std::mem::take(&mut self.untold);
        let Some(command) = &self.options.at_each_change else {
            return;
        };
        for (txid, state) in &written {
            let block = match state {
                TransactionState::Confirmed {
                    block_hash,
                    block_height,
                    ..
                } => Some((block_hash, *block_height)),
                TransactionState::InMempool
                | TransactionState::BlockConflicted { .. }
                | TransactionState::Inactive { .. } => None,
            };
            command.run_apart(Told::Payment {
                txid,
                block,
                wallet_name: &self.name,
            });
        }
    }

    /// The date a payment is shown with. The time it was received says nothing of a payment found in
    /// a block, which may be years old.
    fn date_of_a_new_payment(&self, arrival: Arrival) -> u32 {
        let block_time = match arrival.block_date {
            None => return arrival.received_at,
            Some(BlockDate::ReadBack {
                latest_time_seconds,
            }) => return latest_time_seconds,
            Some(BlockDate::Joining { time_seconds }) => time_seconds,
        };
        // The history goes forward: no date before that of the payment that came before.
        let latest_tolerated = arrival
            .received_at
            .saturating_add(FUTURE_DATE_TOLERANCE_SECONDS);
        let previous_date = self
            .dates_from_the_last()
            .find(|date| *date <= latest_tolerated)
            .unwrap_or(0);
        let latest_date = arrival.received_at.max(previous_date);
        block_time.min(latest_date).max(previous_date)
    }

    /// The dates of the payments, the last to come first: a wallet may hold a hundred thousand, and the first
    /// ones are nearly always enough.
    fn dates_from_the_last(&self) -> impl Iterator<Item = u32> {
        let from_the_last = self.transactions_in_order.iter().rev();
        from_the_last.filter_map(|(_order_position, txid)| {
            #[cfg(test)]
            DATES_READ.set(DATES_READ.get() + 1);
            let known = self.transactions.get(txid)?;
            Some(known.transaction_time())
        })
    }

    /// Keeps `transaction`, new to the wallet, in memory.
    pub(super) fn insert_transaction(&mut self, transaction: WalletTransaction) {
        let txid = transaction.txid;
        let place = (transaction.order_position, txid);
        self.transactions_in_order.insert(place);
        self.transactions.insert(txid, transaction);
    }

    /// Writes the records of `txid`.
    pub(super) fn write_transaction(&mut self, txid: &Txid) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        self.put_transaction(txid, &mut batch);
        self.write(&batch)
    }

    /// Adds the `tx` record of `txid` to `batch`, and a `wtxvariant` record for each of its forms that is not written
    /// yet: a wtxid names all the bytes of its form, which no change of state changes.
    pub(super) fn put_transaction(&self, txid: &Txid, batch: &mut RecordBatch) {
        let Some(wallet_transaction) = self.transactions.get(txid) else {
            return;
        };
        let mut stored = wallet_transaction.to_stored();
        if let Some(place) = self.blocks_left.get(txid) {
            place.keep_in(&mut stored, wallet_transaction.state);
        }
        batch.put(transaction_key(txid), stored.encode());
        if !wallet_transaction.state.spends_its_coins() {
            self.erase_locks_undone_by(&wallet_transaction.transaction, batch);
        }
        for (wtxid, form) in wallet_transaction.forms() {
            let variant_key = transaction_variant_key(txid, &wtxid);
            if !self.records().contains_key(&variant_key) {
                let form_bytes = form.encode(TransactionEncoding::WithWitness);
                batch.put(variant_key, form_bytes);
            }
        }
    }

    /// The wallet transactions that spend a coin `transaction` spends, itself included; none for a
    /// coinbase, which spends nothing.
    pub(super) fn spenders_of_the_coins_of(&self, transaction: &Transaction) -> Vec<Txid> {
        let mut found = Vec::new();
        if transaction.is_coinbase() {
            return found;
        }
        for input in &transaction.inputs {
            if let Some(spenders) = self.spends.get(&input.previous_output) {
                found.extend(spenders.iter().copied());
            }
        }
        found
    }

    /// Wallet transactions spending what `txid` spends, and their descendants, conflicted by its
    /// block.
    pub(super) fn mark_conflicts_of(
        &mut self,
        transaction: &Transaction,
        txid: Txid,
        block_hash: BlockHash,
        block_height: i32,
    ) -> Result<(), WalletError> {
        for conflicted in self.spenders_of_the_coins_of(transaction) {
            if conflicted == txid {
                continue;
            }
            self.update_descendants(conflicted, &|state| match state {
                TransactionState::Confirmed { .. } => None,
                // The deepest conflict stays: it is the last one to go if the chain is rewound.
                TransactionState::BlockConflicted {
                    block_height: known_height,
                    ..
                } if known_height <= block_height => None,
                TransactionState::InMempool
                | TransactionState::Inactive { .. }
                | TransactionState::BlockConflicted { .. } => {
                    Some(TransactionState::BlockConflicted {
                        block_hash,
                        block_height,
                    })
                }
            })?;
        }
        Ok(())
    }

    /// `blockDisconnected`'s second half: transactions conflicted by the block at `height` or above
    /// become inactive.
    fn lift_conflicts_of(
        &mut self,
        transaction: &Transaction,
        height: i32,
    ) -> Result<(), WalletError> {
        for conflicted in self.spenders_of_the_coins_of(transaction) {
            self.update_descendants(conflicted, &|state| match state {
                TransactionState::BlockConflicted { block_height, .. }
                    if block_height >= height =>
                {
                    Some(TransactionState::Inactive {
                        is_abandoned: false,
                    })
                }
                TransactionState::Confirmed { .. }
                | TransactionState::InMempool
                | TransactionState::Inactive { .. }
                | TransactionState::BlockConflicted { .. } => None,
            })?;
        }
        Ok(())
    }

    /// The coins of a block that left the chain exist no more: neither `coinbase`, nor what spends it, one payment after the
    /// other, can enter a block any more.
    pub(super) fn abandon_with_descendants(&mut self, coinbase: Txid) -> Result<(), WalletError> {
        self.update_descendants(coinbase, &|state| match state {
            TransactionState::Confirmed { .. } => None,
            TransactionState::InMempool
            | TransactionState::BlockConflicted { .. }
            | TransactionState::Inactive { .. } => {
                Some(TransactionState::Inactive { is_abandoned: true })
            }
        })
    }

    /// `update` applied to `txid` and every wallet transaction spending its outputs, as long as it
    /// changes them.
    pub(super) fn update_descendants(
        &mut self,
        txid: Txid,
        update: &dyn Fn(TransactionState) -> Option<TransactionState>,
    ) -> Result<(), WalletError> {
        let mut pending = vec![txid];
        let mut visited = BTreeSet::new();
        while let Some(current) = pending.pop() {
            if !visited.insert(current) {
                continue;
            }
            let Some(wallet_transaction) = self.transactions.get_mut(&current) else {
                continue;
            };
            let Some(new_state) = update(wallet_transaction.state) else {
                continue;
            };
            let old_state = std::mem::replace(&mut wallet_transaction.state, new_state);
            let output_count = wallet_transaction.transaction.outputs.len();
            let is_lost_to_a_block = matches!(new_state, TransactionState::BlockConflicted { .. });
            if old_state == TransactionState::InMempool && is_lost_to_a_block {
                // The operator was told that it waits: it does not any more.
                self.untold.push((current, new_state));
            }
            self.write_transaction(&current)?;
            for output_index in 0..output_count {
                let outpoint = bitcoin2050_primitives::OutPoint {
                    txid: current,
                    output_index: u32::try_from(output_index).unwrap_or(u32::MAX),
                };
                if let Some(spenders) = self.spends.get(&outpoint) {
                    pending.extend(spenders.iter().copied());
                }
            }
        }
        Ok(())
    }

    /// Writes the best block now (also at unload).
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn flush_best_block(&mut self) -> Result<(), WalletError> {
        let mut batch = RecordBatch::new();
        let hashes: Vec<[u8; 32]> = self
            .last_block
            .iter()
            .map(|block| *block.block_hash.as_hash().as_bytes())
            .collect();
        batch.put(
            record_key(prefix::BEST_BLOCK_NO_MERKLE, &[]),
            encode_locator(&hashes),
        );
        self.write(&batch)
    }
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time: the dates of older payments this thread read for a new one.
    static DATES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Block, Hash256, OutPoint};

    use super::*;
    use crate::notify_commands::{LINES_RUN_APART, NotifyCommand};
    use crate::wallet::descriptor::OutputType;
    use crate::wallet::model::catch_up::{ChainBlock, OldBlockDates, WalletChain};
    use crate::wallet::model::test_support::{
        CountedWrites, TestChain, foreign_script, joining, loaded_again, payment, receiving_script,
        test_wallet, wallet_with_counted_writes,
    };
    use crate::wallet::storage::StoreError;

    const NOW: u32 = 1_800_000_100;

    /// The active block at `height`, as it joins the chain.
    fn located_block(chain: &TestChain, height: i32) -> (ChainBlock, Block) {
        let located = chain.active_at(height).unwrap();
        (located, chain.read_block(&located).unwrap())
    }

    fn facts_of((located, block): &(ChainBlock, Block)) -> BlockFacts<'_> {
        BlockFacts {
            block_hash: located.block_hash,
            height: located.height,
            previous_hash: located.previous_hash,
            date: joining(block),
            transactions: &block.transactions,
        }
    }

    fn connect(wallet: &mut Wallet, chain: &TestChain, height: i32) {
        let block = located_block(chain, height);
        wallet.block_connected(&facts_of(&block), NOW).unwrap();
    }

    fn disconnect(wallet: &mut Wallet, chain: &TestChain, height: i32) {
        let block = located_block(chain, height);
        wallet.block_disconnected(&facts_of(&block), NOW).unwrap();
    }

    /// A payment in the first block of a new chain, and the wallet it pays.
    fn payment_in_a_block() -> (TestChain, Wallet, Txid) {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 25_000)]);
        let paid_txid = paid.txid();
        chain.mine(vec![paid]);
        (chain, wallet, paid_txid)
    }

    /// Told of a block before the one that comes first, the wallet stays where it was: it would never read the other.
    #[test]
    fn breaking_a_block_that_does_not_follow_the_last_one_leaves_the_wallet_there() {
        let (mut chain, mut wallet, _) = payment_in_a_block();
        connect(&mut wallet, &chain, 1);
        let script = receiving_script(&mut wallet);
        let in_the_block_missed = payment(&[], &[(script, 30_000)]);
        chain.mine(vec![in_the_block_missed.clone()]);
        chain.mine(Vec::new());

        connect(&mut wallet, &chain, 3);
        assert_eq!(wallet.last_block_height(), 1);
        wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(wallet.last_block_height(), 3);
        let known = wallet.transactions();
        assert!(known.contains_key(&in_the_block_missed.txid()));
    }

    fn date_of(wallet: &Wallet, txid: &Txid) -> u32 {
        wallet.transactions()[txid].transaction_time()
    }

    /// Each write waits for the disk: forty payments of a block take one, when it comes, when it goes and when it
    /// comes back; and a payment written is not written again when only its block changes.
    #[test]
    fn derived_a_block_of_many_payments_is_written_at_once() {
        const PAYMENT_COUNT: usize = 40;
        let mut chain = TestChain::new();
        let (mut wallet, writes) = wallet_with_counted_writes();
        let paid = (0..PAYMENT_COUNT).map(|number| {
            let amount_sats = 25_000 + i64::try_from(number).unwrap();
            payment(&[], &[(receiving_script(&mut wallet), amount_sats)])
        });
        let paid: Vec<Transaction> = paid.collect();
        chain.mine(paid);
        writes.forget();

        connect(&mut wallet, &chain, 1);

        assert_eq!(wallet.transactions().len(), PAYMENT_COUNT);
        assert_eq!(writes.count(), 1);
        let payments_written = || {
            let whole_payments = record_key(prefix::TRANSACTION_VARIANT, &[]);
            writes.records_written(&whole_payments)
        };
        assert_eq!(payments_written(), PAYMENT_COUNT);

        disconnect(&mut wallet, &chain, 1);
        connect(&mut wallet, &chain, 1);

        assert_eq!(writes.count(), 3);
        assert_eq!(payments_written(), PAYMENT_COUNT);
    }

    /// A wallet whose operator is told of each payment, and a block that pays it twice.
    fn two_payments_to_tell() -> (TestChain, Wallet, CountedWrites, [Txid; 2]) {
        let mut chain = TestChain::new();
        let (mut wallet, writes) = wallet_with_counted_writes();
        wallet.options.at_each_change = NotifyCommand::of_option(": %s %h");
        let first = payment(&[], &[(receiving_script(&mut wallet), 25_000)]);
        let second = payment(&[], &[(receiving_script(&mut wallet), 26_000)]);
        let txids = [first.txid(), second.txid()];
        chain.mine(vec![first, second]);
        LINES_RUN_APART.take();
        (chain, wallet, writes, txids)
    }

    /// What the operator is told of `txids`, in a block at `height` or in none, at -1.
    fn lines_about(txids: &[Txid], height: i32) -> Vec<String> {
        let hashes = txids.iter().map(|txid| txid.as_hash().to_display_hex());
        hashes.map(|hash| format!(": {hash} {height}")).collect()
    }

    /// The command may read the wallet's file: it finds there what it is told of.
    #[test]
    fn passing_the_operator_is_told_of_the_payments_of_a_block_once_they_are_written() {
        let (chain, mut wallet, writes, txids) = two_payments_to_tell();

        connect(&mut wallet, &chain, 1);

        assert_eq!(writes.told_before_the_last(), 0);
        assert_eq!(LINES_RUN_APART.take(), lines_about(&txids, 1));
    }

    /// A block takes the coin of a payment that waited: the operator, told of it when it came, hears that it is lost, and of
    /// the one that took its place.
    #[test]
    fn breaking_a_payment_lost_to_another_in_a_block_is_told_of_again() {
        let (mut chain, mut wallet, _writes, _txids) = two_payments_to_tell();
        connect(&mut wallet, &chain, 1);
        let coin = OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([7; 32])),
            output_index: 0,
        };
        let waiting = payment(&[coin], &[(receiving_script(&mut wallet), 1_000)]);
        let rival = payment(&[coin], &[(receiving_script(&mut wallet), 900)]);
        wallet.transaction_added_to_mempool(&waiting, NOW).unwrap();
        LINES_RUN_APART.take();
        chain.mine(vec![rival.clone()]);

        connect(&mut wallet, &chain, 2);

        let mut told = LINES_RUN_APART.take();
        told.sort();
        let mut expected = lines_about(&[waiting.txid()], -1);
        expected.extend(lines_about(&[rival.txid()], 2));
        expected.sort();
        assert_eq!(told, expected);
    }

    /// The mempool throws it out before the block is told: the operator hears once that it is lost, and nothing of one that another payment
    /// replaced before.
    #[test]
    fn derived_a_payment_thrown_out_for_a_block_is_told_of_once() {
        let (mut chain, mut wallet, _writes, _txids) = two_payments_to_tell();
        connect(&mut wallet, &chain, 1);
        let coin = OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([7; 32])),
            output_index: 0,
        };
        let script = receiving_script(&mut wallet);
        let [replaced, waiting, rival] =
            [1_000, 900, 800].map(|value| payment(&[coin], &[(script.clone(), value)]));
        wallet.transaction_added_to_mempool(&replaced, NOW).unwrap();
        LINES_RUN_APART.take();
        wallet
            .transaction_removed_from_mempool(&replaced.txid())
            .unwrap();
        assert_eq!(LINES_RUN_APART.take(), Vec::<String>::new());
        wallet.transaction_added_to_mempool(&waiting, NOW).unwrap();
        LINES_RUN_APART.take();
        chain.mine(vec![rival.clone()]);

        wallet
            .transaction_thrown_out_of_mempool(&waiting.txid())
            .unwrap();
        let told_before_the_block = LINES_RUN_APART.take();
        connect(&mut wallet, &chain, 2);

        assert_eq!(told_before_the_block, lines_about(&[waiting.txid()], -1));
        assert_eq!(LINES_RUN_APART.take(), lines_about(&[rival.txid()], 2));
    }

    /// A rescan tells again of what the wallet knows, once each.
    #[test]
    fn inverse_a_block_read_again_tells_of_its_payments_again() {
        let (chain, mut wallet, _writes, txids) = two_payments_to_tell();
        connect(&mut wallet, &chain, 1);
        LINES_RUN_APART.take();
        let block = located_block(&chain, 1);

        wallet.blocks_read_again(&[facts_of(&block)], NOW).unwrap();

        assert_eq!(LINES_RUN_APART.take(), lines_about(&txids, 1));
    }

    #[test]
    fn breaking_the_operator_is_not_told_of_payments_that_the_disk_refuses() {
        let (chain, mut wallet, writes, txids) = two_payments_to_tell();
        let block = located_block(&chain, 1);
        writes.refuse_the_next();

        let refused = wallet.block_connected(&facts_of(&block), NOW);

        assert!(
            matches!(refused, Err(WalletError::Store(StoreError::FileSystem(_)))),
            "{refused:?}"
        );
        assert_eq!(LINES_RUN_APART.take(), Vec::<String>::new());

        connect(&mut wallet, &chain, 1);
        assert_eq!(LINES_RUN_APART.take(), lines_about(&txids, 1));
    }

    /// A payment that no block brings is written alone: the same order holds.
    #[test]
    fn inverse_the_operator_is_told_of_a_payment_of_the_mempool_once_it_is_written() {
        let (_chain, mut wallet, writes, _txids) = two_payments_to_tell();
        let waiting = payment(&[], &[(receiving_script(&mut wallet), 27_000)]);
        writes.refuse_the_next();
        wallet
            .transaction_added_to_mempool(&waiting, NOW)
            .unwrap_err();
        assert_eq!(LINES_RUN_APART.take(), Vec::<String>::new());

        wallet.transaction_added_to_mempool(&waiting, NOW).unwrap();

        assert_eq!(writes.told_before_the_last(), 0);
        let expected = lines_about(&[waiting.txid()], -1);
        assert_eq!(LINES_RUN_APART.take(), expected);
    }

    /// Another copy of the wallet gave its third address: paid there, this one passes the two before, and all that it learns of it is in one write.
    /// Refused by the disk, nothing of it is kept, and the next time the whole is.
    #[test]
    fn breaking_a_payment_past_the_next_address_is_never_half_written() {
        let (mut wallet, writes) = wallet_with_counted_writes();
        let mut other_copy = loaded_again(&wallet);
        let given: Vec<Vec<u8>> = (0..3).map(|_| receiving_script(&mut other_copy)).collect();
        let paid = payment(&[], &[(given[2].clone(), 27_000)]);
        let addresses_before = wallet.address_book().len();
        writes.refuse_the_next();

        wallet.transaction_added_to_mempool(&paid, NOW).unwrap_err();
        assert_eq!(wallet.address_book().len(), addresses_before);
        writes.forget();
        wallet.transaction_added_to_mempool(&paid, NOW).unwrap();

        assert_eq!(writes.count(), 1);
        assert_eq!(wallet.address_book().len(), addresses_before + 3);
    }

    /// Another block of the same height takes the payment of the one that left. The disk then refuses the write of the block after it: what the
    /// wallet goes back to is what its file says, the payment in the block that took it.
    #[test]
    fn breaking_a_payment_mined_again_in_another_block_stays_confirmed_when_a_write_is_refused() {
        let (mut wallet, writes) = wallet_with_counted_writes();
        let mut chain = TestChain::new();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 5_000)]);
        chain.mine(vec![paid.clone()]);
        wallet.catch_up(&chain, NOW).unwrap();
        chain.disconnect_tip();
        let taken_again = chain.mine(vec![paid.clone()]);
        wallet.catch_up(&chain, NOW).unwrap();
        chain.mine(Vec::new());
        let block_after = located_block(&chain, 2);
        writes.refuse_the_next();

        let refused = wallet.block_connected(&facts_of(&block_after), NOW);

        assert!(matches!(refused, Err(WalletError::Store(_))), "{refused:?}");
        let confirmed = TransactionState::Confirmed {
            block_hash: taken_again.block_hash,
            block_height: 1,
            position_in_block: 1,
        };
        assert_eq!(wallet.transactions()[&paid.txid()].state, confirmed);
    }

    #[test]
    fn derived_the_operator_is_told_again_when_the_block_leaves_the_chain() {
        let (chain, mut wallet, writes, txids) = two_payments_to_tell();
        connect(&mut wallet, &chain, 1);
        LINES_RUN_APART.take();

        disconnect(&mut wallet, &chain, 1);

        assert_eq!(writes.told_before_the_last(), 0);
        // The first transaction of a block is taken for its coinbase, whatever it is.
        assert_eq!(LINES_RUN_APART.take(), lines_about(&txids, -1));
    }

    /// A block pays forty times a wallet that holds a hundred payments: each new one is dated after the last, and
    /// the others are not read again.
    #[test]
    fn derived_a_new_payment_is_dated_without_reading_all_the_others() {
        const HELD_COUNT: usize = 100;
        const NEW_COUNT: usize = 40;
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        for payment_count in [HELD_COUNT, NEW_COUNT] {
            let script = receiving_script(&mut wallet);
            let paid = (0..payment_count).map(|number| {
                let amount_sats = 25_000 + i64::try_from(number).unwrap();
                payment(&[], &[(script.clone(), amount_sats)])
            });
            chain.mine(paid.collect());
        }
        connect(&mut wallet, &chain, 1);
        assert_eq!(wallet.transactions().len(), HELD_COUNT);
        DATES_READ.set(0);

        connect(&mut wallet, &chain, 2);

        assert_eq!(wallet.transactions().len(), HELD_COUNT + NEW_COUNT);
        assert_eq!(DATES_READ.get(), NEW_COUNT);
    }

    /// The order kept beside the payments follows them: loaded again, or with one of them forgotten.
    #[test]
    fn inverse_the_order_of_the_payments_follows_what_is_loaded_and_forgotten() {
        let (chain, mut wallet, _writes, [first, second]) = two_payments_to_tell();
        connect(&mut wallet, &chain, 1);
        let in_order = |looked_at: &Wallet| -> Vec<Txid> {
            let places = looked_at.transactions_in_order.iter();
            places.map(|(_order_position, txid)| *txid).collect()
        };
        assert_eq!(in_order(&wallet), [first, second]);

        wallet.return_to_stored_records().unwrap();
        assert_eq!(in_order(&wallet), [first, second]);

        assert!(wallet.remove_transaction(&first).unwrap());
        assert_eq!(in_order(&wallet), [second]);
    }

    /// Found in a block a day old: the history shows the day it was paid, not the day it is read.
    #[test]
    fn passing_a_payment_first_seen_in_a_block_has_the_date_of_the_block() {
        let (chain, mut wallet, paid_txid) = payment_in_a_block();

        connect(&mut wallet, &chain, 1);

        let (_, block) = located_block(&chain, 1);
        assert_eq!(date_of(&wallet, &paid_txid), block.header.time);
        assert_eq!(wallet.transactions()[&paid_txid].time_received, NOW);
    }

    /// A block dated ahead of the clock does not put its payment in the future.
    #[test]
    fn breaking_a_block_ahead_of_the_clock_does_not_date_a_payment_in_the_future() {
        let (chain, mut wallet, paid_txid) = payment_in_a_block();
        let block = located_block(&chain, 1);
        let an_hour_before = block.1.header.time - 3_600;

        wallet
            .block_connected(&facts_of(&block), an_hour_before)
            .unwrap();

        assert_eq!(date_of(&wallet, &paid_txid), an_hour_before);
    }

    /// The external script of bech32 at `position`, that the wallet has derived and not given out.
    fn script_at(wallet: &Wallet, position: i32) -> Vec<u8> {
        let mut managers = wallet.managers().iter();
        let (_, manager) = managers
            .find(|(descriptor_id, manager)| {
                wallet.active_role(descriptor_id) == Some(false)
                    && manager.output_type() == Some(OutputType::Bech32)
            })
            .unwrap();
        manager
            .expand_from_cache(position)
            .unwrap()
            .script_pubkeys
            .remove(0)
    }

    fn is_in_the_book(wallet: &Wallet, script: &[u8]) -> bool {
        let destination = extract_destination(script).unwrap();
        let address = encode_destination(&destination, wallet.chain());
        wallet.address_book().contains_key(&address)
    }

    /// Another copy of the wallet gave out three addresses, and only the last was paid.
    #[test]
    fn derived_a_payment_puts_in_the_book_every_address_it_passes_over() {
        let mut wallet = test_wallet();
        let paid = payment(&[], &[(script_at(&wallet, 2), 25_000)]);

        wallet.transaction_added_to_mempool(&paid, NOW).unwrap();

        for position in 0..=2 {
            assert!(is_in_the_book(&wallet, &script_at(&wallet, position)));
        }
        assert!(!is_in_the_book(&wallet, &script_at(&wallet, 3)));
        assert_eq!(receiving_script(&mut wallet), script_at(&wallet, 3));
    }

    /// The address was given out before this wallet took over its descriptor: the book does not say so,
    /// and a payment does not invent it.
    #[test]
    fn neutral_a_payment_to_an_address_already_passed_leaves_the_book_as_it_is() {
        let mut wallet = test_wallet();
        let given_out = script_at(&wallet, 2);
        for manager in wallet.managers.values_mut() {
            manager.set_next_index(3);
        }

        let paid = payment(&[], &[(given_out.clone(), 30_000)]);
        wallet.transaction_added_to_mempool(&paid, NOW).unwrap();

        assert!(!is_in_the_book(&wallet, &given_out));
        assert!(wallet.is_change_script(&given_out));
    }

    const DATED: BlockDate = BlockDate::Joining {
        time_seconds: 1_700_000_000,
    };

    fn in_block_one() -> TransactionState {
        TransactionState::Confirmed {
            block_hash: BlockHash::from_hash(Hash256::from_bytes([1; 32])),
            block_height: 1,
            position_in_block: 2,
        }
    }

    /// A payment that the wallet is told of counts at once; its address may still be given out.
    #[test]
    fn passing_a_payment_told_of_is_kept_and_marks_no_address() {
        let mut wallet = test_wallet();
        let script = script_at(&wallet, 0);
        let paid = payment(&[], &[(script.clone(), 25_000)]);

        wallet
            .keep_told_transaction(&paid, in_block_one(), DATED, NOW)
            .unwrap();

        assert_eq!(wallet.transactions()[&paid.txid()].state, in_block_one());
        assert!(!is_in_the_book(&wallet, &script));
        assert_eq!(receiving_script(&mut wallet), script);
    }

    /// Taking out the payment that spent a coin gives the coin back, in memory and on the disk.
    #[test]
    fn inverse_a_payment_taken_out_gives_back_the_coins_it_spent() {
        let mut wallet = test_wallet();
        let received = payment(&[], &[(script_at(&wallet, 0), 25_000)]);
        let coin = OutPoint {
            txid: received.txid(),
            output_index: 0,
        };
        let spender = payment(&[coin], &[(foreign_script(), 24_000)]);
        for told in [&received, &spender] {
            wallet
                .keep_told_transaction(told, in_block_one(), DATED, NOW)
                .unwrap();
        }
        assert!(wallet.is_spent(&coin));

        assert!(wallet.remove_transaction(&spender.txid()).unwrap());

        assert!(!wallet.is_spent(&coin));
        assert_eq!(wallet.spends.get(&coin), None);
        wallet.return_to_stored_records().unwrap();
        assert!(!wallet.transactions().contains_key(&spender.txid()));
        assert!(wallet.transactions().contains_key(&received.txid()));
        assert!(!wallet.is_spent(&coin));
    }

    #[test]
    fn breaking_a_payment_that_is_not_there_is_not_taken_out() {
        let (chain, mut wallet, paid_txid) = payment_in_a_block();
        connect(&mut wallet, &chain, 1);
        let unknown = payment(&[], &[(foreign_script(), 1)]).txid();

        assert!(!wallet.remove_transaction(&unknown).unwrap());

        assert!(wallet.transactions().contains_key(&paid_txid));
    }

    /// Seen in the mempool first, it keeps the date it was seen.
    #[test]
    fn neutral_the_block_of_a_known_payment_does_not_change_its_date() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 25_000)]);
        wallet.transaction_added_to_mempool(&paid, NOW).unwrap();
        chain.mine(vec![paid.clone()]);

        connect(&mut wallet, &chain, 1);

        assert_eq!(date_of(&wallet, &paid.txid()), NOW);
    }

    /// Read back rather than followed: the same payment, the same date.
    #[test]
    fn inverse_a_payment_read_back_has_the_date_it_would_have_had() {
        let (chain, mut followed, paid_txid) = payment_in_a_block();
        connect(&mut followed, &chain, 1);
        let mut read_back = followed;
        read_back.transactions.clear();
        let date_followed = located_block(&chain, 1).1.header.time;

        let mut dates = OldBlockDates::from_height(&chain, 1);
        let block = located_block(&chain, 1);
        let facts = BlockFacts {
            date: dates.date_of(&chain, 1, &block.1),
            ..facts_of(&block)
        };
        read_back.blocks_read_again(&[facts], NOW).unwrap();

        assert_eq!(date_of(&read_back, &paid_txid), date_followed);
    }

    /// The dates that nodes check their wallets with, by the clock and by the time of the block, in seconds: the lower of the two, unless
    /// the payment before is later, and never more than five minutes ahead of the clock.
    #[test]
    fn derived_each_known_payment_has_its_known_date() {
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let known = [
            (1, 100, Some(120), 100),
            (1, 200, Some(220), 100),
            (2, 300, None, 300),
            (3, 420, Some(400), 400),
            (4, 500, Some(390), 400),
            (5, 50, Some(600), 300),
        ];
        for (number, received_at, block_time, date) in known {
            let paid = payment(&[], &[(script.clone(), 1_000 * number)]);
            let state = TransactionState::Inactive {
                is_abandoned: false,
            };
            let arrival = Arrival {
                received_at,
                block_date: block_time.map(|time_seconds| BlockDate::Joining { time_seconds }),
            };
            wallet.keep_transaction(&paid, state, arrival, &mut RecordBatch::new());
            assert_eq!(date_of(&wallet, &paid.txid()), date, "{number}");
        }
    }

    /// The payments of a wallet, in the order they came, never go back in time, even when a miner's
    /// clock does; and the wallet is as old as the first of them.
    #[test]
    fn derived_the_dates_go_forward_and_the_wallet_is_as_old_as_the_first() {
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let clocks = [NOW - 9_000, NOW - 9_600, NOW - 8_000];
        let mut dates = Vec::new();
        for (time_seconds, height) in clocks.into_iter().zip(1..) {
            let paid = payment(&[], &[(script.clone(), 1_000 * i64::from(height))]);
            let facts = BlockFacts {
                block_hash: BlockHash::from_hash(Hash256::from_bytes([height; 32])),
                height: i32::from(height),
                previous_hash: BlockHash::from_hash(Hash256::from_bytes([height - 1; 32])),
                date: BlockDate::Joining { time_seconds },
                transactions: std::slice::from_ref(&paid),
            };
            wallet.block_connected(&facts, NOW).unwrap();
            dates.push(date_of(&wallet, &paid.txid()));
        }

        assert_eq!(dates, [NOW - 9_000, NOW - 9_000, NOW - 8_000]);
        assert_eq!(wallet.birth_time(), Some(u64::from(NOW - 9_000)));
    }

    #[test]
    fn passing_a_mempool_payment_is_confirmed_by_its_block() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 30_000)]);
        let paid_txid = paid.txid();
        wallet.transaction_added_to_mempool(&paid, NOW).unwrap();
        assert_eq!(
            wallet.transactions()[&paid_txid].state,
            TransactionState::InMempool
        );
        let mined = chain.mine(vec![paid]);

        connect(&mut wallet, &chain, 1);

        assert_eq!(
            wallet.transactions()[&paid_txid].state,
            TransactionState::Confirmed {
                block_hash: mined.block_hash,
                block_height: 1,
                position_in_block: 1,
            }
        );
    }

    /// A block the wallet mined is replaced: its coinbase is an orphan, and the coinbases of the
    /// blocks that follow, whose input names the same null coin, are no conflict of it.
    #[test]
    fn breaking_the_coinbase_of_a_replaced_block_is_an_orphan_no_other_coinbase_conflicts() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let mined = chain.mine_coinbase_to(&script, 50);
        let block = chain.read_block(&mined).unwrap();
        let coinbase_txid = block.transactions[0].txid();
        connect(&mut wallet, &chain, 1);
        disconnect(&mut wallet, &chain, 1);
        let orphan = TransactionState::Inactive { is_abandoned: true };
        assert_eq!(wallet.transactions()[&coinbase_txid].state, orphan);
        chain.disconnect_tip();

        for height in 1..=3 {
            chain.mine(Vec::new());
            connect(&mut wallet, &chain, height);
        }

        assert_eq!(wallet.transactions()[&coinbase_txid].state, orphan);
    }

    /// What the owner paid with the coins of a block that left the chain can enter no block any more: it is abandoned with
    /// them, wherever it waits, and the other coins it spent are free again.
    #[test]
    fn derived_a_payment_made_with_the_coins_of_an_orphan_is_abandoned_with_them() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        chain.mine_coinbase_to(&script, 50);
        let block = chain.read_block(&chain.active_at(1).unwrap()).unwrap();
        connect(&mut wallet, &chain, 1);
        let coin = OutPoint {
            txid: block.transactions[0].txid(),
            output_index: 0,
        };
        let first = payment(&[coin], &[(script.clone(), 40)]);
        let second_coin = OutPoint {
            txid: first.txid(),
            output_index: 0,
        };
        let second = payment(&[second_coin], &[(foreign_script(), 30)]);
        for waiting in [&first, &second] {
            wallet.transaction_added_to_mempool(waiting, NOW).unwrap();
        }

        disconnect(&mut wallet, &chain, 1);

        let orphan = TransactionState::Inactive { is_abandoned: true };
        for left in [coin.txid, first.txid(), second.txid()] {
            assert_eq!(wallet.transactions()[&left].state, orphan);
        }
    }

    /// Coins mined over many blocks: none is a conflict of another, and each stays confirmed
    /// whatever the blocks that come, or go.
    #[test]
    fn neutral_the_coins_mined_stay_confirmed_when_other_coinbases_come_and_go() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        for height in 1..=4 {
            chain.mine_coinbase_to(&script, 50);
            connect(&mut wallet, &chain, height);
        }
        chain.mine(Vec::new());
        connect(&mut wallet, &chain, 5);

        disconnect(&mut wallet, &chain, 5);

        assert_eq!(wallet.transactions().len(), 4);
        for wallet_transaction in wallet.transactions().values() {
            assert!(wallet_transaction.state.is_confirmed());
        }
        assert!(wallet.spends.is_empty());
    }

    #[test]
    fn breaking_a_transaction_neither_to_nor_from_the_wallet_is_not_kept() {
        let mut wallet = test_wallet();
        let foreign = payment(&[], &[(foreign_script(), 30_000)]);

        let is_kept = wallet
            .sync_transaction(&foreign, TransactionState::InMempool, NOW)
            .unwrap();

        assert!(!is_kept);
        assert!(wallet.transactions().is_empty());
    }

    #[test]
    fn neutral_a_block_without_a_wallet_transaction_only_moves_the_last_block() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let mined = chain.mine(vec![payment(&[], &[(foreign_script(), 4_000)])]);

        connect(&mut wallet, &chain, 1);

        assert!(wallet.transactions().is_empty());
        assert_eq!(
            wallet.last_block(),
            Some(LastBlock {
                block_hash: mined.block_hash,
                height: 1
            })
        );
    }

    #[test]
    fn inverse_a_disconnected_block_makes_its_payment_inactive_and_steps_back() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 30_000)]);
        let paid_txid = paid.txid();
        let mined = chain.mine(vec![paid]);
        connect(&mut wallet, &chain, 1);

        disconnect(&mut wallet, &chain, 1);

        assert_eq!(
            wallet.transactions()[&paid_txid].state,
            TransactionState::Inactive {
                is_abandoned: false
            }
        );
        assert_eq!(
            wallet.last_block(),
            Some(LastBlock {
                block_hash: mined.previous_hash,
                height: 0
            })
        );
    }

    #[test]
    fn derived_a_confirmed_double_spend_conflicts_the_wallets_spend_until_its_block_leaves() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let funding = payment(&[], &[(script, 50_000)]);
        let coin = OutPoint {
            txid: funding.txid(),
            output_index: 0,
        };
        chain.mine(vec![funding]);
        connect(&mut wallet, &chain, 1);
        let own_spend = payment(&[coin], &[(foreign_script(), 49_000)]);
        let own_spend_txid = own_spend.txid();
        wallet
            .transaction_added_to_mempool(&own_spend, NOW)
            .unwrap();
        let double_spend = payment(&[coin], &[(foreign_script(), 48_000)]);
        let conflicting_block = chain.mine(vec![double_spend]);

        connect(&mut wallet, &chain, 2);

        assert_eq!(
            wallet.transactions()[&own_spend_txid].state,
            TransactionState::BlockConflicted {
                block_hash: conflicting_block.block_hash,
                block_height: 2,
            }
        );
        disconnect(&mut wallet, &chain, 2);
        assert_eq!(
            wallet.transactions()[&own_spend_txid].state,
            TransactionState::Inactive {
                is_abandoned: false
            }
        );
    }

    /// Two coins spent by one payment, each spent again by another in a block of its own: as long as the first of those
    /// blocks stands, the payment cannot be made.
    #[test]
    fn derived_of_two_conflicts_the_deepest_is_the_one_that_counts() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let funding = payment(&[], &[(script.clone(), 50_000), (script, 50_000)]);
        let coins = [0, 1].map(|output_index| OutPoint {
            txid: funding.txid(),
            output_index,
        });
        chain.mine(vec![funding]);
        connect(&mut wallet, &chain, 1);
        let own_spend = payment(&coins, &[(foreign_script(), 99_000)]);
        let own_spend_txid = own_spend.txid();
        wallet
            .transaction_added_to_mempool(&own_spend, NOW)
            .unwrap();
        let first_block = chain.mine(vec![payment(&coins[..1], &[(foreign_script(), 48_000)])]);
        chain.mine(vec![payment(&coins[1..], &[(foreign_script(), 47_000)])]);
        let deepest = TransactionState::BlockConflicted {
            block_hash: first_block.block_hash,
            block_height: 2,
        };

        connect(&mut wallet, &chain, 2);
        connect(&mut wallet, &chain, 3);
        assert_eq!(wallet.transactions()[&own_spend_txid].state, deepest);

        disconnect(&mut wallet, &chain, 3);
        assert_eq!(wallet.transactions()[&own_spend_txid].state, deepest);
    }

    #[test]
    fn derived_a_payment_leaving_the_mempool_becomes_inactive() {
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 30_000)]);
        let paid_txid = paid.txid();
        wallet.transaction_added_to_mempool(&paid, NOW).unwrap();

        wallet.transaction_removed_from_mempool(&paid_txid).unwrap();

        assert_eq!(
            wallet.transactions()[&paid_txid].state,
            TransactionState::Inactive {
                is_abandoned: false
            }
        );
    }
}
