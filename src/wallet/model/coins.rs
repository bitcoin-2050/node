//! The wallet's coins and balances. The node walks the wallet's own outputs: here, the outputs of
//! the wallet's transactions that are the wallet's.

use std::collections::BTreeSet;
use std::fmt;

use bitcoin2050_primitives::{OutPoint, Transaction, TransactionOutput, Txid};
use bitcoin2050_validation::verify::COINBASE_MATURITY_BLOCKS;

use super::transaction::{TransactionState, WalletTransaction};
use super::{Wallet, WalletError, WalletFlags};
use crate::rpc::amount::MAX_MONEY_SATS;
use crate::wallet::storage::RecordBatch;
use crate::wallet::storage::records::{locked_output_key, locked_output_value};

/// Blocks before a coinbase output can be spent, signed as the wallet's depths: the `validation`
/// crate's one definition, 100, fits an `i32`.
const COINBASE_MATURITY_DEPTH: i32 = COINBASE_MATURITY_BLOCKS.cast_signed();

/// The deepest confirmation count a coin filter accepts by default.
pub const DEFAULT_MAX_DEPTH: i32 = 9_999_999;

/// The wallet's balance (`Balance`, its descriptor-wallet half).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Balance {
    /// Spendable now: confirmed, or unconfirmed from the wallet itself.
    pub trusted_sats: i64,
    /// Unconfirmed from others, in the mempool.
    pub untrusted_pending_sats: i64,
    /// Coinbase outputs not yet mature.
    pub immature_sats: i64,
    /// Less the coins spent by the wallet's transactions that are in no block and not in the
    /// mempool, counted in the buckets above when asked (zero or negative).
    pub nonmempool_sats: i64,
}

impl Balance {
    /// Every coin counted, whichever its bucket.
    #[must_use]
    pub fn counted_sats(&self) -> i64 {
        self.trusted_sats
            .saturating_add(self.untrusted_pending_sats)
            .saturating_add(self.immature_sats)
    }
}

/// How an output of the wallet is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendType {
    /// By no wallet transaction that counts.
    Unspent,
    /// By a confirmed wallet transaction.
    Confirmed,
    /// By a wallet transaction in the mempool.
    Mempool,
    /// Only by wallet transactions in no block and not in the mempool, neither abandoned nor
    /// conflicted.
    NonMempool,
}

/// Whether coins spent outside the mempool still count in the balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonMempoolSpends {
    /// Counted as spent (`getbalance`).
    Excluded,
    /// Counted in their bucket and in `nonmempool_sats` (`getbalances`).
    Included,
}

/// The version of a TRUC transaction.
pub const TRUC_VERSION: i32 = 3;
/// The heaviest of them (BIP431).
pub const TRUC_MAX_WEIGHT: i64 = 40_000;
/// The heaviest that spends an unconfirmed one.
pub const TRUC_CHILD_MAX_WEIGHT: i64 = 4_000;

/// Whether coin selection keeps unconfirmed TRUC coins apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrucCheck {
    /// Not checked (`listunspent`).
    Unchecked,
    /// The spend is not TRUC: unconfirmed TRUC coins are skipped.
    NonTrucSpend,
    /// The spend is TRUC: of the unconfirmed coins, only TRUC ones are kept.
    TrucSpend,
}

/// Which coins [`Wallet::available_coins`] lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinFilter {
    /// Fewest confirmations.
    pub min_depth: i32,
    /// Most confirmations.
    pub max_depth: i32,
    /// Whether unconfirmed coins from others, and replaced or replacing ones, count.
    pub unsafe_coins: UnsafeCoins,
    /// Whether immature coinbase outputs count (`include_immature_coinbase`).
    pub immature_coinbase: ImmatureCoinbase,
    /// Whether locked coins count.
    pub locked_coins: LockedCoins,
    /// Smallest amount of one coin.
    pub min_amount_sats: i64,
    /// Largest amount of one coin.
    pub max_amount_sats: i64,
    /// Stop after this many coins (`max_count`, 0 for no limit).
    pub max_count: usize,
    /// Stop once the coins listed add up to this (`MAX_MONEY` for no limit).
    pub min_sum_sats: i64,
    /// Whether unconfirmed TRUC coins are kept apart.
    pub truc: TrucCheck,
    /// Whether the coins of an address already spent from count.
    pub reused_addresses: ReusedAddresses,
}

/// Whether unsafe coins are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsafeCoins {
    /// Only safe coins.
    Excluded,
    /// Safe and unsafe coins.
    Included,
}

/// Whether immature coinbase outputs are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImmatureCoinbase {
    /// Not listed.
    Excluded,
    /// Listed.
    Included,
}

/// Whether the coins of an address the wallet spent from already count, in a wallet that avoids
/// reuse; everywhere else, they always do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReusedAddresses {
    /// They do not: spending them would tie their owner's payments together.
    Excluded,
    Included,
}

/// Whether locked coins are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockedCoins {
    /// Skipped, as coin selection and `listunspent` skip them.
    Skipped,
    Listed,
}

impl Default for CoinFilter {
    /// The defaults: from 0 to `DEFAULT_MAX_DEPTH` confirmations, safe coins only, no immature
    /// coinbase, locked coins skipped, at least one satoshi, no count or sum limit, a version 2
    /// spend (unconfirmed TRUC coins skipped).
    fn default() -> CoinFilter {
        CoinFilter {
            min_depth: 0,
            max_depth: DEFAULT_MAX_DEPTH,
            unsafe_coins: UnsafeCoins::Excluded,
            immature_coinbase: ImmatureCoinbase::Excluded,
            locked_coins: LockedCoins::Skipped,
            min_amount_sats: 1,
            max_amount_sats: MAX_MONEY_SATS,
            max_count: 0,
            min_sum_sats: MAX_MONEY_SATS,
            truc: TrucCheck::NonTrucSpend,
            reused_addresses: ReusedAddresses::Included,
        }
    }
}

/// One coin of the wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletCoin {
    /// Where it is.
    pub outpoint: OutPoint,
    pub output: TransactionOutput,
    /// Its confirmations, 0 in the mempool.
    pub depth: i32,
    /// Whether it is safe to spend (`safe`).
    pub is_safe: bool,
    /// Its transaction's time.
    pub time: i64,
    /// Whether its transaction spends the wallet's coins.
    pub is_from_me: bool,
}

/// Why a coin could not be locked or unlocked.
#[derive(Debug)]
pub enum LockError {
    /// The wallet's store refused.
    Store(WalletError),
}

impl fmt::Display for LockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LockError::Store(error) => {
                write!(formatter, "{error}")
            }
        }
    }
}

impl std::error::Error for LockError {}

/// Whether a lock is written to the wallet's file (`persistent` of `lockunspent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockPersistence {
    /// Kept in memory only, until the wallet unloads.
    InMemory,
    /// Written, kept across restarts.
    Written,
}

impl Wallet {
    /// The height of the wallet's last block, -1 before any.
    #[must_use]
    pub fn last_block_height(&self) -> i32 {
        self.last_block.map_or(-1, |last_block| last_block.height)
    }

    /// Confirmations of `wallet_transaction`: positive in a block, negative when a block conflicts
    /// with it, 0 otherwise.
    #[must_use]
    pub fn depth_of(&self, wallet_transaction: &WalletTransaction) -> i32 {
        let last_height = self.last_block_height();
        match wallet_transaction.state {
            TransactionState::Confirmed { block_height, .. } => {
                last_height.saturating_sub(block_height).saturating_add(1)
            }
            TransactionState::BlockConflicted { block_height, .. } => {
                let conflict_depth = last_height.saturating_sub(block_height).saturating_add(1);
                conflict_depth.saturating_neg()
            }
            TransactionState::InMempool | TransactionState::Inactive { .. } => 0,
        }
    }

    /// Blocks before a coinbase can be spent, 0 for another transaction.
    #[must_use]
    pub fn blocks_to_maturity(&self, wallet_transaction: &WalletTransaction) -> i32 {
        if !wallet_transaction.is_coinbase() {
            return 0;
        }
        let depth = self.depth_of(wallet_transaction);
        let mature_depth = COINBASE_MATURITY_DEPTH.saturating_add(1);
        mature_depth.saturating_sub(depth).max(0)
    }

    /// Whether `wallet_transaction` is a coinbase that cannot be spent yet.
    #[must_use]
    pub fn is_immature_coinbase(&self, wallet_transaction: &WalletTransaction) -> bool {
        self.blocks_to_maturity(wallet_transaction) > 0
    }

    /// Whether a wallet transaction neither abandoned nor conflicted, with a block or with the mempool, spends
    /// `outpoint`.
    #[must_use]
    pub fn is_spent(&self, outpoint: &OutPoint) -> bool {
        let Some(spenders) = self.spends.get(outpoint) else {
            return false;
        };
        spenders.iter().any(|spender_txid| {
            self.transactions
                .get(spender_txid)
                .is_some_and(|spender| match spender.state {
                    TransactionState::Confirmed { .. } | TransactionState::InMempool => true,
                    TransactionState::Inactive { is_abandoned } => {
                        !is_abandoned && !self.is_kept_out_of_mempool(spender_txid)
                    }
                    TransactionState::BlockConflicted { .. } => false,
                })
        })
    }

    /// Whether a transaction of the wallet spends an output of `wallet_transaction`: one abandoned spends nothing.
    #[must_use]
    pub fn has_spend_of(&self, wallet_transaction: &WalletTransaction) -> bool {
        (0..wallet_transaction.transaction.outputs.len()).any(|index| {
            let outpoint = OutPoint {
                txid: wallet_transaction.txid,
                output_index: u32::try_from(index).unwrap_or(u32::MAX),
            };
            self.is_spent(&outpoint)
        })
    }

    /// How the wallet's transactions spend `outpoint`: a confirmed spender wins, then one in the
    /// mempool, then one neither abandoned nor conflicted.
    #[must_use]
    pub fn spend_type_of(&self, outpoint: &OutPoint) -> SpendType {
        let mut spend_type = SpendType::Unspent;
        let Some(spenders) = self.spends.get(outpoint) else {
            return spend_type;
        };
        for spender_txid in spenders {
            let Some(spender) = self.transactions.get(spender_txid) else {
                continue;
            };
            match spender.state {
                TransactionState::Confirmed { .. } => return SpendType::Confirmed,
                TransactionState::InMempool => spend_type = SpendType::Mempool,
                TransactionState::Inactive {
                    is_abandoned: false,
                } => {
                    if spend_type == SpendType::Unspent
                        && !self.is_kept_out_of_mempool(spender_txid)
                    {
                        spend_type = SpendType::NonMempool;
                    }
                }
                TransactionState::Inactive { is_abandoned: true }
                | TransactionState::BlockConflicted { .. } => {}
            }
        }
        spend_type
    }

    /// Records that `transaction`, `txid`, spends the coins of its inputs, and unlocks them in
    /// memory. "Coinbases don't spend anything!".
    pub(super) fn note_spends_of(&mut self, transaction: &Transaction, txid: Txid) {
        if transaction.is_coinbase() {
            return;
        }
        for input in &transaction.inputs {
            self.spends
                .entry(input.previous_output)
                .or_default()
                .insert(txid);
            self.locked_coins.remove(&input.previous_output);
        }
    }

    /// Has `batch` erase the locks that the file still has of the coins of `transaction`, which spends them no more: spending them unlocked them in
    /// memory alone, and the next load would lock them again.
    pub(super) fn erase_locks_undone_by(&self, transaction: &Transaction, batch: &mut RecordBatch) {
        for input in &transaction.inputs {
            let lock_key = locked_output_key(&input.previous_output);
            let is_locked = self.locked_coins.contains_key(&input.previous_output);
            if !is_locked && self.records().contains_key(&lock_key) {
                batch.erase(lock_key);
            }
        }
    }

    /// Records the scripts of the wallet that `transaction`, `txid`, spends from, and those it pays
    /// that another transaction spends already: the two may come in either order.
    pub(super) fn note_scripts_spent_from(&mut self, transaction: &Transaction, txid: Txid) {
        if !self.flags.has(WalletFlags::AVOID_REUSE) {
            return;
        }
        let mut spent_from = Vec::new();
        for input in &transaction.inputs {
            if let Some(output) = self.own_output_at(&input.previous_output) {
                spent_from.push(output.script_pubkey.to_vec());
            }
        }
        for (index, output) in transaction.outputs.iter().enumerate() {
            let outpoint = OutPoint {
                txid,
                output_index: u32::try_from(index).unwrap_or(u32::MAX),
            };
            if self.spends.contains_key(&outpoint) && self.is_mine(&output.script_pubkey) {
                spent_from.push(output.script_pubkey.to_vec());
            }
        }
        self.spent_from_scripts.extend(spent_from);
    }

    /// Whether the wallet avoids reuse and spent from `script` already.
    #[must_use]
    pub fn is_reused(&self, script: &[u8]) -> bool {
        self.spent_from_scripts.contains(script)
    }

    /// The wallet's output spent by `outpoint`, if the wallet knows it.
    #[must_use]
    pub fn own_output_at(&self, outpoint: &OutPoint) -> Option<&TransactionOutput> {
        let parent = self.transactions.get(&outpoint.txid)?;
        let index = usize::try_from(outpoint.output_index).ok()?;
        let output = parent.transaction.outputs.get(index)?;
        self.is_mine(&output.script_pubkey).then_some(output)
    }

    /// What `transaction` takes from the wallet: the sum of the wallet's outputs it spends.
    #[must_use]
    pub fn debit_of(&self, transaction: &Transaction) -> i64 {
        let mut debit_sats: i64 = 0;
        for input in &transaction.inputs {
            if let Some(output) = self.own_output_at(&input.previous_output) {
                debit_sats = debit_sats.saturating_add(output.value.0);
            }
        }
        debit_sats
    }

    /// What `transaction` pays the wallet: the sum of its outputs that are the wallet's.
    #[must_use]
    pub fn credit_of(&self, transaction: &Transaction) -> i64 {
        let mut credit_sats: i64 = 0;
        for output in &transaction.outputs {
            if self.is_mine(&output.script_pubkey) {
                credit_sats = credit_sats.saturating_add(output.value.0);
            }
        }
        credit_sats
    }

    /// Whether `wallet_transaction` can be counted on.
    #[must_use]
    pub fn is_trusted(
        &self,
        wallet_transaction: &WalletTransaction,
        trusted_parents: &mut BTreeSet<Txid>,
    ) -> bool {
        if trusted_parents.contains(&wallet_transaction.txid) {
            return true;
        }
        match wallet_transaction.state {
            TransactionState::Confirmed { .. } => return true,
            TransactionState::BlockConflicted { .. } => return false,
            TransactionState::InMempool | TransactionState::Inactive { .. } => {}
        }
        let spends_own_coins = self.debit_of(&wallet_transaction.transaction) > 0;
        if !self.options.spends_zero_conf_change || !spends_own_coins {
            return false;
        }
        if wallet_transaction.state != TransactionState::InMempool {
            return false;
        }
        self.has_only_trusted_parents(wallet_transaction, trusted_parents)
    }

    /// Whether every input of `wallet_transaction` spends a trusted output of the wallet.
    fn has_only_trusted_parents(
        &self,
        wallet_transaction: &WalletTransaction,
        trusted_parents: &mut BTreeSet<Txid>,
    ) -> bool {
        for input in &wallet_transaction.transaction.inputs {
            let parent_txid = input.previous_output.txid;
            let Some(parent) = self.transactions.get(&parent_txid) else {
                return false;
            };
            if self.own_output_at(&input.previous_output).is_none() {
                return false;
            }
            if trusted_parents.contains(&parent_txid) {
                continue;
            }
            if !self.is_trusted(parent, trusted_parents) {
                return false;
            }
            trusted_parents.insert(parent_txid);
        }
        true
    }

    /// The wallet's balance, counting trusted coins of at least `min_depth` confirmations, each
    /// unspent output of the wallet in one bucket.
    #[must_use]
    pub fn balance(
        &self,
        min_depth: i32,
        nonmempool: NonMempoolSpends,
        reused_addresses: ReusedAddresses,
    ) -> Balance {
        let mut balance = Balance::default();
        let mut trusted_parents = BTreeSet::new();
        for wallet_transaction in self.transactions.values() {
            let is_trusted = self.is_trusted(wallet_transaction, &mut trusted_parents);
            for (index, output) in wallet_transaction.transaction.outputs.iter().enumerate() {
                let is_left_out = reused_addresses == ReusedAddresses::Excluded
                    && self.is_reused(&output.script_pubkey);
                if is_left_out || !self.is_mine(&output.script_pubkey) {
                    continue;
                }
                let outpoint = OutPoint {
                    txid: wallet_transaction.txid,
                    output_index: u32::try_from(index).unwrap_or(u32::MAX),
                };
                let is_spent_outside_mempool = match self.spend_type_of(&outpoint) {
                    SpendType::Confirmed | SpendType::Mempool => continue,
                    SpendType::NonMempool if nonmempool == NonMempoolSpends::Excluded => continue,
                    SpendType::NonMempool => true,
                    SpendType::Unspent => false,
                };
                let amount_sats = output.value.0;
                let Some(bucket) =
                    self.bucket_of(&mut balance, wallet_transaction, is_trusted, min_depth)
                else {
                    continue;
                };
                *bucket = bucket.saturating_add(amount_sats);
                if is_spent_outside_mempool {
                    balance.nonmempool_sats = balance.nonmempool_sats.saturating_sub(amount_sats);
                }
            }
        }
        balance
    }

    /// The bucket an unspent output of `wallet_transaction` counts in.
    fn bucket_of<'balance>(
        &self,
        balance: &'balance mut Balance,
        wallet_transaction: &WalletTransaction,
        is_trusted: bool,
        min_depth: i32,
    ) -> Option<&'balance mut i64> {
        if self.is_immature_coinbase(wallet_transaction) && wallet_transaction.state.is_confirmed()
        {
            return Some(&mut balance.immature_sats);
        }
        if is_trusted && self.depth_of(wallet_transaction) >= min_depth {
            return Some(&mut balance.trusted_sats);
        }
        if !is_trusted && wallet_transaction.state == TransactionState::InMempool {
            return Some(&mut balance.untrusted_pending_sats);
        }
        None
    }

    /// Whether `wallet_transaction` is safe to spend from: trusted, and, unconfirmed, neither a
    /// replacement nor replaced.
    fn is_safe(
        &self,
        wallet_transaction: &WalletTransaction,
        trusted_parents: &mut BTreeSet<Txid>,
    ) -> bool {
        let is_trusted = self.is_trusted(wallet_transaction, trusted_parents);
        let is_unconfirmed = self.depth_of(wallet_transaction) == 0;
        let is_part_of_a_replacement = wallet_transaction.replaces_txid.is_some()
            || wallet_transaction.replaced_by_txid.is_some();
        is_trusted && !(is_unconfirmed && is_part_of_a_replacement)
    }

    /// Whether the transaction's coins pass the filter as a whole.
    fn transaction_passes(
        &self,
        wallet_transaction: &WalletTransaction,
        filter: &CoinFilter,
        is_safe: bool,
    ) -> bool {
        let depth = self.depth_of(wallet_transaction);
        if depth < 0 {
            return false;
        }
        let is_immature = self.is_immature_coinbase(wallet_transaction);
        if is_immature && filter.immature_coinbase == ImmatureCoinbase::Excluded {
            return false;
        }
        if depth == 0 && wallet_transaction.state != TransactionState::InMempool {
            return false;
        }
        let is_truc = wallet_transaction.transaction.version == TRUC_VERSION;
        let is_of_wrong_version = match filter.truc {
            TrucCheck::Unchecked => false,
            TrucCheck::NonTrucSpend => is_truc,
            TrucCheck::TrucSpend => !is_truc,
        };
        if depth == 0 && is_of_wrong_version {
            return false;
        }
        if !is_safe && filter.unsafe_coins == UnsafeCoins::Excluded {
            return false;
        }
        depth >= filter.min_depth && depth <= filter.max_depth
    }

    /// Whether the output at `outpoint` passes the filter: its amount, not locked unless allowed,
    /// unspent, the wallet's.
    fn output_passes(
        &self,
        outpoint: &OutPoint,
        output: &TransactionOutput,
        filter: &CoinFilter,
    ) -> bool {
        let amount_sats = output.value.0;
        if amount_sats < filter.min_amount_sats || amount_sats > filter.max_amount_sats {
            return false;
        }
        let is_locked = self.locked_coins.contains_key(outpoint);
        if is_locked && filter.locked_coins == LockedCoins::Skipped {
            return false;
        }
        let is_left_out = filter.reused_addresses == ReusedAddresses::Excluded
            && self.is_reused(&output.script_pubkey);
        if is_left_out {
            return false;
        }
        !self.is_spent(outpoint) && self.is_mine(&output.script_pubkey)
    }

    /// The wallet's coins that pass `filter`, in the order of the wallet's transactions.
    #[must_use]
    pub fn available_coins(&self, filter: &CoinFilter) -> Vec<WalletCoin> {
        let mut coins = Vec::new();
        let mut total_sats: i64 = 0;
        let mut trusted_parents = BTreeSet::new();
        for wallet_transaction in self.transactions.values() {
            let is_safe = self.is_safe(wallet_transaction, &mut trusted_parents);
            if !self.transaction_passes(wallet_transaction, filter, is_safe) {
                continue;
            }
            let depth = self.depth_of(wallet_transaction);
            let is_from_me = self.debit_of(&wallet_transaction.transaction) > 0;
            for (index, output) in wallet_transaction.transaction.outputs.iter().enumerate() {
                let outpoint = OutPoint {
                    txid: wallet_transaction.txid,
                    output_index: u32::try_from(index).unwrap_or(u32::MAX),
                };
                if !self.output_passes(&outpoint, output, filter) {
                    continue;
                }
                total_sats = total_sats.saturating_add(output.value.0);
                coins.push(WalletCoin {
                    outpoint,
                    output: output.clone(),
                    depth,
                    is_safe,
                    time: i64::from(wallet_transaction.transaction_time()),
                    is_from_me,
                });
                let is_sum_reached =
                    filter.min_sum_sats != MAX_MONEY_SATS && total_sats >= filter.min_sum_sats;
                let is_count_reached = filter.max_count > 0 && coins.len() >= filter.max_count;
                if is_sum_reached || is_count_reached {
                    return coins;
                }
            }
        }
        coins
    }

    /// Locks `outpoint` against coin selection, written when asked.
    ///
    /// # Errors
    ///
    /// [`LockError::Store`].
    pub fn lock_coin(
        &mut self,
        outpoint: OutPoint,
        persistence: LockPersistence,
    ) -> Result<(), LockError> {
        self.lock_coins(&[outpoint], persistence)
    }

    /// Locks `outpoints`, all of them or none: they are written together, when asked. Written one by one,
    /// each would wait for the disk.
    ///
    /// # Errors
    ///
    /// [`LockError::Store`].
    pub fn lock_coins(
        &mut self,
        outpoints: &[OutPoint],
        persistence: LockPersistence,
    ) -> Result<(), LockError> {
        let is_written = persistence == LockPersistence::Written;
        let mut batch = RecordBatch::new();
        if is_written {
            for outpoint in outpoints {
                batch.put(locked_output_key(outpoint), locked_output_value());
            }
        }
        self.write(&batch).map_err(LockError::Store)?;
        for outpoint in outpoints {
            self.locked_coins.insert(*outpoint, is_written);
        }
        Ok(())
    }

    /// Unlocks `outpoint`; whether it was locked.
    ///
    /// # Errors
    ///
    /// [`LockError::Store`].
    pub fn unlock_coin(&mut self, outpoint: &OutPoint) -> Result<bool, LockError> {
        let was_locked = self.locked_coins.contains_key(outpoint);
        self.unlock_coins(&[*outpoint])?;
        Ok(was_locked)
    }

    /// Unlocks `outpoints`, all of them or none: the locks that were written are erased together.
    ///
    /// # Errors
    ///
    /// [`LockError::Store`].
    pub fn unlock_coins(&mut self, outpoints: &[OutPoint]) -> Result<(), LockError> {
        let mut batch = RecordBatch::new();
        for outpoint in outpoints {
            if self.locked_coins.get(outpoint) == Some(&true) {
                batch.erase(locked_output_key(outpoint));
            }
        }
        self.write(&batch).map_err(LockError::Store)?;
        for outpoint in outpoints {
            self.locked_coins.remove(outpoint);
        }
        Ok(())
    }

    /// Unlocks every coin.
    ///
    /// # Errors
    ///
    /// [`LockError::Store`].
    pub fn unlock_all_coins(&mut self) -> Result<(), LockError> {
        let locked: Vec<OutPoint> = self.locked_coins.keys().copied().collect();
        self.unlock_coins(&locked)
    }
}

impl WalletTransaction {
    /// Its time: the smart time, else the time received.
    #[must_use]
    pub fn transaction_time(&self) -> u32 {
        if self.time_smart != 0 {
            return self.time_smart;
        }
        self.time_received
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::model::catch_up::WalletChain;
    use crate::wallet::model::test_support::{
        TestChain, foreign_script, loaded_again, payment, receiving_script, test_wallet,
        wallet_with_counted_writes,
    };

    const NOW: u32 = 1_800_000_100;

    fn outpoint(transaction: &Transaction, output_index: u32) -> OutPoint {
        OutPoint {
            txid: transaction.txid(),
            output_index,
        }
    }

    /// A wallet paid `amount_sats` in block 1, caught up.
    fn funded_wallet(amount_sats: i64) -> (Wallet, TestChain, Transaction) {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let funding = payment(&[], &[(script, amount_sats)]);
        chain.mine(vec![funding.clone()]);
        wallet.catch_up(&chain, NOW).unwrap();
        (wallet, chain, funding)
    }

    #[test]
    fn passing_a_confirmed_payment_is_trusted_balance_and_an_available_coin() {
        let (wallet, _chain, funding) = funded_wallet(70_000);

        let balance = wallet.balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included);
        let coins = wallet.available_coins(&CoinFilter::default());

        assert_eq!(
            balance,
            Balance {
                trusted_sats: 70_000,
                untrusted_pending_sats: 0,
                immature_sats: 0,
                nonmempool_sats: 0
            }
        );
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].outpoint, outpoint(&funding, 0));
        assert_eq!(coins[0].depth, 1);
        assert!(coins[0].is_safe);
    }

    #[test]
    fn passing_an_unconfirmed_payment_from_others_is_pending_and_unsafe() {
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let incoming = payment(&[], &[(script, 9_000)]);
        wallet.transaction_added_to_mempool(&incoming, NOW).unwrap();

        let balance = wallet.balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included);
        let safe_coins = wallet.available_coins(&CoinFilter::default());
        let all_coins = wallet.available_coins(&CoinFilter {
            unsafe_coins: UnsafeCoins::Included,
            ..CoinFilter::default()
        });

        assert_eq!(balance.trusted_sats, 0);
        assert_eq!(balance.untrusted_pending_sats, 9_000);
        assert_eq!(safe_coins, Vec::<WalletCoin>::new());
        assert_eq!(all_coins.len(), 1);
        assert!(!all_coins[0].is_safe);
    }

    #[test]
    fn breaking_a_coin_spent_by_the_wallet_is_neither_balance_nor_available() {
        let (mut wallet, _chain, funding) = funded_wallet(70_000);
        let spend = payment(&[outpoint(&funding, 0)], &[(foreign_script(), 69_000)]);
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();

        assert!(wallet.is_spent(&outpoint(&funding, 0)));
        assert_eq!(
            wallet
                .balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included)
                .trusted_sats,
            0
        );
        assert_eq!(
            wallet.available_coins(&CoinFilter::default()),
            Vec::<WalletCoin>::new()
        );
    }

    /// A block took the coin of a payment of the wallet: its confirmations go down below zero as the blocks come, and never look like those of
    /// a payment that was made.
    #[test]
    fn breaking_a_payment_that_a_block_made_impossible_counts_below_zero() {
        let (mut wallet, mut chain, funding) = funded_wallet(70_000);
        let coin = outpoint(&funding, 0);
        let spend = payment(&[coin], &[(foreign_script(), 69_000)]);
        let rival = payment(&[coin], &[(foreign_script(), 68_000)]);
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();
        let depth_in = |held: &Wallet, transaction: &Transaction| {
            held.depth_of(&held.transactions[&transaction.txid()])
        };
        assert_eq!(depth_in(&wallet, &spend), 0);

        chain.mine(vec![rival.clone()]);
        wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(depth_in(&wallet, &spend), -1);
        assert_eq!(depth_in(&wallet, &rival), 1);
        chain.mine(Vec::new());
        wallet.catch_up(&chain, NOW).unwrap();
        assert_eq!(depth_in(&wallet, &spend), -2);
    }

    #[test]
    fn neutral_a_locked_coin_stays_in_the_balance_but_leaves_the_available_coins() {
        let (mut wallet, _chain, funding) = funded_wallet(70_000);

        wallet
            .lock_coin(outpoint(&funding, 0), LockPersistence::InMemory)
            .unwrap();

        assert_eq!(
            wallet
                .balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included)
                .trusted_sats,
            70_000
        );
        assert_eq!(
            wallet.available_coins(&CoinFilter::default()),
            Vec::<WalletCoin>::new()
        );
        let listed = wallet.available_coins(&CoinFilter {
            locked_coins: LockedCoins::Listed,
            ..CoinFilter::default()
        });
        assert_eq!(listed.len(), 1);
    }

    /// A wallet, one of its scripts, a payment to it, and the payment that spends it.
    fn spent_address(avoids_reuse: bool) -> (Wallet, Vec<u8>, [Transaction; 2]) {
        let mut wallet = test_wallet();
        if avoids_reuse {
            wallet.flags.0 |= WalletFlags::AVOID_REUSE;
        }
        let script = receiving_script(&mut wallet);
        let first = payment(&[], &[(script.clone(), 70_000)]);
        let spend = payment(&[outpoint(&first, 0)], &[(foreign_script(), 69_000)]);
        (wallet, script, [first, spend])
    }

    /// Paid again at an address it spent from, a wallet that avoids reuse sets the coin apart; any
    /// other wallet does not.
    #[test]
    fn passing_a_coin_at_an_address_already_spent_from_is_set_apart() {
        for avoids_reuse in [true, false] {
            let (mut wallet, script, [first, spend]) = spent_address(avoids_reuse);
            let new_script = receiving_script(&mut wallet);
            let again = payment(&[], &[(script.clone(), 5_000), (new_script, 6_000)]);
            for arrival in [first, spend, again] {
                wallet.transaction_added_to_mempool(&arrival, NOW).unwrap();
            }

            let pending = |reused| {
                let balance = wallet.balance(0, NonMempoolSpends::Excluded, reused);
                balance.untrusted_pending_sats
            };
            let left_out = if avoids_reuse { 5_000 } else { 0 };
            assert_eq!(wallet.is_reused(&script), avoids_reuse);
            assert_eq!(pending(ReusedAddresses::Included), 11_000);
            assert_eq!(pending(ReusedAddresses::Excluded), 11_000 - left_out);
        }
    }

    /// The wallet's file gives its payments back in the order of their txids: a payment may come
    /// before the one it spends.
    #[test]
    fn derived_an_address_is_spent_from_in_whichever_order_its_payments_come() {
        for spend_comes_first in [true, false] {
            let (mut wallet, script, mut payments) = spent_address(true);
            if spend_comes_first {
                payments.swap(0, 1);
            }
            for loaded in payments {
                let txid = loaded.txid();
                assert!(!wallet.is_reused(&script));
                wallet.note_spends_of(&loaded, txid);
                wallet.note_scripts_spent_from(&loaded, txid);
                let state = TransactionState::InMempool;
                let loaded = WalletTransaction::new(loaded, state, NOW);
                wallet.transactions.insert(txid, loaded);
            }
            assert!(wallet.is_reused(&script), "{spend_comes_first}");
        }
    }

    #[test]
    fn inverse_a_written_lock_undone_erases_its_record_and_frees_the_coin() {
        let (mut wallet, _chain, funding) = funded_wallet(70_000);
        let coin = outpoint(&funding, 0);
        let lock_key = locked_output_key(&coin);
        wallet.lock_coin(coin, LockPersistence::Written).unwrap();
        assert!(wallet.records().contains_key(&lock_key));

        let was_locked = wallet.unlock_coin(&coin).unwrap();

        assert!(was_locked);
        assert!(!wallet.records().contains_key(&lock_key));
        assert_eq!(wallet.available_coins(&CoinFilter::default()).len(), 1);
    }

    /// Sixty coins locked wait for the disk once, and once more to be unlocked; none waits when nothing is
    /// to be kept.
    #[test]
    fn derived_many_coins_are_locked_and_unlocked_in_one_write() {
        let (mut wallet, writes) = wallet_with_counted_writes();
        let transaction = payment(&[], &[(foreign_script(), 1_000)]);
        let coins: Vec<OutPoint> = (0..60).map(|index| outpoint(&transaction, index)).collect();
        writes.forget();

        wallet.lock_coins(&coins, LockPersistence::Written).unwrap();

        assert_eq!(writes.count(), 1);
        assert_eq!(wallet.locked_coins().len(), 60);

        wallet.unlock_all_coins().unwrap();

        assert_eq!(writes.count(), 2);
        assert_eq!(wallet.locked_coins().len(), 0);

        wallet
            .lock_coins(&coins, LockPersistence::InMemory)
            .unwrap();
        wallet.unlock_coins(&coins).unwrap();

        assert_eq!(writes.count(), 2);
    }

    #[test]
    fn derived_a_coinbase_is_immature_for_a_hundred_blocks_then_trusted() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        chain.mine_coinbase_to(&script, 5_000_000_000);
        for _ in 0..99 {
            chain.mine(Vec::new());
        }
        wallet.catch_up(&chain, NOW).unwrap();
        assert_eq!(chain.tip().unwrap().height, 100);
        assert_eq!(
            wallet
                .balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included)
                .immature_sats,
            5_000_000_000
        );
        assert_eq!(
            wallet
                .balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included)
                .trusted_sats,
            0
        );

        chain.mine(Vec::new());
        wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(
            wallet.balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included),
            Balance {
                trusted_sats: 5_000_000_000,
                untrusted_pending_sats: 0,
                immature_sats: 0,
                nonmempool_sats: 0
            }
        );
    }

    #[test]
    fn derived_unconfirmed_change_of_the_wallets_own_spend_is_trusted() {
        let (mut wallet, _chain, funding) = funded_wallet(70_000);
        let change_script = receiving_script(&mut wallet);
        let spend = payment(
            &[outpoint(&funding, 0)],
            &[(foreign_script(), 20_000), (change_script, 49_000)],
        );
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();

        let balance = wallet.balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included);

        assert_eq!(balance.trusted_sats, 49_000);
        assert_eq!(balance.untrusted_pending_sats, 0);
        let minimum_one_confirmation =
            wallet.balance(1, NonMempoolSpends::Excluded, ReusedAddresses::Included);
        assert_eq!(minimum_one_confirmation.trusted_sats, 0);
    }

    /// A payment of the wallet with 49 000 satoshis of change, in the mempool.
    fn wallet_with_change_in_the_mempool() -> (Wallet, TestChain, [Transaction; 2]) {
        let (mut wallet, chain, funding) = funded_wallet(70_000);
        let change_script = receiving_script(&mut wallet);
        let spend = payment(
            &[outpoint(&funding, 0)],
            &[(foreign_script(), 20_000), (change_script, 49_000)],
        );
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();
        (wallet, chain, [funding, spend])
    }

    #[test]
    fn breaking_the_change_of_a_payment_that_left_the_mempool_is_no_trusted_balance() {
        let (mut wallet, _chain, [_, spend]) = wallet_with_change_in_the_mempool();

        wallet
            .transaction_removed_from_mempool(&spend.txid())
            .unwrap();

        let balance = wallet.balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included);
        assert_eq!(balance, Balance::default());
    }

    /// The stranger can take back his coin, and the change of the payment with it.
    #[test]
    fn breaking_the_change_of_a_payment_made_with_a_stranger_is_not_trusted() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let funding = payment(&[], &[(script.clone(), 70_000), (foreign_script(), 30_000)]);
        chain.mine(vec![funding.clone()]);
        wallet.catch_up(&chain, NOW).unwrap();
        let coins_of_both = [outpoint(&funding, 0), outpoint(&funding, 1)];
        let made_together = payment(&coins_of_both, &[(script, 99_000)]);
        wallet
            .transaction_added_to_mempool(&made_together, NOW)
            .unwrap();

        let balance = wallet.balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included);

        assert_eq!(balance.trusted_sats, 0);
        assert_eq!(balance.untrusted_pending_sats, 99_000);
    }

    /// `listunspent` takes a depth below zero, which is that of a payment that a block refused.
    #[test]
    fn breaking_a_coin_of_a_payment_that_a_block_refused_is_listed_at_no_depth() {
        let (mut wallet, mut chain, [funding, spend]) = wallet_with_change_in_the_mempool();
        let rival = payment(&[outpoint(&funding, 0)], &[(foreign_script(), 68_000)]);
        chain.mine(vec![rival]);
        wallet.catch_up(&chain, NOW).unwrap();
        let refused = wallet.transactions.get(&spend.txid()).unwrap();
        assert_eq!(wallet.depth_of(refused), -1);

        let at_any_depth = wallet.available_coins(&CoinFilter {
            min_depth: -1,
            unsafe_coins: UnsafeCoins::Included,
            ..CoinFilter::default()
        });

        assert_eq!(at_any_depth, Vec::<WalletCoin>::new());
    }

    /// Its replacement may enter a block instead: a payment made with the change would be lost with it.
    #[test]
    fn breaking_the_change_of_a_payment_already_replaced_is_not_safe_to_spend() {
        let (mut wallet, _chain, [funding, spend]) = wallet_with_change_in_the_mempool();
        let coins_before = wallet.available_coins(&CoinFilter::default());
        assert_eq!(coins_before.len(), 1);
        let replacement = payment(&[outpoint(&funding, 0)], &[(foreign_script(), 20_000)]);

        let replaced = wallet.transactions.get_mut(&spend.txid()).unwrap();
        replaced.replaced_by_txid = Some(replacement.txid());

        let safe_coins = wallet.available_coins(&CoinFilter::default());
        assert_eq!(safe_coins, Vec::<WalletCoin>::new());
    }

    #[test]
    fn derived_a_coin_spent_outside_the_mempool_counts_only_where_it_must() {
        let (mut wallet, _chain, funding) = funded_wallet(70_000);
        let spend = payment(&[outpoint(&funding, 0)], &[(foreign_script(), 69_000)]);
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();
        wallet
            .transaction_removed_from_mempool(&spend.txid())
            .unwrap();
        assert_eq!(
            wallet.spend_type_of(&outpoint(&funding, 0)),
            SpendType::NonMempool
        );

        let for_getbalance =
            wallet.balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included);
        let for_getbalances =
            wallet.balance(0, NonMempoolSpends::Included, ReusedAddresses::Included);

        assert_eq!(for_getbalance.trusted_sats, 0);
        assert_eq!(
            for_getbalances,
            Balance {
                trusted_sats: 70_000,
                untrusted_pending_sats: 0,
                immature_sats: 0,
                nonmempool_sats: -70_000
            }
        );
    }

    #[test]
    fn breaking_an_unconfirmed_truc_coin_is_kept_out_of_a_version_two_spend() {
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let mut truc_payment = payment(&[], &[(script, 15_000)]);
        truc_payment.version = TRUC_VERSION;
        wallet
            .transaction_added_to_mempool(&truc_payment, NOW)
            .unwrap();
        let unsafe_too = CoinFilter {
            unsafe_coins: UnsafeCoins::Included,
            ..CoinFilter::default()
        };

        let for_spending = wallet.available_coins(&unsafe_too);
        let for_listing = wallet.available_coins(&CoinFilter {
            truc: TrucCheck::Unchecked,
            ..unsafe_too
        });

        assert_eq!(for_spending, Vec::<WalletCoin>::new());
        assert_eq!(for_listing.len(), 1);
    }

    #[test]
    fn inverse_a_locked_coin_the_wallet_spends_is_unlocked_in_memory() {
        let (mut wallet, _chain, funding) = funded_wallet(70_000);
        let coin = outpoint(&funding, 0);
        wallet.lock_coin(coin, LockPersistence::Written).unwrap();
        let spend = payment(&[coin], &[(foreign_script(), 69_000)]);

        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();

        assert!(!wallet.locked_coins().contains_key(&coin));
        assert!(wallet.records().contains_key(&locked_output_key(&coin)));
    }

    /// A payment of `coin` that the mempool let go of, then given up by the owner of `wallet`.
    fn give_up_a_payment_of(wallet: &mut Wallet, coin: OutPoint) {
        let spend = payment(&[coin], &[(foreign_script(), 69_000)]);
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();
        wallet
            .transaction_removed_from_mempool(&spend.txid())
            .unwrap();
        wallet.abandon_transaction(&spend.txid()).unwrap();
    }

    /// The wallet reads its file again when it is loaded, and after a write that the disk refused.
    #[test]
    fn breaking_a_coin_put_aside_stays_so_whatever_payment_of_it_was_given_up() {
        let (mut wallet, _chain, funding) = funded_wallet(70_000);
        let coin = outpoint(&funding, 0);
        give_up_a_payment_of(&mut wallet, coin);
        wallet.lock_coin(coin, LockPersistence::Written).unwrap();

        let loaded = loaded_again(&wallet);
        wallet.return_to_stored_records().unwrap();

        for read_again in [loaded, wallet] {
            assert_eq!(read_again.locked_coins().get(&coin), Some(&true));
            let free = read_again.available_coins(&CoinFilter::default());
            assert_eq!(free.len(), 0);
        }
    }

    /// Spent, the coin was not put aside any more: it comes back free if its payment is given up, and stays so.
    #[test]
    fn inverse_the_lock_of_a_coin_that_was_spent_does_not_come_back() {
        let (mut wallet, _chain, funding) = funded_wallet(70_000);
        let coin = outpoint(&funding, 0);
        wallet.lock_coin(coin, LockPersistence::Written).unwrap();
        let spend = payment(&[coin], &[(foreign_script(), 69_000)]);
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();
        let mut wallet = loaded_again(&wallet);
        assert_eq!(wallet.locked_coins().len(), 0);

        wallet.abandon_transaction(&spend.txid()).unwrap();

        assert!(!wallet.records().contains_key(&locked_output_key(&coin)));
        assert_eq!(loaded_again(&wallet).locked_coins().len(), 0);
    }
}
