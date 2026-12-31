//! Every check that is cheap, before replacement, cluster limits and scripts.

use bitcoin2050_primitives::constants::{MAX_BLOCK_WEIGHT_UNITS, WITNESS_SCALE_FACTOR};
use std::collections::{BTreeSet, HashMap};

use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds};
use bitcoin2050_primitives::{
    ByteReader, OutPoint, Transaction, TransactionEncoding, TransactionIdentifiers,
    TransactionView, Txid,
};
use bitcoin2050_script::sigops::{legacy_sigop_count, transaction_sigop_cost};
use bitcoin2050_utxo_store::CreationRule;
use bitcoin2050_validation::check::{TransactionRole, check_transaction};
use bitcoin2050_validation::verify::{SequenceLocks, SpentCoin, check_amounts};

use super::Mempool;
use super::accept::{AcceptArguments, Workspace};
use super::chain_view::ChainView;
use super::entry::LockPoints;
use super::policy::{
    MIN_STANDARD_NON_WITNESS_SIZE_BYTES, check_inputs_standard, check_standard_transaction,
    dust_output_count, is_witness_standard,
};
use super::reject::RejectReason;
use super::truc::TrucCandidate;
use super::usage::transaction_inner_usage;

/// A fifth of the block's 80,000.
const MAX_STANDARD_SIGOP_COST: u64 = 16_000;

/// Where a coin a transaction spends comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinOrigin {
    /// The chain's coins.
    Chain,
    /// A mempool transaction's output.
    Mempool,
    /// An earlier transaction of the same package.
    Package,
}

/// A coin a transaction spends, as the checks read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentInput {
    /// Its value.
    pub amount_sats: u64,
    /// Its locking script.
    pub script_pubkey: Vec<u8>,
    /// The height of its block; for an unconfirmed one, the next block's.
    pub height: u32,
    /// Whether a coinbase created it.
    pub is_coinbase: bool,
    /// Where it comes from.
    pub origin: CoinOrigin,
}

/// The coins a transaction may spend: the package's earlier transactions, then the mempool, then
/// the chain.
pub struct CoinLookup<'lookup> {
    pub chain: &'lookup dyn ChainView,
    pub mempool: &'lookup Mempool,
    /// The transactions of the package checked before, by txid.
    pub package_transactions: &'lookup HashMap<Txid, Transaction>,
}

impl CoinLookup<'_> {
    /// The coin `outpoint`, or `None`.
    fn coin(&self, outpoint: &OutPoint, next_height: u32) -> Option<SpentInput> {
        if let Some(transaction) = self.package_transactions.get(&outpoint.txid) {
            return unconfirmed_output(transaction, outpoint, next_height, CoinOrigin::Package);
        }
        if let Some(entry) = self.mempool.entry(&outpoint.txid) {
            return unconfirmed_output(
                &entry.transaction,
                outpoint,
                next_height,
                CoinOrigin::Mempool,
            );
        }
        let coin = self.chain.coin(outpoint)?;
        Some(SpentInput {
            amount_sats: coin.amount_sats,
            script_pubkey: coin.script_pubkey,
            height: coin.height,
            is_coinbase: coin.is_coinbase,
            origin: CoinOrigin::Chain,
        })
    }
}

/// An output of an unconfirmed transaction, counted at the next block's height.
fn unconfirmed_output(
    transaction: &Transaction,
    outpoint: &OutPoint,
    next_height: u32,
    origin: CoinOrigin,
) -> Option<SpentInput> {
    let index = usize::try_from(outpoint.output_index).ok()?;
    let output = transaction.outputs.get(index)?;
    Some(SpentInput {
        amount_sats: u64::try_from(output.value.0).unwrap_or(0),
        script_pubkey: output.script_pubkey.to_vec(),
        height: next_height,
        is_coinbase: false,
        origin,
    })
}

impl Mempool {
    /// The first checks of the transaction of `workspace`, filling it in.
    ///
    /// # Errors
    ///
    /// The first [`RejectReason`] met.
    pub(crate) fn pre_check(
        &self,
        arguments: &AcceptArguments,
        workspace: &mut Workspace,
        coins: &CoinLookup<'_>,
    ) -> Result<(), RejectReason> {
        let tip = coins.chain.tip();
        let next_height = tip.height.saturating_add(1);
        workspace.entry_time_seconds = arguments.accept_time_seconds;
        workspace.entry_height = arguments.entry_height.unwrap_or(tip.height);
        self.check_context_free(workspace, next_height)?;
        check_final_at_tip(
            &workspace.raw_bytes,
            next_height,
            tip.median_time_past_seconds,
        )?;
        self.check_not_held(workspace)?;
        self.collect_conflicts(arguments, workspace)?;
        resolve_inputs(workspace, coins, next_height)?;
        workspace.lock_points = lock_points_at_tip(workspace, coins.chain, next_height)?;
        self.check_inputs(workspace, next_height)?;
        self.measure(arguments, workspace, coins.chain)?;
        // The fee check reads the rolling minimum, and its caller stores its decay for the
        // transactions that came this far only.
        workspace.has_read_minimum_fee = true;
        self.check_fee_policy(arguments, workspace)?;
        workspace.mempool_parents = self.mempool_parents_of(&workspace.transaction);
        if !arguments.bypasses_limits() {
            self.check_truc(arguments, workspace)?;
        }
        Ok(())
    }

    /// The transaction by itself, the coinbase rule, the standard rules and the 65-byte floor.
    fn check_context_free(
        &self,
        workspace: &Workspace,
        next_height: u32,
    ) -> Result<(), RejectReason> {
        let transaction = &workspace.transaction;
        check_transaction_in_order(transaction, &workspace.identifiers(), next_height)?;
        if transaction.is_coinbase() {
            return Err(RejectReason::Coinbase);
        }
        if self.options.requires_standard() {
            check_standard_transaction(transaction, workspace.weight_units, &self.options)
                .map_err(RejectReason::NotStandard)?;
        }
        let base_size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
        if base_size_bytes < MIN_STANDARD_NON_WITNESS_SIZE_BYTES {
            return Err(RejectReason::TooSmall);
        }
        Ok(())
    }

    /// `txn-already-in-mempool`, then `txn-same-nonwitness-data-in-mempool`.
    fn check_not_held(&self, workspace: &Workspace) -> Result<(), RejectReason> {
        if self.contains_wtxid(&workspace.wtxid) {
            return Err(RejectReason::AlreadyInMempool);
        }
        if self.contains_txid(&workspace.txid) {
            return Err(RejectReason::SameNonWitnessDataInMempool);
        }
        Ok(())
    }

    /// The mempool transactions spending an outpoint this one spends.
    fn collect_conflicts(
        &self,
        arguments: &AcceptArguments,
        workspace: &mut Workspace,
    ) -> Result<(), RejectReason> {
        let mut conflicts = BTreeSet::new();
        for input in &workspace.transaction.inputs {
            let Some(conflict) = self.spender_of(&input.previous_output) else {
                continue;
            };
            if !arguments.allows_replacement() {
                return Err(RejectReason::ReplacementDisallowed);
            }
            conflicts.insert(conflict);
        }
        workspace.conflicts = conflicts;
        Ok(())
    }

    /// The inputs at the next height, then whether they and their witnesses are standard.
    fn check_inputs(
        &self,
        workspace: &mut Workspace,
        next_height: u32,
    ) -> Result<(), RejectReason> {
        let spent_coins = workspace.spent.iter().map(spent_coin_of);
        let fee_sats = check_amounts(&workspace.transaction, spent_coins, next_height)
            .map_err(RejectReason::Inputs)?;
        workspace.fee_sats = i64::try_from(fee_sats).unwrap_or(i64::MAX);
        workspace.fee_delta_sats = self.fee_delta_of(&workspace.txid);
        if !self.options.requires_standard() {
            return Ok(());
        }
        let spent_scripts = workspace.spent_scripts();
        check_inputs_standard(&workspace.transaction, &spent_scripts)
            .map_err(|detail| RejectReason::NonStandardInputs { detail })?;
        let has_witness = workspace.transaction.has_witness();
        if has_witness && !is_witness_standard(&workspace.transaction, &spent_scripts) {
            return Err(RejectReason::NonStandardWitness);
        }
        Ok(())
    }

    /// The sigop cost, the coinbase flag, the entry sequence, the virtual size and the memory of
    /// the transaction.
    fn measure(
        &self,
        arguments: &AcceptArguments,
        workspace: &mut Workspace,
        chain: &dyn ChainView,
    ) -> Result<(), RejectReason> {
        let transaction = &workspace.transaction;
        let legacy_count = legacy_sigop_count(transaction);
        let spent_scripts = workspace.spent_scripts();
        workspace.sigop_cost = transaction_sigop_cost(
            transaction,
            legacy_count,
            spent_scripts.iter().copied(),
            chain.tip_script_flags(),
        )
        .map_err(|_| first_input_without_a_coin(workspace))?;
        workspace.spends_coinbase = workspace.spent.iter().any(|coin| coin.is_coinbase);
        workspace.entry_sequence = if arguments.bypasses_limits() {
            0
        } else {
            self.sequence()
        };
        let adjusted_weight =
            self.adjusted_weight_units(workspace.weight_units, workspace.sigop_cost);
        workspace.vsize_vbytes = adjusted_weight.div_ceil(WITNESS_SCALE_FACTOR);
        workspace.inner_usage_bytes = transaction_inner_usage(transaction);
        Ok(())
    }

    /// Ephemeral dust, the sigop limit, and the fee rate floors.
    fn check_fee_policy(
        &self,
        arguments: &AcceptArguments,
        workspace: &Workspace,
    ) -> Result<(), RejectReason> {
        if self.options.requires_standard() {
            let has_dust =
                dust_output_count(&workspace.transaction, self.options.dust_relay_fee_rate) > 0;
            let has_a_fee = workspace.fee_sats != 0 || workspace.counted_fee_sats() != 0;
            if has_a_fee && has_dust {
                return Err(RejectReason::DustWithFee);
            }
        }
        if workspace.sigop_cost > MAX_STANDARD_SIGOP_COST {
            return Err(RejectReason::TooManySigops {
                sigop_cost: workspace.sigop_cost,
            });
        }
        if arguments.bypasses_limits() || arguments.uses_package_fee_rates() {
            return Ok(());
        }
        self.check_fee_rate(
            workspace.vsize_vbytes,
            workspace.counted_fee_sats(),
            arguments.accept_time_seconds,
        )
    }

    /// The mempool's minimum, then the minimum relay rate.
    ///
    /// # Errors
    ///
    /// [`RejectReason::MempoolMinFeeNotMet`] or [`RejectReason::MinRelayFeeNotMet`].
    pub(crate) fn check_fee_rate(
        &self,
        size_vbytes: u64,
        fee_sats: i64,
        now_seconds: i64,
    ) -> Result<(), RejectReason> {
        let size = i64::try_from(size_vbytes).unwrap_or(i64::MAX);
        let mempool_required = self.minimum_fee_rate_at(now_seconds).fee_for(size);
        if mempool_required > 0 && fee_sats < mempool_required {
            return Err(RejectReason::MempoolMinFeeNotMet {
                fee_sats,
                required_sats: mempool_required,
            });
        }
        let relay_required = self.options.min_relay_fee_rate.fee_for(size);
        if fee_sats < relay_required {
            return Err(RejectReason::MinRelayFeeNotMet {
                fee_sats,
                required_sats: relay_required,
            });
        }
        Ok(())
    }

    /// The mempool transactions `transaction` spends, sorted by txid.
    #[must_use]
    pub fn mempool_parents_of(&self, transaction: &Transaction) -> Vec<Txid> {
        let mut parents: Vec<Txid> = transaction
            .inputs
            .iter()
            .map(|input| input.previous_output.txid)
            .filter(|parent| self.contains_txid(parent))
            .collect();
        parents.sort_unstable();
        parents.dedup();
        parents
    }

    /// The TRUC rules, and sibling eviction where the node allows it.
    fn check_truc(
        &self,
        arguments: &AcceptArguments,
        workspace: &mut Workspace,
    ) -> Result<(), RejectReason> {
        let candidate = TrucCandidate {
            transaction: &workspace.transaction,
            txid: workspace.txid,
            wtxid: workspace.wtxid,
            vsize_vbytes: workspace.vsize_vbytes,
        };
        let Err(violation) =
            self.check_truc_single(candidate, &workspace.mempool_parents, &workspace.conflicts)
        else {
            return Ok(());
        };
        match violation.evictable_sibling {
            Some(sibling) if arguments.allows_sibling_eviction() => {
                workspace.conflicts.insert(sibling);
                workspace.has_sibling_eviction = true;
                Ok(())
            }
            _ => Err(RejectReason::TrucViolation {
                detail: violation.detail,
            }),
        }
    }
}

/// `CheckTransaction`: the empty lists, the size, then the rest as a block's checks have it.
fn check_transaction_in_order(
    transaction: &Transaction,
    identifiers: &TransactionIdentifiers,
    next_height: u32,
) -> Result<(), RejectReason> {
    let role = if transaction.is_coinbase() {
        TransactionRole::Coinbase(CreationRule::MustBeNew)
    } else {
        TransactionRole::Spending
    };
    let has_both_lists = !transaction.inputs.is_empty() && !transaction.outputs.is_empty();
    if has_both_lists {
        let base_size_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
        let base_weight = u64::try_from(base_size_bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(WITNESS_SCALE_FACTOR);
        if base_weight > MAX_BLOCK_WEIGHT_UNITS {
            return Err(RejectReason::Oversize);
        }
    }
    check_transaction(transaction, identifiers, next_height, role)
        .map(|_changes| ())
        .map_err(RejectReason::CheckTransaction)
}

/// Final in the next block, against the tip's median time past.
fn check_final_at_tip(
    raw_bytes: &[u8],
    next_height: u32,
    tip_median_time_past_seconds: i64,
) -> Result<(), RejectReason> {
    let Ok(view) = TransactionView::decode(&mut ByteReader::new(raw_bytes)) else {
        return Err(RejectReason::NonFinal);
    };
    let cutoff = UnixTimeSeconds::new(tip_median_time_past_seconds);
    if !bitcoin2050_consensus::is_final_transaction(&view, BlockHeight::new(next_height), cutoff) {
        return Err(RejectReason::NonFinal);
    }
    Ok(())
}

/// Every input's coin; a missing one is `txn-already-known` when an output of the transaction is
/// already a coin, `bad-txns-inputs-missingorspent` otherwise.
fn resolve_inputs(
    workspace: &mut Workspace,
    coins: &CoinLookup<'_>,
    next_height: u32,
) -> Result<(), RejectReason> {
    let mut spent = Vec::with_capacity(workspace.transaction.inputs.len());
    for input in &workspace.transaction.inputs {
        let outpoint = input.previous_output;
        let Some(coin) = coins.coin(&outpoint, next_height) else {
            return Err(missing_input(workspace, coins.chain, outpoint));
        };
        spent.push(coin);
    }
    workspace.spent = spent;
    Ok(())
}

/// The refusal of a transaction whose coins are not one for each input: `resolve_inputs` stops before,
/// at the first input without one.
fn first_input_without_a_coin(workspace: &Workspace) -> RejectReason {
    let input = workspace.transaction.inputs.get(workspace.spent.len());
    let outpoint = input.map_or(OutPoint::NULL, |input| input.previous_output);
    RejectReason::MissingInputs { outpoint }
}

/// How many of a transaction's outputs are looked for, each perhaps on the disk, to tell one already
/// in a block from one whose input is missing: both are refused.
const MOST_OWN_OUTPUTS_LOOKED_FOR: u32 = 16;

fn missing_input(workspace: &Workspace, chain: &dyn ChainView, outpoint: OutPoint) -> RejectReason {
    let output_count = u32::try_from(workspace.transaction.outputs.len()).unwrap_or(u32::MAX);
    for output_index in 0..output_count.min(MOST_OWN_OUTPUTS_LOOKED_FOR) {
        let own_output = OutPoint {
            txid: workspace.txid,
            output_index,
        };
        if chain.coin(&own_output).is_some() {
            return RejectReason::AlreadyKnown;
        }
    }
    RejectReason::MissingInputs { outpoint }
}

fn lock_points_at_tip(
    workspace: &Workspace,
    chain: &dyn ChainView,
    next_height: u32,
) -> Result<LockPoints, RejectReason> {
    let spent_coins = workspace.spent.iter().map(spent_coin_of);
    let locks = SequenceLocks::for_transaction(&workspace.transaction, spent_coins, |height| {
        chain
            .median_time_past_at(height)
            .ok_or(RejectReason::NonBip68Final)
    })?;
    locks
        .check(next_height, chain.tip().median_time_past_seconds)
        .map_err(|_locked| RejectReason::NonBip68Final)?;
    let max_input_height = workspace
        .spent
        .iter()
        .filter(|coin| coin.height != next_height)
        .map(|coin| coin.height)
        .max()
        .unwrap_or(0);
    let max_input_block = chain
        .block_hash_at(max_input_height)
        .map(|block_hash| (max_input_height, block_hash));
    Ok(LockPoints {
        last_locked_height: locks.last_locked_height,
        last_locked_time: locks.last_locked_time,
        max_input_block,
    })
}

/// A spent input as the checks of its amounts and locks read it.
fn spent_coin_of(coin: &SpentInput) -> SpentCoin {
    SpentCoin {
        height: coin.height,
        is_coinbase: coin.is_coinbase,
        amount_sats: coin.amount_sats,
    }
}

#[cfg(test)]
mod tests {
    use super::{CoinOrigin, SpentInput, Workspace, first_input_without_a_coin};
    use crate::mempool::reject::RejectReason;
    use crate::test_mempool::{bytes_of, confirmed_outpoint, spending};

    /// The coins found are those of the first inputs: the next one is the one that is missing.
    #[test]
    fn breaking_coins_that_are_not_all_there_name_the_first_missing_one() {
        let outpoints = [confirmed_outpoint(0), confirmed_outpoint(1)];
        let transaction = spending(&outpoints, &[1_000]);
        let raw_bytes = bytes_of(&transaction);
        let mut workspace = Workspace::new(transaction, raw_bytes);
        for outpoint in outpoints {
            assert_eq!(
                first_input_without_a_coin(&workspace),
                RejectReason::MissingInputs { outpoint }
            );
            workspace.spent.push(SpentInput {
                amount_sats: 1_000,
                script_pubkey: vec![0x51],
                height: 1,
                is_coinbase: false,
                origin: CoinOrigin::Chain,
            });
        }
    }
}
