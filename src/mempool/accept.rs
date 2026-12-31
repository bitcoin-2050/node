//! One transaction admitted or refused: the checks that cost nothing first, then its coins, its
//! fee, the transactions it replaces, and its scripts last.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use bitcoin2050_primitives::{Transaction, TransactionIdentifiers, Txid, Wtxid};
use bitcoin2050_script::{InputError, ScriptFlags, SpentOutput, VerificationFlags};
use bitcoin2050_validation::verify::{InputCounts, InputRejection};

use super::chain_view::ChainView;
use super::entry::{LockPoints, MempoolEntry};
use super::fee_rate::FeeRate;
use super::payment_scripts::{PassedSignatures, run_scripts};
use super::policy::{is_dust, spends_non_anchor_witness_program, transaction_weight_units};
use super::pre_checks::{CoinLookup, SpentInput};
use super::priorities::counted_fee;
use super::reject::{RejectClass, RejectReason, spends_conflicting_detail};
use super::replacement::{StagedAddition, StagingError, check_pays_for_replacement};
use super::{Mempool, MempoolFault};
use crate::mining::refusal_detail::failing_input_detail;
use crate::seen_items::SeenItems;

/// What acceptance reads besides the mempool: the chain and the clock.
#[derive(Clone, Copy)]
pub struct AcceptContext<'context> {
    /// The chain at its tip.
    pub chain: &'context dyn ChainView,
    /// The clock, in seconds since the Unix epoch.
    pub now_seconds: i64,
}

/// Where a transaction comes from, for the limits it must meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionOrigin {
    /// From a peer, or submitted here: every limit applies.
    Fresh,
    /// Back from a disconnected block: no fee floor, no TRUC rule, no size limit.
    DisconnectedBlock,
}

/// Whether the transaction is added, or only tested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptMode {
    /// Added when it passes.
    Submit,
    /// Judged, never added.
    TestOnly,
}

/// What a transaction may replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplacementPolicy {
    /// Nothing: a conflict refuses it.
    Disallowed,
    /// The transactions it conflicts with.
    Allowed,
    /// Those, and a TRUC sibling.
    AllowedWithSiblingEviction,
}

/// How a transaction is submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submission {
    /// Alone: the size limit right after.
    Single,
    /// Within a package: the size limit at the package's end.
    WithinPackage,
    /// Within a package whose fees are pooled for the fee floors.
    PackageWithPooledFees,
}

/// How a transaction is judged.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AcceptArguments {
    /// The entry time recorded.
    pub accept_time_seconds: i64,
    /// Where it comes from.
    pub origin: TransactionOrigin,
    /// Whether it is added or only tested.
    pub mode: AcceptMode,
    /// What it may replace.
    pub replacement: ReplacementPolicy,
    /// How it is submitted.
    pub submission: Submission,
    /// The caller's maximum fee rate.
    pub client_max_fee_rate: Option<FeeRate>,
    /// The height recorded, when it is not that of the tip.
    pub entry_height: Option<u32>,
}

impl AcceptArguments {
    /// A transaction from a peer, or submitted locally.
    #[must_use]
    pub fn single(accept_time_seconds: i64) -> AcceptArguments {
        AcceptArguments {
            accept_time_seconds,
            origin: TransactionOrigin::Fresh,
            mode: AcceptMode::Submit,
            replacement: ReplacementPolicy::AllowedWithSiblingEviction,
            submission: Submission::Single,
            client_max_fee_rate: None,
            entry_height: None,
        }
    }

    /// The same, only tested (`testmempoolaccept` of one transaction).
    #[must_use]
    pub fn test_only(accept_time_seconds: i64) -> AcceptArguments {
        AcceptArguments {
            mode: AcceptMode::TestOnly,
            ..AcceptArguments::single(accept_time_seconds)
        }
    }

    /// A transaction of a disconnected block, put back.
    #[must_use]
    pub fn from_disconnected_block(accept_time_seconds: i64) -> AcceptArguments {
        AcceptArguments {
            origin: TransactionOrigin::DisconnectedBlock,
            ..AcceptArguments::single(accept_time_seconds)
        }
    }

    /// Whether the limits are bypassed.
    #[must_use]
    pub fn bypasses_limits(&self) -> bool {
        self.origin == TransactionOrigin::DisconnectedBlock
    }

    /// Whether the transaction is only tested.
    #[must_use]
    pub fn is_test_only(&self) -> bool {
        self.mode == AcceptMode::TestOnly
    }

    /// Whether it may replace what it conflicts with.
    #[must_use]
    pub fn allows_replacement(&self) -> bool {
        self.replacement != ReplacementPolicy::Disallowed
    }

    /// Whether it may evict a TRUC sibling.
    #[must_use]
    pub fn allows_sibling_eviction(&self) -> bool {
        self.replacement == ReplacementPolicy::AllowedWithSiblingEviction
    }

    /// Whether the size limit waits for the package's end.
    #[must_use]
    pub fn is_package_submission(&self) -> bool {
        self.submission != Submission::Single
    }

    /// Whether the fee floors read the package's pooled rate.
    #[must_use]
    pub fn uses_package_fee_rates(&self) -> bool {
        self.submission == Submission::PackageWithPooledFees
    }
}

/// A transaction accepted.
#[derive(Debug, Clone)]
pub struct Accepted {
    pub txid: Txid,
    pub wtxid: Wtxid,
    /// Its virtual size.
    pub vsize_vbytes: u64,
    pub fee_sats: i64,
    /// The rate its fee was judged at: its own, or its package's.
    pub effective_fee_rate: FeeRate,
    /// The transactions that rate covers.
    pub effective_wtxids: Vec<Wtxid>,
    /// The transactions it replaced.
    pub replaced: Vec<Arc<MempoolEntry>>,
}

/// A transaction refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub txid: Txid,
    pub wtxid: Wtxid,
    /// Why.
    pub reason: RejectReason,
    /// For a refusal on fees: the rate it was judged at, and the transactions that rate covers.
    pub fee_failure: Option<Box<FeeFailure>>,
}

/// The fee rate a transaction failing on fees was judged at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeFailure {
    /// The rate: its own, or its package's.
    pub effective_fee_rate: FeeRate,
    /// The transactions that rate covers.
    pub effective_wtxids: Vec<Wtxid>,
}

/// Why acceptance did not end in an acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptFailure {
    /// Refused, with the reason.
    Rejected(Rejection),
    /// The mempool's bookkeeping failed: a fault of ours, never of the transaction.
    Fault(MempoolFault),
}

impl From<MempoolFault> for AcceptFailure {
    fn from(fault: MempoolFault) -> AcceptFailure {
        AcceptFailure::Fault(fault)
    }
}

/// The intermediate state of one transaction's checks.
#[derive(Debug, Clone)]
pub(crate) struct Workspace {
    /// Whether the checks came as far as the fee check, which reads the rolling minimum.
    pub(crate) has_read_minimum_fee: bool,
    pub(crate) transaction: Transaction,
    pub(crate) raw_bytes: Vec<u8>,
    pub(crate) txid: Txid,
    pub(crate) wtxid: Wtxid,
    pub(crate) weight_units: u64,
    pub(crate) conflicts: BTreeSet<Txid>,
    pub(crate) spent: Vec<SpentInput>,
    pub(crate) mempool_parents: Vec<Txid>,
    pub(crate) fee_sats: i64,
    /// What the operator added to it by hand.
    pub(crate) fee_delta_sats: i64,
    pub(crate) sigop_cost: u64,
    pub(crate) vsize_vbytes: u64,
    pub(crate) inner_usage_bytes: u64,
    pub(crate) spends_coinbase: bool,
    pub(crate) entry_sequence: u64,
    pub(crate) entry_time_seconds: i64,
    pub(crate) entry_height: u32,
    pub(crate) lock_points: LockPoints,
    pub(crate) has_sibling_eviction: bool,
    pub(crate) package_fee_rate: Option<FeeRate>,
    /// The block flags its consensus scripts passed under, once they did.
    pub(crate) scripts_passed_under: Option<ScriptFlags>,
    /// The signatures that one run of its scripts verified: the next one does not verify them again.
    pub(crate) passed_signatures: PassedSignatures,
}

impl Workspace {
    /// A workspace for `transaction`, whose bytes are `raw_bytes`.
    pub(crate) fn new(transaction: Transaction, raw_bytes: Vec<u8>) -> Workspace {
        let identifiers = transaction.identifiers();
        let weight_units = transaction_weight_units(&transaction, raw_bytes.len());
        Workspace {
            has_read_minimum_fee: false,
            transaction,
            raw_bytes,
            txid: identifiers.txid,
            wtxid: identifiers.wtxid,
            weight_units,
            conflicts: BTreeSet::new(),
            spent: Vec::new(),
            mempool_parents: Vec::new(),
            fee_sats: 0,
            fee_delta_sats: 0,
            sigop_cost: 0,
            vsize_vbytes: 0,
            inner_usage_bytes: 0,
            spends_coinbase: false,
            entry_sequence: 0,
            entry_time_seconds: 0,
            entry_height: 0,
            lock_points: LockPoints {
                last_locked_height: -1,
                last_locked_time: -1,
                max_input_block: None,
            },
            has_sibling_eviction: false,
            package_fee_rate: None,
            scripts_passed_under: None,
            passed_signatures: PassedSignatures::default(),
        }
    }

    pub(crate) fn identifiers(&self) -> TransactionIdentifiers {
        TransactionIdentifiers {
            txid: self.txid,
            wtxid: self.wtxid,
        }
    }

    /// The scripts the inputs spend, in input order.
    pub(crate) fn spent_scripts(&self) -> Vec<&[u8]> {
        self.spent
            .iter()
            .map(|coin| coin.script_pubkey.as_slice())
            .collect()
    }

    /// The fee it counts for: its own, and what the operator added.
    pub(crate) fn counted_fee_sats(&self) -> i64 {
        counted_fee(self.fee_sats, self.fee_delta_sats)
    }

    /// The fee rate it counts for.
    pub(crate) fn fee_rate(&self) -> FeeRate {
        FeeRate::from_fee_and_size(
            self.counted_fee_sats(),
            i64::try_from(self.vsize_vbytes).unwrap_or(i64::MAX),
        )
    }

    /// A refusal for `reason`, with the fee rate when the reason is about fees.
    pub(crate) fn rejection(&self, reason: RejectReason) -> Rejection {
        let fee_failure = (reason.class() == RejectClass::Reconsiderable).then(|| {
            Box::new(FeeFailure {
                effective_fee_rate: self.fee_rate(),
                effective_wtxids: vec![self.wtxid],
            })
        });
        Rejection {
            txid: self.txid,
            wtxid: self.wtxid,
            reason,
            fee_failure,
        }
    }

    /// The refusal of this transaction for `reason`, as an acceptance failure.
    pub(crate) fn refusal(&self, reason: RejectReason) -> AcceptFailure {
        AcceptFailure::Rejected(self.rejection(reason))
    }
}

impl Mempool {
    /// Admits `transaction`, received as `raw_bytes`, under `arguments`.
    ///
    /// # Errors
    ///
    /// [`AcceptFailure::Rejected`] with the reason, no transaction added (the rolling minimum's
    /// decay stored when the fee check read it, a transaction evicted again by the size limit
    /// refused as `mempool full`).
    pub fn accept_transaction(
        &mut self,
        transaction: Transaction,
        raw_bytes: Vec<u8>,
        context: AcceptContext<'_>,
        arguments: &AcceptArguments,
    ) -> Result<Accepted, AcceptFailure> {
        let package_transactions = HashMap::new();
        let mut workspace = Workspace::new(transaction, raw_bytes);
        let checked = self.check_single(&mut workspace, context, arguments, &package_transactions);
        // The rolling minimum's decay is stored when the fee check reads it, for the transactions
        // that reach it only.
        if workspace.has_read_minimum_fee {
            self.minimum_fee_rate(context.now_seconds);
        }
        let replaced = checked?;
        self.remember_scripts_passed(&workspace);
        if arguments.is_test_only() {
            return Ok(accepted_without_replacements(&workspace));
        }
        let replaced = self.finalize(&workspace, &replaced)?;
        self.limit_after_single(&workspace, arguments, context.now_seconds)?;
        self.record_added(&workspace.txid);
        self.note_added_for_estimation(
            &workspace.txid,
            super::Admission::from_arguments(arguments),
        );
        Ok(Accepted {
            replaced,
            ..accepted_without_replacements(&workspace)
        })
    }

    /// Every check of one transaction, up to its scripts; returns what it replaces.
    pub(crate) fn check_single(
        &self,
        workspace: &mut Workspace,
        context: AcceptContext<'_>,
        arguments: &AcceptArguments,
        package_transactions: &HashMap<Txid, Transaction>,
    ) -> Result<Vec<Txid>, AcceptFailure> {
        let coins = CoinLookup {
            chain: context.chain,
            mempool: self,
            package_transactions,
        };
        self.pre_check(arguments, workspace, &coins)
            .map_err(|reason| workspace.refusal(reason))?;
        let replaced = self.check_replacement_and_limits(workspace)?;
        self.check_after_limits(workspace, arguments, package_transactions)
            .map_err(|reason| workspace.refusal(reason))?;
        workspace.scripts_passed_under = self.check_scripts(workspace, context)?;
        Ok(replaced)
    }

    /// Remembers that the consensus scripts of `workspace`'s transaction passed, under the flags
    /// they passed under.
    pub(crate) fn remember_scripts_passed(&mut self, workspace: &Workspace) {
        if let Some(flags) = workspace.scripts_passed_under {
            self.script_cache.write().insert(workspace.wtxid, flags);
        }
    }

    /// The replacement rules when there are conflicts, the cluster limits otherwise.
    fn check_replacement_and_limits(
        &self,
        workspace: &Workspace,
    ) -> Result<Vec<Txid>, AcceptFailure> {
        if workspace.conflicts.is_empty() {
            if self.exceeds_cluster_limits(workspace) {
                return Err(workspace.refusal(RejectReason::TooLargeCluster));
            }
            return Ok(Vec::new());
        }
        self.check_replacement(workspace)
    }

    /// Rule 5, rules 3 and 4, the cluster limits, the diagram. A fault of the staging is the
    /// node's, never the verdict "replacement-failed" it once was.
    fn check_replacement(&self, workspace: &Workspace) -> Result<Vec<Txid>, AcceptFailure> {
        let all_conflicts = self
            .check_replacement_fees(workspace)
            .map_err(|reason| workspace.refusal(reason))?;
        let removed: HashSet<Txid> = all_conflicts.iter().copied().collect();
        let addition = self
            .staged_addition_of(workspace)
            .map_err(|reason| workspace.refusal(reason))?;
        match self.improves_fee_rate_diagram(&removed, &[addition]) {
            Ok(true) => Ok(all_conflicts),
            Ok(false) => Err(workspace.refusal(RejectReason::ReplacementFailed {
                detail: "insufficient feerate: does not improve feerate diagram".to_owned(),
            })),
            Err(StagingError::ClusterTooLarge) => {
                Err(workspace.refusal(RejectReason::TooLargeCluster))
            }
            Err(StagingError::Fault(fault)) => Err(AcceptFailure::Fault(fault)),
        }
    }

    /// Rule 5 (at most 100 clusters replaced), then rules 3 and 4 (the replacement pays for what it
    /// evicts and for its own relay); returns every transaction evicted.
    fn check_replacement_fees(&self, workspace: &Workspace) -> Result<Vec<Txid>, RejectReason> {
        let with_sibling_eviction = workspace.has_sibling_eviction;
        let all_conflicts = self
            .entries_for_conflicts(workspace.txid, &workspace.conflicts)
            .map_err(|detail| RejectReason::TooManyReplacements {
                with_sibling_eviction,
                detail,
            })?;
        let (conflicting_fees_sats, _conflicting_vsize) = self.fee_and_size_of(&all_conflicts);
        check_pays_for_replacement(
            conflicting_fees_sats,
            workspace.counted_fee_sats(),
            workspace.vsize_vbytes,
            self.options.incremental_relay_fee_rate,
            workspace.txid,
        )
        .map_err(|detail| RejectReason::InsufficientFee {
            with_sibling_eviction,
            detail,
        })?;
        Ok(all_conflicts)
    }

    /// The transaction of `workspace` as the diagram check stages it.
    fn staged_addition_of(&self, workspace: &Workspace) -> Result<StagedAddition, RejectReason> {
        let fee_and_weight = self
            .fee_and_adjusted_weight(
                workspace.counted_fee_sats(),
                workspace.weight_units,
                workspace.sigop_cost,
            )
            .map_err(|_out_of_range| RejectReason::TooLargeCluster)?;
        Ok(StagedAddition {
            txid: workspace.txid,
            fee_and_weight,
            parents: workspace.mempool_parents.clone(),
        })
    }

    /// Whether adding the transaction to its parents' clusters breaks the cluster limits.
    fn exceeds_cluster_limits(&self, workspace: &Workspace) -> bool {
        let weight_units = self.adjusted_weight_units(workspace.weight_units, workspace.sigop_cost);
        self.is_cluster_too_large_with(&workspace.mempool_parents, weight_units)
    }

    /// Whether `transaction`, which a wallet is about to send, would link too many transactions that wait.
    #[must_use]
    pub fn links_too_many(&self, transaction: &Transaction) -> bool {
        let spent = transaction
            .inputs
            .iter()
            .map(|input| input.previous_output.txid);
        let parents: Vec<Txid> = spent.filter(|txid| self.contains_txid(txid)).collect();
        self.is_cluster_too_large_with(&parents, transaction.weight_units())
    }

    /// Whether the cluster made of those of `parents` and of a transaction of `weight_units` passes the limits.
    fn is_cluster_too_large_with(&self, parents: &[Txid], weight_units: u64) -> bool {
        let mut members: HashSet<Txid> = HashSet::new();
        for parent in parents {
            members.extend(self.cluster_members(parent));
        }
        let mut weight_units = weight_units;
        for member in &members {
            if let Some(entry) = self.entry(member) {
                let member_weight =
                    self.adjusted_weight_units(entry.weight_units, entry.sigop_cost);
                weight_units = weight_units.saturating_add(member_weight);
            }
        }
        let transaction_count = members.len().saturating_add(1);
        let weight_units = i64::try_from(weight_units).unwrap_or(i64::MAX);
        self.graph
            .limits()
            .are_exceeded_by(transaction_count, weight_units)
    }

    /// No ancestor replaced, the caller's maximum fee rate, and the parents' dust spent.
    fn check_after_limits(
        &self,
        workspace: &Workspace,
        arguments: &AcceptArguments,
        package_transactions: &HashMap<Txid, Transaction>,
    ) -> Result<(), RejectReason> {
        if !workspace.conflicts.is_empty() {
            let ancestors = self.ancestors_of_parents(&workspace.mempool_parents);
            let mut sorted_ancestors: Vec<&Txid> = ancestors.iter().collect();
            sorted_ancestors.sort_unstable();
            for ancestor in sorted_ancestors {
                if workspace.conflicts.contains(ancestor) {
                    return Err(RejectReason::SpendsConflictingTransaction {
                        detail: spends_conflicting_detail(&workspace.txid, ancestor),
                    });
                }
            }
        }
        if let Some(maximum) = arguments.client_max_fee_rate
            && workspace.fee_rate() > maximum
        {
            return Err(RejectReason::MaxFeeRateExceeded);
        }
        if !arguments.bypasses_limits() && self.options.requires_standard() {
            self.check_ephemeral_spends(
                &workspace.transaction,
                workspace.txid,
                package_transactions,
            )?;
        }
        Ok(())
    }

    /// Every dust output of a parent, held or earlier in the package, is spent by the transaction.
    pub(crate) fn check_ephemeral_spends(
        &self,
        transaction: &Transaction,
        txid: Txid,
        package_transactions: &HashMap<Txid, Transaction>,
    ) -> Result<(), RejectReason> {
        let mut unspent_dust = Vec::new();
        let mut parents_seen = SeenItems::new();
        for input in &transaction.inputs {
            let parent_txid = input.previous_output.txid;
            if !parents_seen.is_first(parent_txid) {
                continue;
            }
            let parent = package_transactions.get(&parent_txid).or_else(|| {
                self.entry(&parent_txid)
                    .map(|entry| entry.transaction.as_ref())
            });
            let Some(parent) = parent else {
                continue;
            };
            for (output_index, output) in parent.outputs.iter().enumerate() {
                if is_dust(output, self.options.dust_relay_fee_rate) {
                    unspent_dust.push((parent_txid, output_index));
                }
            }
        }
        let is_spent = |(parent, index): &(Txid, usize)| {
            transaction.inputs.iter().any(|input| {
                input.previous_output.txid == *parent
                    && usize::try_from(input.previous_output.output_index).ok() == Some(*index)
            })
        };
        if unspent_dust.iter().all(is_spent) {
            return Ok(());
        }
        let wtxid = transaction.identifiers().wtxid;
        Err(RejectReason::MissingEphemeralSpends {
            detail: format!("tx {txid} (wtxid={wtxid}) did not spend parent's ephemeral dust"),
        })
    }

    /// `PolicyScriptChecks`, under the standard flags, then `ConsensusScriptChecks`, under the tip's.
    pub(crate) fn check_scripts(
        &self,
        workspace: &Workspace,
        context: AcceptContext<'_>,
    ) -> Result<Option<ScriptFlags>, AcceptFailure> {
        self.check_policy_scripts(workspace)?;
        self.check_consensus_scripts(workspace, context)
            .map_err(|reason| workspace.refusal(reason))
    }

    /// `PolicyScriptChecks`: the scripts under the standard flags. A script that fails is the
    /// transaction's verdict; a checker asked something wrong is the node's fault.
    pub(crate) fn check_policy_scripts(&self, workspace: &Workspace) -> Result<(), AcceptFailure> {
        #[cfg(test)]
        self.policy_script_runs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.run_scripts_of(workspace, VerificationFlags::STANDARD)
            .map(|_counts| ())
            .map_err(|failure| policy_script_failure(workspace, failure))
    }

    /// `ConsensusScriptChecks`: every script again under the tip's block flags, which it returns once they
    /// pass, for the script execution cache to remember. Only the signatures that the policy checks found
    /// good are taken as they were found.
    pub(crate) fn check_consensus_scripts(
        &self,
        workspace: &Workspace,
        context: AcceptContext<'_>,
    ) -> Result<Option<ScriptFlags>, RejectReason> {
        let flags = context.chain.tip_script_flags();
        self.run_scripts_of(workspace, VerificationFlags::from(flags))
            .map(|counts| flags_if_every_script_ran(counts, flags))
            .map_err(|rejection| {
                // The words for a script that passed its standard flags and fails under the tip's.
                crate::log_error!(
                    "BUG! PLEASE REPORT THIS! CheckInputScripts failed against latest-block but \
                     not STANDARD flags {}, {}",
                    workspace.txid,
                    rejection.error
                );
                RejectReason::ConsensusScript {
                    detail: rejection.error.to_string(),
                }
            })
    }

    fn run_scripts_of(
        &self,
        workspace: &Workspace,
        flags: VerificationFlags,
    ) -> Result<InputCounts, InputRejection> {
        let spent_outputs: Vec<SpentOutput> = workspace
            .spent
            .iter()
            .map(|coin| SpentOutput {
                amount_sats: coin.amount_sats,
                script_pubkey: coin.script_pubkey.clone(),
            })
            .collect();
        run_scripts(
            &self.signature_verifier,
            &workspace.transaction,
            &spent_outputs,
            flags,
            &workspace.passed_signatures,
        )
    }

    /// The conflicts leave, replaced, then the transaction enters. Returns the entries replaced.
    pub(crate) fn finalize(
        &mut self,
        workspace: &Workspace,
        replaced: &[Txid],
    ) -> Result<Vec<Arc<MempoolEntry>>, MempoolFault> {
        let removed = self.remove_entries(replaced, super::events::RemovalReason::Replaced)?;
        let entry = MempoolEntry {
            transaction: Arc::new(workspace.transaction.clone()),
            raw_bytes: Arc::new(workspace.raw_bytes.clone()),
            txid: workspace.txid,
            wtxid: workspace.wtxid,
            fee_sats: workspace.fee_sats,
            weight_units: workspace.weight_units,
            vsize_vbytes: workspace.vsize_vbytes,
            sigop_cost: workspace.sigop_cost,
            entry_time_seconds: workspace.entry_time_seconds,
            entry_height: workspace.entry_height,
            entry_sequence: workspace.entry_sequence,
            spends_coinbase: workspace.spends_coinbase,
            lock_points: workspace.lock_points,
            inner_usage_bytes: workspace.inner_usage_bytes,
            for_templates: None,
        };
        let parents = self.mempool_parents_of(&workspace.transaction);
        self.insert_entry(entry, &parents)?;
        self.hold_confirmed_coins(&workspace.transaction, &workspace.spent);
        Ok(removed)
    }

    /// The size limit after a single acceptance, which may evict the newcomer itself (`mempool
    /// full`).
    fn limit_after_single(
        &mut self,
        workspace: &Workspace,
        arguments: &AcceptArguments,
        now_seconds: i64,
    ) -> Result<(), AcceptFailure> {
        if arguments.is_package_submission() || arguments.bypasses_limits() {
            return Ok(());
        }
        self.limit_size(now_seconds)?;
        if self.contains_txid(&workspace.txid) {
            return Ok(());
        }
        Err(AcceptFailure::Rejected(
            workspace.rejection(RejectReason::MempoolFull),
        ))
    }
}

/// `flags` when `counts` shows every input verified, none left uncovered.
pub(super) fn flags_if_every_script_ran(
    counts: InputCounts,
    flags: ScriptFlags,
) -> Option<ScriptFlags> {
    if counts.uncovered_inputs > 0 {
        return None;
    }
    Some(flags)
}

/// What a failed policy script check means: an input's scripts that fail are the transaction's
/// verdict (`mempool-script-verify-flag-failed`).
fn policy_script_failure(workspace: &Workspace, failure: InputRejection) -> AcceptFailure {
    let input_index = failure.input_index;
    let error = match failure.error {
        InputError::Script(error) => error,
        InputError::InputIndexOutOfRange { .. } | InputError::SpentOutputCount { .. } => {
            return AcceptFailure::Fault(MempoolFault::ScriptCheck(failure));
        }
    };
    let spent_scripts = workspace.spent_scripts();
    let is_witness_stripped = !workspace.transaction.has_witness()
        && spends_non_anchor_witness_program(&workspace.transaction, &spent_scripts);
    let reason = RejectReason::PolicyScript {
        error,
        input_index,
        is_witness_stripped,
        detail: failing_input_detail(&workspace.transaction, input_index),
    };
    workspace.refusal(reason)
}

/// The success of `workspace`, before its replacements are known.
fn accepted_without_replacements(workspace: &Workspace) -> Accepted {
    Accepted {
        txid: workspace.txid,
        wtxid: workspace.wtxid,
        vsize_vbytes: workspace.vsize_vbytes,
        fee_sats: workspace.fee_sats,
        effective_fee_rate: workspace
            .package_fee_rate
            .unwrap_or_else(|| workspace.fee_rate()),
        effective_wtxids: vec![workspace.wtxid],
        replaced: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_script::{InputError, ScriptError};
    use bitcoin2050_validation::verify::InputRejection;

    use super::{AcceptFailure, Workspace, policy_script_failure};
    use crate::mempool::MempoolFault;
    use crate::mempool::reject::RejectReason;
    use crate::test_mempool::{bytes_of, confirmed_outpoint, spending};

    fn workspace() -> Workspace {
        let transaction = spending(&[confirmed_outpoint(0)], &[1_000]);
        let raw_bytes = bytes_of(&transaction);
        Workspace::new(transaction, raw_bytes)
    }

    /// A script checker asked for an input that does not exist is the node's fault, once reported
    /// as the transaction's verdict "block-script-verify-flag-failed".
    #[test]
    fn breaking_a_checker_asked_out_of_range_is_a_fault_not_a_verdict() {
        let failure = InputRejection {
            input_index: 7,
            error: InputError::InputIndexOutOfRange {
                input_index: 7,
                input_count: 1,
            },
        };

        let outcome = policy_script_failure(&workspace(), failure.clone());

        assert_eq!(
            outcome,
            AcceptFailure::Fault(MempoolFault::ScriptCheck(failure))
        );
    }

    /// The other side: an input whose scripts fail stays the transaction's verdict.
    #[test]
    fn inverse_an_input_that_fails_stays_the_transactions_verdict() {
        let error = ScriptError::EvalFalse;
        let failure = InputRejection {
            input_index: 0,
            error: InputError::Script(error),
        };

        let outcome = policy_script_failure(&workspace(), failure);

        let AcceptFailure::Rejected(rejection) = outcome else {
            panic!("a failing input is a verdict: {outcome:?}");
        };
        assert_eq!(
            rejection.reason,
            RejectReason::PolicyScript {
                error,
                input_index: 0,
                is_witness_stripped: false,
                detail: format!(
                    "input 0 of {} (wtxid {}), spending {}:0",
                    rejection.txid,
                    rejection.wtxid,
                    confirmed_outpoint(0).txid
                ),
            }
        );
    }
}
