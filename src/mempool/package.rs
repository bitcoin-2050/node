//! Transactions judged together: a child may pay for parents that would be refused alone.

use std::collections::{HashMap, HashSet};

use bitcoin2050_primitives::{Transaction, Txid, Wtxid};

use super::accept::{
    AcceptArguments, AcceptContext, AcceptFailure, Accepted, FeeFailure, Rejection,
    ReplacementPolicy, Submission, TransactionOrigin, Workspace,
};
use super::fee_rate::FeeRate;
use super::policy::transaction_weight_units;
use super::pre_checks::CoinLookup;
use super::reject::{RejectClass, RejectReason};
use super::replacement::{StagedAddition, StagingError, check_pays_for_replacement};
use super::truc::TrucCandidate;
use super::{Mempool, MempoolFault};

#[cfg(test)]
#[path = "package_tests.rs"]
mod tests;

/// The transactions of a package.
pub const MAX_PACKAGE_COUNT: usize = 25;
/// The weight of a whole package.
pub const MAX_PACKAGE_WEIGHT_UNITS: u64 = 404_000;

/// Why a package as a whole is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    /// More than 25 transactions (`package-too-many-transactions`).
    TooManyTransactions,
    /// Heavier than 404,000 weight units (`package-too-large`).
    TooLarge,
    /// A txid twice (`package-contains-duplicates`).
    ContainsDuplicates,
    /// A child before its parent (`package-not-sorted`).
    NotSorted,
    /// Two transactions spending the same output (`conflict-in-package`).
    ConflictInPackage,
    /// Not a child with its parents (`package-not-child-with-parents`).
    NotChildWithParents,
    /// A transaction failed; its own result says why (`transaction failed`).
    TransactionFailed,
    /// A parent's dust left unspent (`unspent-dust`).
    UnspentDust,
    /// A TRUC rule across the package (`TRUC-violation`).
    TrucViolation {
        /// The debug message.
        detail: String,
    },
    /// A cluster past the limits (`too-large-cluster`).
    TooLargeCluster,
    /// The package's replacement fails (`package RBF failed: …`).
    ReplacementFailed {
        /// What follows `package RBF failed: `.
        reason: String,
        /// The debug message, empty where the node gives none.
        detail: String,
    },
    /// A transaction's scripts passed the standard flags and fail under the tip's while the package
    /// is submitted.
    ConsensusScriptsAfterPolicy {
        /// The transaction whose consensus scripts failed.
        txid: Txid,
    },
}

/// The class of a package's refusal: the RPCs show the package's error for a policy refusal only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageErrorClass {
    /// The package as a whole breaks a rule.
    Policy,
    /// A transaction of it failed; its own result says why.
    Transaction,
    /// A bug of the node's, which `submitpackage` reports as an error of the call.
    MempoolError,
}

impl PackageError {
    /// The reject reason for the package.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            PackageError::TooManyTransactions => "package-too-many-transactions".to_owned(),
            PackageError::TooLarge => "package-too-large".to_owned(),
            PackageError::ContainsDuplicates => "package-contains-duplicates".to_owned(),
            PackageError::NotSorted => "package-not-sorted".to_owned(),
            PackageError::ConflictInPackage => "conflict-in-package".to_owned(),
            PackageError::NotChildWithParents => "package-not-child-with-parents".to_owned(),
            PackageError::TransactionFailed => "transaction failed".to_owned(),
            PackageError::UnspentDust => "unspent-dust".to_owned(),
            PackageError::TrucViolation { .. } => "TRUC-violation".to_owned(),
            PackageError::TooLargeCluster => "too-large-cluster".to_owned(),
            PackageError::ReplacementFailed { reason, .. } => {
                format!("package RBF failed: {reason}")
            }
            PackageError::ConsensusScriptsAfterPolicy { txid } => format!(
                "BUG! PolicyScriptChecks succeeded but ConsensusScriptChecks failed: {txid}"
            ),
        }
    }

    /// The class of the refusal: of a transaction, of the consensus scripts failing after the
    /// policy ones, or of the package.
    #[must_use]
    pub fn class(&self) -> PackageErrorClass {
        match self {
            PackageError::TransactionFailed | PackageError::UnspentDust => {
                PackageErrorClass::Transaction
            }
            PackageError::ConsensusScriptsAfterPolicy { .. } => PackageErrorClass::MempoolError,
            PackageError::TooManyTransactions
            | PackageError::TooLarge
            | PackageError::ContainsDuplicates
            | PackageError::NotSorted
            | PackageError::ConflictInPackage
            | PackageError::NotChildWithParents
            | PackageError::TrucViolation { .. }
            | PackageError::TooLargeCluster
            | PackageError::ReplacementFailed { .. } => PackageErrorClass::Policy,
        }
    }

    /// The debug message of the refusal, empty where the node gives none.
    #[must_use]
    pub fn debug_message(&self) -> &str {
        match self {
            PackageError::TrucViolation { detail }
            | PackageError::ReplacementFailed { detail, .. } => detail,
            PackageError::TooManyTransactions
            | PackageError::TooLarge
            | PackageError::ContainsDuplicates
            | PackageError::NotSorted
            | PackageError::ConflictInPackage
            | PackageError::NotChildWithParents
            | PackageError::TransactionFailed
            | PackageError::UnspentDust
            | PackageError::TooLargeCluster
            | PackageError::ConsensusScriptsAfterPolicy { .. } => "",
        }
    }

    /// The reason, then `, ` and the debug message when there is one, what the RPCs show.
    #[must_use]
    pub fn state_text(&self) -> String {
        let reason = self.reason();
        let detail = self.debug_message();
        if detail.is_empty() {
            return reason;
        }
        format!("{reason}, {detail}")
    }
}

/// What became of one transaction of a package.
#[derive(Debug, Clone)]
pub enum PackageTransactionResult {
    /// Accepted (or would be, in a test).
    Accepted(Accepted),
    /// Already held, the same.
    AlreadyInMempool {
        /// Its virtual size.
        vsize_vbytes: u64,
        fee_sats: i64,
    },
    /// Held with another witness.
    DifferentWitnessInMempool {
        /// The wtxid held.
        held_wtxid: Wtxid,
    },
    /// Refused.
    Rejected(Rejection),
}

/// The verdict on a package.
#[derive(Debug, Clone, Default)]
pub struct PackageResult {
    /// The package's own refusal, if any.
    pub package_error: Option<PackageError>,
    /// The transactions judged, by wtxid; a transaction never reached has no result.
    pub results: HashMap<Wtxid, PackageTransactionResult>,
}

impl PackageResult {
    fn refused(package_error: PackageError) -> PackageResult {
        PackageResult {
            package_error: Some(package_error),
            results: HashMap::new(),
        }
    }

    fn failed_on(rejection: Rejection) -> PackageResult {
        let mut results = HashMap::new();
        results.insert(
            rejection.wtxid,
            PackageTransactionResult::Rejected(rejection),
        );
        PackageResult {
            package_error: Some(PackageError::TransactionFailed),
            results,
        }
    }
}

/// A package's transaction, decoded, with its bytes.
#[derive(Debug, Clone)]
pub struct PackageTransaction {
    pub transaction: Transaction,
    /// Its bytes with witness.
    pub raw_bytes: Vec<u8>,
}

/// The rules a package must meet before any of its transactions is looked at.
///
/// # Errors
///
/// The [`PackageError`].
pub fn check_well_formed(package: &[PackageTransaction]) -> Result<(), PackageError> {
    if package.len() > MAX_PACKAGE_COUNT {
        return Err(PackageError::TooManyTransactions);
    }
    let mut total_weight_units: u64 = 0;
    for member in package {
        let weight = transaction_weight_units(&member.transaction, member.raw_bytes.len());
        total_weight_units = total_weight_units.saturating_add(weight);
    }
    if package.len() > 1 && total_weight_units > MAX_PACKAGE_WEIGHT_UNITS {
        return Err(PackageError::TooLarge);
    }
    let txids: Vec<Txid> = package
        .iter()
        .map(|member| member.transaction.identifiers().txid)
        .collect();
    let unique: HashSet<&Txid> = txids.iter().collect();
    if unique.len() != txids.len() {
        return Err(PackageError::ContainsDuplicates);
    }
    if !is_topologically_sorted(package, &txids) {
        return Err(PackageError::NotSorted);
    }
    if !is_consistent(package) {
        return Err(PackageError::ConflictInPackage);
    }
    Ok(())
}

/// No transaction spends one that comes after it.
fn is_topologically_sorted(package: &[PackageTransaction], txids: &[Txid]) -> bool {
    let mut later: HashSet<Txid> = txids.iter().copied().collect();
    for (member, txid) in package.iter().zip(txids) {
        let spends_later = member
            .transaction
            .inputs
            .iter()
            .any(|input| later.contains(&input.previous_output.txid));
        if spends_later {
            return false;
        }
        later.remove(txid);
    }
    true
}

/// No output spent twice across the package, and no transaction without inputs.
fn is_consistent(package: &[PackageTransaction]) -> bool {
    let mut inputs_seen = HashSet::new();
    for member in package {
        if member.transaction.inputs.is_empty() {
            return false;
        }
        let outpoints: Vec<_> = member
            .transaction
            .inputs
            .iter()
            .map(|input| input.previous_output)
            .collect();
        if outpoints
            .iter()
            .any(|outpoint| inputs_seen.contains(outpoint))
        {
            return false;
        }
        inputs_seen.extend(outpoints);
    }
    true
}

/// At least two transactions, every one but the last a parent of the last.
#[must_use]
pub fn is_child_with_parents(package: &[PackageTransaction]) -> bool {
    let Some((child, parents)) = package.split_last() else {
        return false;
    };
    if parents.is_empty() {
        return false;
    }
    let spent: HashSet<Txid> = child
        .transaction
        .inputs
        .iter()
        .map(|input| input.previous_output.txid)
        .collect();
    parents
        .iter()
        .all(|parent| spent.contains(&parent.transaction.identifiers().txid))
}

/// [`is_child_with_parents`], no parent spending another: what a caller may submit together.
#[must_use]
pub fn is_child_with_independent_parents(package: &[PackageTransaction]) -> bool {
    let Some((_child, parents)) = package.split_last() else {
        return false;
    };
    let parent_txids: HashSet<Txid> = parents
        .iter()
        .map(|parent| parent.transaction.identifiers().txid)
        .collect();
    let is_independent = parents.iter().all(|parent| {
        let mut spent = parent.transaction.inputs.iter();
        !spent.any(|input| parent_txids.contains(&input.previous_output.txid))
    });
    is_independent && is_child_with_parents(package)
}

/// The arguments of a package tested by `testmempoolaccept`.
fn package_test_arguments(accept_time_seconds: i64) -> AcceptArguments {
    AcceptArguments {
        replacement: ReplacementPolicy::Disallowed,
        ..AcceptArguments::test_only(accept_time_seconds)
    }
}

/// The arguments of a child with its parents.
fn child_with_parents_arguments(
    accept_time_seconds: i64,
    client_max_fee_rate: Option<FeeRate>,
) -> AcceptArguments {
    AcceptArguments {
        replacement: ReplacementPolicy::Allowed,
        submission: Submission::PackageWithPooledFees,
        client_max_fee_rate,
        ..AcceptArguments::single(accept_time_seconds)
    }
}

/// How one transaction is judged when others come with it.
fn single_in_package_arguments(package_arguments: &AcceptArguments) -> AcceptArguments {
    AcceptArguments {
        origin: TransactionOrigin::Fresh,
        replacement: ReplacementPolicy::AllowedWithSiblingEviction,
        submission: Submission::WithinPackage,
        ..*package_arguments
    }
}

impl Mempool {
    /// Every transaction judged with the others, nothing added.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] when the node's own bookkeeping or script checker fails: said as a fault,
    /// never dressed as a verdict on the package.
    pub fn test_accept_package(
        &mut self,
        package: &[PackageTransaction],
        context: AcceptContext<'_>,
    ) -> Result<PackageResult, MempoolFault> {
        if package.is_empty() {
            return Err(MempoolFault::EmptyPackage);
        }
        if let Err(package_error) = check_well_formed(package) {
            return Ok(PackageResult::refused(package_error));
        }
        let arguments = package_test_arguments(context.now_seconds);
        self.accept_several(package, context, &arguments)
    }

    /// Admits a child with its parents.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] when the bookkeeping fails, or the package is empty.
    pub fn accept_package(
        &mut self,
        package: &[PackageTransaction],
        context: AcceptContext<'_>,
        client_max_fee_rate: Option<FeeRate>,
    ) -> Result<PackageResult, MempoolFault> {
        if package.is_empty() {
            return Err(MempoolFault::EmptyPackage);
        }
        if let Err(package_error) = check_well_formed(package) {
            return Ok(PackageResult::refused(package_error));
        }
        if package.len() > 1 && !is_child_with_parents(package) {
            return Ok(PackageResult::refused(PackageError::NotChildWithParents));
        }
        let arguments = child_with_parents_arguments(context.now_seconds, client_max_fee_rate);
        let first_pass = self.accept_individually(package, context, &arguments)?;
        let multi = self.accept_remaining_together(&first_pass, package, context, &arguments)?;
        self.limit_size(context.now_seconds)?;
        Ok(self.final_package_result(package, first_pass, multi))
    }

    /// Each transaction alone, the held ones recorded.
    fn accept_individually(
        &mut self,
        package: &[PackageTransaction],
        context: AcceptContext<'_>,
        arguments: &AcceptArguments,
    ) -> Result<IndividualPass, MempoolFault> {
        let mut pass = IndividualPass {
            package_size: package.len(),
            ..IndividualPass::default()
        };
        for member in package {
            let identifiers = member.transaction.identifiers();
            if let Some(held) = self.entry_by_wtxid(&identifiers.wtxid) {
                let result = PackageTransactionResult::AlreadyInMempool {
                    vsize_vbytes: held.vsize_vbytes,
                    fee_sats: held.fee_sats,
                };
                pass.final_results.insert(identifiers.wtxid, result);
                continue;
            }
            if let Some(held) = self.entry(&identifiers.txid) {
                let result = PackageTransactionResult::DifferentWitnessInMempool {
                    held_wtxid: held.wtxid,
                };
                pass.final_results.insert(identifiers.wtxid, result);
                continue;
            }
            self.accept_one_of_package(member, context, arguments, &mut pass)?;
        }
        Ok(pass)
    }

    /// One transaction of a package alone: accepted, or kept for the joint try when it failed on
    /// fees or missing inputs.
    fn accept_one_of_package(
        &mut self,
        member: &PackageTransaction,
        context: AcceptContext<'_>,
        arguments: &AcceptArguments,
        pass: &mut IndividualPass,
    ) -> Result<(), MempoolFault> {
        let single_arguments = single_in_package_arguments(arguments);
        let wtxid = member.transaction.identifiers().wtxid;
        let outcome = self.accept_transaction(
            member.transaction.clone(),
            member.raw_bytes.clone(),
            context,
            &single_arguments,
        );
        let rejection = match outcome {
            Ok(accepted) => {
                pass.final_results
                    .insert(wtxid, PackageTransactionResult::Accepted(accepted));
                return Ok(());
            }
            Err(AcceptFailure::Fault(fault)) => return Err(fault),
            Err(AcceptFailure::Rejected(rejection)) => rejection,
        };
        let class = rejection.reason.class();
        let may_pass_together =
            class == RejectClass::Reconsiderable || class == RejectClass::MissingInputs;
        pass.individual_failures.insert(wtxid, rejection);
        if pass.package_size == 1 || !may_pass_together {
            pass.quits_early = true;
        } else {
            pass.to_try_together.push(member.clone());
        }
        Ok(())
    }

    /// The transactions that failed alone on fees or missing inputs, tried together.
    fn accept_remaining_together(
        &mut self,
        pass: &IndividualPass,
        package: &[PackageTransaction],
        context: AcceptContext<'_>,
        arguments: &AcceptArguments,
    ) -> Result<Option<PackageResult>, MempoolFault> {
        if pass.quits_early || pass.to_try_together.is_empty() {
            return Ok(None);
        }
        if pass.to_try_together.len() > 1 {
            return self
                .accept_several(&pass.to_try_together, context, arguments)
                .map(Some);
        }
        let Some(member) = pass.to_try_together.first() else {
            return Ok(None);
        };
        let mut single_pass = IndividualPass {
            package_size: package.len(),
            ..IndividualPass::default()
        };
        self.accept_one_of_package(member, context, arguments, &mut single_pass)?;
        let mut result = PackageResult::default();
        result.results.extend(single_pass.final_results);
        for (wtxid, rejection) in single_pass.individual_failures {
            result.package_error = Some(PackageError::TransactionFailed);
            result
                .results
                .insert(wtxid, PackageTransactionResult::Rejected(rejection));
        }
        Ok(Some(result))
    }

    /// The final results, after the size limit: the joint try's result first, then the one of the
    /// first pass.
    fn final_package_result(
        &self,
        package: &[PackageTransaction],
        mut pass: IndividualPass,
        multi: Option<PackageResult>,
    ) -> PackageResult {
        let mut multi = multi.unwrap_or_default();
        let mut package_error = multi.package_error.take();
        if pass.quits_early && package_error.is_none() {
            package_error = Some(PackageError::TransactionFailed);
        }
        let mut results = HashMap::new();
        for member in package {
            let identifiers = member.transaction.identifiers();
            let wtxid = identifiers.wtxid;
            let held_or_joint = multi
                .results
                .remove(&wtxid)
                .or_else(|| pass.final_results.remove(&wtxid));
            if let Some(result) = held_or_joint {
                let result = self.evicted_as_mempool_full(result, identifiers.txid, wtxid);
                if matches!(result, PackageTransactionResult::Rejected(_)) {
                    package_error.get_or_insert(PackageError::TransactionFailed);
                }
                results.insert(wtxid, result);
                continue;
            }
            if let Some(rejection) = pass.individual_failures.remove(&wtxid) {
                results.insert(wtxid, PackageTransactionResult::Rejected(rejection));
            }
        }
        PackageResult {
            package_error,
            results,
        }
    }

    /// A result whose transaction the size limit evicted becomes `mempool full`.
    fn evicted_as_mempool_full(
        &self,
        result: PackageTransactionResult,
        txid: Txid,
        wtxid: Wtxid,
    ) -> PackageTransactionResult {
        let was_held = matches!(
            result,
            PackageTransactionResult::Accepted(_)
                | PackageTransactionResult::AlreadyInMempool { .. }
                | PackageTransactionResult::DifferentWitnessInMempool { .. }
        );
        if !was_held || self.contains_txid(&txid) {
            return result;
        }
        PackageTransactionResult::Rejected(Rejection {
            txid,
            wtxid,
            reason: RejectReason::MempoolFullAfterPackage,
            fee_failure: None,
        })
    }
}

/// What the first pass leaves.
#[derive(Debug, Default)]
struct IndividualPass {
    package_size: usize,
    final_results: HashMap<Wtxid, PackageTransactionResult>,
    individual_failures: HashMap<Wtxid, Rejection>,
    to_try_together: Vec<PackageTransaction>,
    quits_early: bool,
}

/// A package's workspaces after the first checks, and its transactions by txid.
type CheckedPackage = (Vec<Workspace>, HashMap<Txid, Transaction>);

/// A package result for a fault of the bookkeeping. Why the package checks stopped before the end:
/// a verdict on the package, or a fault of the node's own.
enum PackageCheckStop {
    /// The package, or one of its transactions, is refused.
    Verdict(Box<PackageResult>),
    /// The node's bookkeeping or script checker failed.
    Fault(MempoolFault),
}

impl PackageCheckStop {
    /// The package refused for `package_error`.
    fn refused(package_error: PackageError) -> PackageCheckStop {
        PackageCheckStop::Verdict(Box::new(PackageResult::refused(package_error)))
    }
}

impl Mempool {
    /// Several transactions judged together, their outputs available to each other, then added
    /// together unless only tested.
    fn accept_several(
        &mut self,
        package: &[PackageTransaction],
        context: AcceptContext<'_>,
        arguments: &AcceptArguments,
    ) -> Result<PackageResult, MempoolFault> {
        if let Err(package_error) = check_well_formed(package) {
            return Ok(PackageResult::refused(package_error));
        }
        let (mut workspaces, package_transactions) =
            match self.pre_check_all(package, context, arguments) {
                Ok(checked) => checked,
                Err(result) => return Ok(*result),
            };
        if let Err(package_error) = self.check_package_truc(&workspaces) {
            return Ok(PackageResult::refused(package_error));
        }
        let package_fee_rate = total_fee_rate(&workspaces);
        let has_read_minimum_fee = arguments.uses_package_fee_rates()
            || workspaces
                .iter()
                .any(|workspace| workspace.has_read_minimum_fee);
        if has_read_minimum_fee {
            // The fee checks read the rolling minimum: its decay is stored.
            self.minimum_fee_rate(arguments.accept_time_seconds);
        }
        if let Some(result) = self.check_package_fee_rate(&workspaces, arguments) {
            return Ok(result);
        }
        let replaced = match self.check_package_replacement_and_limits(&workspaces) {
            Ok(replaced) => replaced,
            Err(PackageCheckStop::Verdict(result)) => return Ok(*result),
            Err(PackageCheckStop::Fault(fault)) => return Err(fault),
        };
        if let Some(result) = self.check_package_dust(&workspaces, &package_transactions) {
            return Ok(result);
        }
        let results = match self.check_package_scripts(&mut workspaces, arguments, package_fee_rate)
        {
            Ok(results) => results,
            Err(PackageCheckStop::Verdict(result)) => return Ok(*result),
            Err(PackageCheckStop::Fault(fault)) => return Err(fault),
        };
        if arguments.is_test_only() {
            return Ok(PackageResult {
                package_error: None,
                results,
            });
        }
        self.submit_package(&workspaces, &replaced, context, arguments)
    }

    /// The first checks of each transaction in order, each one's outputs then at hand for the next.
    fn pre_check_all(
        &self,
        package: &[PackageTransaction],
        context: AcceptContext<'_>,
        arguments: &AcceptArguments,
    ) -> Result<CheckedPackage, Box<PackageResult>> {
        let mut package_transactions = HashMap::new();
        let mut workspaces = Vec::with_capacity(package.len());
        for member in package {
            let mut workspace =
                Workspace::new(member.transaction.clone(), member.raw_bytes.clone());
            let coins = CoinLookup {
                chain: context.chain,
                mempool: self,
                package_transactions: &package_transactions,
            };
            if let Err(reason) = self.pre_check(arguments, &mut workspace, &coins) {
                return Err(Box::new(PackageResult::failed_on(
                    workspace.rejection(reason),
                )));
            }
            if let Some(maximum) = arguments.client_max_fee_rate
                && workspace.fee_rate() > maximum
            {
                let rejection = workspace.rejection(RejectReason::MaxFeeRateExceeded);
                return Err(Box::new(PackageResult::failed_on(rejection)));
            }
            package_transactions.insert(workspace.txid, workspace.transaction.clone());
            workspaces.push(workspace);
        }
        Ok((workspaces, package_transactions))
    }

    /// The TRUC rules for each transaction.
    fn check_package_truc(&self, workspaces: &[Workspace]) -> Result<(), PackageError> {
        let candidates: Vec<TrucCandidate<'_>> = workspaces.iter().map(truc_candidate).collect();
        for (workspace, candidate) in workspaces.iter().zip(&candidates) {
            self.check_truc_in_package(*candidate, &candidates, &workspace.mempool_parents)
                .map_err(|detail| PackageError::TrucViolation { detail })?;
        }
        Ok(())
    }

    /// The fee floors on the package's pooled rate, when the arguments read it.
    fn check_package_fee_rate(
        &self,
        workspaces: &[Workspace],
        arguments: &AcceptArguments,
    ) -> Option<PackageResult> {
        if !arguments.uses_package_fee_rates() {
            return None;
        }
        let (total_fee_sats, total_vsize_vbytes) = totals(workspaces);
        let refused = self.check_fee_rate(
            total_vsize_vbytes,
            total_fee_sats,
            arguments.accept_time_seconds,
        );
        let Err(reason) = refused else {
            return None;
        };
        let child = workspaces.last()?;
        let all_wtxids = workspaces.iter().map(|workspace| workspace.wtxid).collect();
        let rejection = Rejection {
            txid: child.txid,
            wtxid: child.wtxid,
            reason,
            fee_failure: Some(Box::new(FeeFailure {
                effective_fee_rate: total_fee_rate(workspaces),
                effective_wtxids: all_wtxids,
            })),
        };
        Some(PackageResult::failed_on(rejection))
    }

    /// The rules of replacement when the package conflicts, then the cluster limits. A fault of the
    /// staging is the node's, never the package's.
    fn check_package_replacement_and_limits(
        &self,
        workspaces: &[Workspace],
    ) -> Result<Vec<Txid>, PackageCheckStop> {
        let has_conflicts = workspaces
            .iter()
            .any(|workspace| !workspace.conflicts.is_empty());
        let replaced = if has_conflicts {
            self.check_package_replacement(workspaces)
                .map_err(PackageCheckStop::refused)?
        } else {
            Vec::new()
        };
        let removed: HashSet<Txid> = replaced.iter().copied().collect();
        let additions = self
            .staged_additions_of(workspaces)
            .map_err(PackageCheckStop::refused)?;
        let touched_check = self.improves_fee_rate_diagram(&removed, &additions);
        match touched_check {
            Err(StagingError::ClusterTooLarge) => {
                Err(PackageCheckStop::refused(PackageError::TooLargeCluster))
            }
            Ok(false) if has_conflicts => {
                Err(PackageCheckStop::refused(PackageError::ReplacementFailed {
                    reason: "insufficient feerate: does not improve feerate diagram".to_owned(),
                    detail: String::new(),
                }))
            }
            Err(StagingError::Fault(fault)) => Err(PackageCheckStop::Fault(fault)),
            Ok(_) => Ok(replaced),
        }
    }

    /// The first rules of a package that replaces: one parent and one child, no held parent, rule
    /// 5, rules 3 and 4 on the pooled fees, the package a chunk of its own.
    fn check_package_replacement(
        &self,
        workspaces: &[Workspace],
    ) -> Result<Vec<Txid>, PackageError> {
        let refused = |reason: &str, detail: String| PackageError::ReplacementFailed {
            reason: reason.to_owned(),
            detail,
        };
        let [parent, child] = workspaces else {
            return Err(refused("package must be 1-parent-1-child", String::new()));
        };
        if workspaces
            .iter()
            .any(|workspace| !workspace.mempool_parents.is_empty())
        {
            return Err(refused(
                "new transaction cannot have mempool ancestors",
                String::new(),
            ));
        }
        let mut direct_conflicts = parent.conflicts.clone();
        direct_conflicts.extend(child.conflicts.iter().copied());
        let all_conflicts = self
            .entries_for_conflicts(child.txid, &direct_conflicts)
            .map_err(|detail| refused("too many potential replacements", detail))?;
        let (conflicting_fees_sats, _size) = self.fee_and_size_of(&all_conflicts);
        let (total_fee_sats, total_vsize_vbytes) = totals(workspaces);
        check_pays_for_replacement(
            conflicting_fees_sats,
            total_fee_sats,
            total_vsize_vbytes,
            self.options.incremental_relay_fee_rate,
            child.txid,
        )
        .map_err(|detail| refused("insufficient anti-DoS fees", detail))?;
        let package_fee_rate = total_fee_rate(workspaces);
        let parent_fee_rate = parent.fee_rate();
        if package_fee_rate <= parent_fee_rate {
            return Err(refused(
                "package feerate is less than or equal to parent feerate",
                format!(
                    "package feerate {} <= parent feerate is {}",
                    package_fee_rate.text(),
                    parent_fee_rate.text()
                ),
            ));
        }
        Ok(all_conflicts)
    }

    /// The package's transactions as the diagram check stages them, each with its held parents and
    /// its parents in the package.
    fn staged_additions_of(
        &self,
        workspaces: &[Workspace],
    ) -> Result<Vec<StagedAddition>, PackageError> {
        let package_txids: HashSet<Txid> =
            workspaces.iter().map(|workspace| workspace.txid).collect();
        let mut additions = Vec::with_capacity(workspaces.len());
        for workspace in workspaces {
            let mut parents = workspace.mempool_parents.clone();
            for input in &workspace.transaction.inputs {
                let parent = input.previous_output.txid;
                if package_txids.contains(&parent) && !parents.contains(&parent) {
                    parents.push(parent);
                }
            }
            let fee_and_weight = self
                .fee_and_adjusted_weight(
                    workspace.counted_fee_sats(),
                    workspace.weight_units,
                    workspace.sigop_cost,
                )
                .map_err(|_out_of_range| PackageError::TooLargeCluster)?;
            additions.push(StagedAddition {
                txid: workspace.txid,
                fee_and_weight,
                parents,
            });
        }
        Ok(additions)
    }

    /// Every dust output of a transaction of the package is spent within it.
    fn check_package_dust(
        &self,
        workspaces: &[Workspace],
        package_transactions: &HashMap<Txid, Transaction>,
    ) -> Option<PackageResult> {
        if !self.options.requires_standard() {
            return None;
        }
        for workspace in workspaces {
            let checked = self.check_ephemeral_spends(
                &workspace.transaction,
                workspace.txid,
                package_transactions,
            );
            if let Err(reason) = checked {
                let mut result = PackageResult::failed_on(workspace.rejection(reason));
                result.package_error = Some(PackageError::UnspentDust);
                return Some(result);
            }
        }
        None
    }

    /// `PolicyScriptChecks` of each transaction; in a test, the results.
    fn check_package_scripts(
        &self,
        workspaces: &mut [Workspace],
        arguments: &AcceptArguments,
        package_fee_rate: FeeRate,
    ) -> Result<HashMap<Wtxid, PackageTransactionResult>, PackageCheckStop> {
        let all_wtxids: Vec<Wtxid> = workspaces.iter().map(|workspace| workspace.wtxid).collect();
        let mut results = HashMap::new();
        for workspace in workspaces.iter_mut() {
            workspace.package_fee_rate = arguments
                .uses_package_fee_rates()
                .then_some(package_fee_rate);
            match self.check_policy_scripts(workspace) {
                Ok(()) => {}
                Err(AcceptFailure::Rejected(rejection)) => {
                    // Those before it passed, and a test says so.
                    let mut verdict = PackageResult::failed_on(rejection);
                    verdict.results.extend(results);
                    return Err(PackageCheckStop::Verdict(Box::new(verdict)));
                }
                Err(AcceptFailure::Fault(fault)) => return Err(PackageCheckStop::Fault(fault)),
            }
            if arguments.is_test_only() {
                let accepted = package_accepted(workspace, arguments, &all_wtxids, Vec::new());
                results.insert(
                    workspace.wtxid,
                    PackageTransactionResult::Accepted(accepted),
                );
            }
        }
        Ok(results)
    }

    /// `SubmitPackage`: the conflicts leave, then each transaction, its consensus scripts checked,
    /// enters, and is reported.
    fn submit_package(
        &mut self,
        workspaces: &[Workspace],
        replaced: &[Txid],
        context: AcceptContext<'_>,
        arguments: &AcceptArguments,
    ) -> Result<PackageResult, MempoolFault> {
        let mut replaced_entries =
            self.remove_entries(replaced, super::events::RemovalReason::Replaced)?;
        let all_wtxids: Vec<Wtxid> = workspaces.iter().map(|workspace| workspace.wtxid).collect();
        let mut result = PackageResult::default();
        for workspace in workspaces {
            // Only the consensus scripts here: the policy scripts ran in the checks before.
            match self.check_consensus_scripts(workspace, context) {
                Ok(Some(flags)) => self.script_cache.write().insert(workspace.wtxid, flags),
                Ok(None) => {}
                Err(reason) => {
                    result.package_error = Some(PackageError::ConsensusScriptsAfterPolicy {
                        txid: workspace.txid,
                    });
                    let rejection = workspace.rejection(reason);
                    result.results.insert(
                        workspace.wtxid,
                        PackageTransactionResult::Rejected(rejection),
                    );
                    return Ok(result);
                }
            }
            self.finalize(workspace, &[])?;
            let replaced_here = std::mem::take(&mut replaced_entries);
            let accepted = package_accepted(workspace, arguments, &all_wtxids, replaced_here);
            result.results.insert(
                workspace.wtxid,
                PackageTransactionResult::Accepted(accepted),
            );
        }
        for workspace in workspaces {
            self.record_added(&workspace.txid);
            self.note_added_for_estimation(
                &workspace.txid,
                super::Admission::from_arguments(arguments),
            );
        }
        Ok(result)
    }
}

/// The success of a package's transaction, its rate the package's when the arguments pool the fees.
fn package_accepted(
    workspace: &Workspace,
    arguments: &AcceptArguments,
    all_wtxids: &[Wtxid],
    replaced: Vec<std::sync::Arc<super::entry::MempoolEntry>>,
) -> Accepted {
    let (effective_fee_rate, effective_wtxids) = match workspace.package_fee_rate {
        Some(rate) if arguments.uses_package_fee_rates() => (rate, all_wtxids.to_vec()),
        _ => (workspace.fee_rate(), vec![workspace.wtxid]),
    };
    Accepted {
        txid: workspace.txid,
        wtxid: workspace.wtxid,
        vsize_vbytes: workspace.vsize_vbytes,
        fee_sats: workspace.fee_sats,
        effective_fee_rate,
        effective_wtxids,
        replaced,
    }
}

fn truc_candidate(workspace: &Workspace) -> TrucCandidate<'_> {
    TrucCandidate {
        transaction: &workspace.transaction,
        txid: workspace.txid,
        wtxid: workspace.wtxid,
        vsize_vbytes: workspace.vsize_vbytes,
    }
}

/// The pooled fee and virtual size.
fn totals(workspaces: &[Workspace]) -> (i64, u64) {
    let mut fee_sats: i64 = 0;
    let mut vsize_vbytes: u64 = 0;
    for workspace in workspaces {
        fee_sats = fee_sats.saturating_add(workspace.counted_fee_sats());
        vsize_vbytes = vsize_vbytes.saturating_add(workspace.vsize_vbytes);
    }
    (fee_sats, vsize_vbytes)
}

/// The package's rate.
fn total_fee_rate(workspaces: &[Workspace]) -> FeeRate {
    let (fee_sats, vsize_vbytes) = totals(workspaces);
    FeeRate::from_fee_and_size(fee_sats, i64::try_from(vsize_vbytes).unwrap_or(i64::MAX))
}
