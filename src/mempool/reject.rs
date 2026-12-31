//! Why a transaction is refused, with the reject reason for each refusal and the class the node
//! files it under.

use std::fmt;

use bitcoin2050_primitives::{OutPoint, Txid};
use bitcoin2050_script::ScriptError;
use bitcoin2050_validation::check::TransactionFault;
use bitcoin2050_validation::verify::TransactionVerifyFault;

use super::policy::StandardnessViolation;
use super::script_messages::script_error_message;
use crate::mining::refusal_detail::{premature_spend_detail, value_out_above_value_in_detail};

/// The classes of transaction failure, those the mempool produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectClass {
    /// Invalid by consensus rules.
    Consensus,
    /// Spends inputs the node does not relay spends of.
    InputsNotStandard,
    NotStandard,
    /// An input is missing: maybe an orphan.
    MissingInputs,
    /// Not final in the next block.
    PrematureSpend,
    /// A witness that may have been malleated.
    WitnessMutated,
    /// A witness missing where one is needed.
    WitnessStripped,
    /// Already held, or conflicting without leave.
    Conflict,
    /// A local mempool rule.
    MempoolPolicy,
    /// Failed on fees alone: may pass in a package.
    Reconsiderable,
}

/// Why a transaction is refused, one variant per reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    /// `CheckTransaction` fails (`bad-txns-…`, `bad-cb-length`).
    CheckTransaction(TransactionFault),
    /// Heavier than a block without its witness (`bad-txns-oversize`).
    Oversize,
    /// A coinbase, valid only in a block (`coinbase`).
    Coinbase,
    /// It is not standard (`version`, `tx-size`, `scriptsig-size`, …).
    NotStandard(StandardnessViolation),
    /// Under 65 bytes without witness, CVE-2017-12842 (`tx-size-small`).
    TooSmall,
    /// Its lock time is not reached in the next block (`non-final`).
    NonFinal,
    /// The same transaction is held (`txn-already-in-mempool`).
    AlreadyInMempool,
    /// The same txid with another witness is held (`txn-same-nonwitness-data-in-mempool`).
    SameNonWitnessDataInMempool,
    /// Conflicts with the mempool where no replacement is allowed (a package under
    /// `testmempoolaccept`: `bip125-replacement-disallowed`).
    ReplacementDisallowed,
    /// An input is missing and an output of it is already in the coins (`txn-already-known`).
    AlreadyKnown,
    /// An input is neither in the coins nor in the mempool (`bad-txns-inputs-missingorspent`).
    MissingInputs {
        /// The first input missing.
        outpoint: OutPoint,
    },
    /// A relative lock is not reached in the next block (`non-BIP68-final`).
    NonBip68Final,
    /// `Consensus::CheckTxInputs` fails (`bad-txns-premature-spend-of-coinbase`,
    /// `bad-txns-inputvalues-outofrange`, `bad-txns-in-belowout`).
    Inputs(TransactionVerifyFault),
    /// Its inputs are not standard (`bad-txns-nonstandard-inputs`).
    NonStandardInputs {
        /// The debug message, which says which input and why.
        detail: String,
    },
    /// Its witness is not standard (`bad-witness-nonstandard`).
    NonStandardWitness,
    /// More signature operations than a standard transaction may have (`bad-txns-too-many-sigops`).
    TooManySigops { sigop_cost: u64 },
    /// A dust output on a transaction that pays a fee (`dust`).
    DustWithFee,
    /// Below the mempool's own minimum fee rate (`mempool min fee not met`).
    MempoolMinFeeNotMet {
        /// The fee paid.
        fee_sats: i64,
        /// The fee required.
        required_sats: i64,
    },
    /// Below the minimum relay fee rate (`min relay fee not met`).
    MinRelayFeeNotMet {
        /// The fee paid.
        fee_sats: i64,
        /// The fee required.
        required_sats: i64,
    },
    /// A TRUC (version 3) rule fails (`TRUC-violation`).
    TrucViolation {
        /// The debug message.
        detail: String,
    },
    /// Replaces transactions of more than 100 clusters (`too many potential replacements`).
    TooManyReplacements {
        /// Whether a sibling was to be evicted too.
        with_sibling_eviction: bool,
        /// The debug message.
        detail: String,
    },
    /// Pays too little to replace what it conflicts with (`insufficient fee`).
    InsufficientFee {
        /// Whether a sibling was to be evicted too.
        with_sibling_eviction: bool,
        /// The debug message.
        detail: String,
    },
    /// The cluster it would join is too large (`too-large-cluster`).
    TooLargeCluster,
    /// The replacement does not improve the mempool's fee-rate diagram (`replacement-failed`).
    ReplacementFailed {
        /// The debug message.
        detail: String,
    },
    /// Spends an output of a transaction it replaces (`bad-txns-spends-conflicting-tx`).
    SpendsConflictingTransaction {
        /// The debug message, naming the transaction and the ancestor it conflicts with
        /// ([`spends_conflicting_detail`]).
        detail: String,
    },
    /// Its fee rate is above the caller's maximum (`max feerate exceeded`).
    MaxFeeRateExceeded,
    /// Leaves dust of a parent unspent (`missing-ephemeral-spends`).
    MissingEphemeralSpends {
        /// The debug message.
        detail: String,
    },
    /// A script fails under the standard flags (`mempool-script-verify-flag-failed (…)`).
    PolicyScript {
        /// The interpreter's error.
        error: ScriptError,
        /// The input.
        input_index: usize,
        /// Whether the transaction carries no witness but spends a witness program
        is_witness_stripped: bool,
        /// The debug message, naming the input.
        detail: String,
    },
    /// A script fails under the tip's block flags after passing the standard flags
    /// (`block-script-verify-flag-failed (…)`): a fault the node reports as a bug.
    ConsensusScript {
        /// The verifier's reason.
        detail: String,
    },
    /// Evicted by the size limit right after its acceptance alone.
    MempoolFull,
    /// Evicted by the size limit right after its package's acceptance.
    MempoolFullAfterPackage,
}

impl RejectReason {
    /// The reject reason.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            RejectReason::CheckTransaction(fault) => fault.reject_reason().to_owned(),
            RejectReason::NotStandard(violation) => violation.reason().to_owned(),
            RejectReason::Inputs(fault) => input_check_reason(fault).to_owned(),
            RejectReason::TooManyReplacements {
                with_sibling_eviction,
                ..
            } => with_sibling_suffix("too many potential replacements", *with_sibling_eviction),
            RejectReason::InsufficientFee {
                with_sibling_eviction,
                ..
            } => with_sibling_suffix("insufficient fee", *with_sibling_eviction),
            RejectReason::PolicyScript { error, .. } => format!(
                "mempool-script-verify-flag-failed ({})",
                script_error_message(*error)
            ),
            RejectReason::ConsensusScript { detail } => {
                format!("block-script-verify-flag-failed ({detail})")
            }
            RejectReason::Oversize => "bad-txns-oversize".to_owned(),
            RejectReason::Coinbase => "coinbase".to_owned(),
            RejectReason::TooSmall => "tx-size-small".to_owned(),
            RejectReason::NonFinal => "non-final".to_owned(),
            RejectReason::AlreadyInMempool => "txn-already-in-mempool".to_owned(),
            RejectReason::SameNonWitnessDataInMempool => {
                "txn-same-nonwitness-data-in-mempool".to_owned()
            }
            RejectReason::ReplacementDisallowed => "bip125-replacement-disallowed".to_owned(),
            RejectReason::AlreadyKnown => "txn-already-known".to_owned(),
            RejectReason::MissingInputs { .. } => "bad-txns-inputs-missingorspent".to_owned(),
            RejectReason::NonBip68Final => "non-BIP68-final".to_owned(),
            RejectReason::NonStandardInputs { .. } => "bad-txns-nonstandard-inputs".to_owned(),
            RejectReason::NonStandardWitness => "bad-witness-nonstandard".to_owned(),
            RejectReason::TooManySigops { .. } => "bad-txns-too-many-sigops".to_owned(),
            RejectReason::DustWithFee => "dust".to_owned(),
            RejectReason::MempoolMinFeeNotMet { .. } => "mempool min fee not met".to_owned(),
            RejectReason::MinRelayFeeNotMet { .. } => "min relay fee not met".to_owned(),
            RejectReason::TrucViolation { .. } => "TRUC-violation".to_owned(),
            RejectReason::TooLargeCluster => "too-large-cluster".to_owned(),
            RejectReason::ReplacementFailed { .. } => "replacement-failed".to_owned(),
            RejectReason::SpendsConflictingTransaction { .. } => {
                "bad-txns-spends-conflicting-tx".to_owned()
            }
            RejectReason::MaxFeeRateExceeded => "max feerate exceeded".to_owned(),
            RejectReason::MissingEphemeralSpends { .. } => "missing-ephemeral-spends".to_owned(),
            RejectReason::MempoolFull | RejectReason::MempoolFullAfterPackage => {
                "mempool full".to_owned()
            }
        }
    }

    /// The class of the failure.
    #[must_use]
    pub fn class(&self) -> RejectClass {
        match self {
            RejectReason::CheckTransaction(_)
            | RejectReason::Oversize
            | RejectReason::Coinbase
            | RejectReason::SpendsConflictingTransaction { .. }
            | RejectReason::ConsensusScript { .. } => RejectClass::Consensus,
            RejectReason::Inputs(fault) => input_check_class(fault),
            RejectReason::NotStandard(_)
            | RejectReason::TooSmall
            | RejectReason::TooManySigops { .. }
            | RejectReason::DustWithFee => RejectClass::NotStandard,
            RejectReason::PolicyScript {
                is_witness_stripped,
                ..
            } => policy_script_class(*is_witness_stripped),
            RejectReason::NonFinal | RejectReason::NonBip68Final => RejectClass::PrematureSpend,
            RejectReason::AlreadyInMempool
            | RejectReason::SameNonWitnessDataInMempool
            | RejectReason::AlreadyKnown => RejectClass::Conflict,
            RejectReason::MissingInputs { .. } => RejectClass::MissingInputs,
            RejectReason::NonStandardInputs { .. } => RejectClass::InputsNotStandard,
            RejectReason::NonStandardWitness => RejectClass::WitnessMutated,
            RejectReason::MempoolMinFeeNotMet { .. }
            | RejectReason::MinRelayFeeNotMet { .. }
            | RejectReason::InsufficientFee { .. }
            | RejectReason::ReplacementFailed { .. }
            | RejectReason::MempoolFull => RejectClass::Reconsiderable,
            RejectReason::ReplacementDisallowed
            | RejectReason::TrucViolation { .. }
            | RejectReason::TooManyReplacements { .. }
            | RejectReason::TooLargeCluster
            | RejectReason::MaxFeeRateExceeded
            | RejectReason::MissingEphemeralSpends { .. }
            | RejectReason::MempoolFullAfterPackage => RejectClass::MempoolPolicy,
        }
    }

    /// The debug message, when it gives one: `testmempoolaccept` reports `reason, message` as
    /// `reject-details`.
    #[must_use]
    pub fn debug_message(&self) -> Option<String> {
        match self {
            RejectReason::NonStandardInputs { detail }
            | RejectReason::PolicyScript { detail, .. }
            | RejectReason::TrucViolation { detail }
            | RejectReason::TooManyReplacements { detail, .. }
            | RejectReason::InsufficientFee { detail, .. }
            | RejectReason::ReplacementFailed { detail }
            | RejectReason::MissingEphemeralSpends { detail }
            | RejectReason::SpendsConflictingTransaction { detail } => Some(detail.clone()),
            RejectReason::MempoolMinFeeNotMet {
                fee_sats,
                required_sats,
            }
            | RejectReason::MinRelayFeeNotMet {
                fee_sats,
                required_sats,
            } => Some(format!("{fee_sats} < {required_sats}")),
            RejectReason::TooManySigops { sigop_cost } => Some(sigop_cost.to_string()),
            RejectReason::DustWithFee => Some("tx with dust output must be 0-fee".to_owned()),
            RejectReason::Inputs(fault) => input_check_debug_message(fault),
            RejectReason::CheckTransaction(_)
            | RejectReason::Oversize
            | RejectReason::Coinbase
            | RejectReason::NotStandard(_)
            | RejectReason::TooSmall
            | RejectReason::NonFinal
            | RejectReason::AlreadyInMempool
            | RejectReason::SameNonWitnessDataInMempool
            | RejectReason::ReplacementDisallowed
            | RejectReason::AlreadyKnown
            | RejectReason::MissingInputs { .. }
            | RejectReason::NonBip68Final
            | RejectReason::NonStandardWitness
            | RejectReason::TooLargeCluster
            | RejectReason::MaxFeeRateExceeded
            | RejectReason::ConsensusScript { .. }
            | RejectReason::MempoolFull
            | RejectReason::MempoolFullAfterPackage => None,
        }
    }
}

impl fmt::Display for RejectReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = self.reason();
        match self.debug_message() {
            Some(message) => write!(formatter, "{reason}, {message}"),
            None => formatter.write_str(&reason),
        }
    }
}

impl std::error::Error for RejectReason {}

fn with_sibling_suffix(reason: &str, with_sibling_eviction: bool) -> String {
    if with_sibling_eviction {
        return format!("{reason} (including sibling eviction)");
    }
    reason.to_owned()
}

/// The reasons for `Consensus::CheckTxInputs` and BIP68 in the mempool: those of a block, but for a
/// relative lock not reached.
fn input_check_reason(fault: &TransactionVerifyFault) -> &'static str {
    match fault {
        TransactionVerifyFault::SequenceLocked { .. } => "non-BIP68-final",
        TransactionVerifyFault::PrematureCoinbaseSpend { .. }
        | TransactionVerifyFault::InputValueOutOfRange { .. }
        | TransactionVerifyFault::OutputsExceedInputs { .. }
        | TransactionVerifyFault::InputRejected { .. } => fault.reject_reason(),
    }
}

/// The message: `spender` spends an output of `conflicting`, which it would replace.
#[must_use]
pub fn spends_conflicting_detail(spender: &Txid, conflicting: &Txid) -> String {
    format!(
        "{} spends conflicting transaction {}",
        spender.as_hash().to_display_hex(),
        conflicting.as_hash().to_display_hex()
    )
}

/// `Consensus::CheckTxInputs`'s debug message, when the node gives one.
fn input_check_debug_message(fault: &TransactionVerifyFault) -> Option<String> {
    match fault {
        TransactionVerifyFault::OutputsExceedInputs {
            input_sats,
            output_sats,
        } => Some(value_out_above_value_in_detail(*input_sats, *output_sats)),
        TransactionVerifyFault::PrematureCoinbaseSpend { depth_blocks, .. } => {
            Some(premature_spend_detail(*depth_blocks))
        }
        TransactionVerifyFault::InputValueOutOfRange { .. }
        | TransactionVerifyFault::SequenceLocked { .. }
        | TransactionVerifyFault::InputRejected { .. } => None,
    }
}

fn input_check_class(fault: &TransactionVerifyFault) -> RejectClass {
    match fault {
        TransactionVerifyFault::PrematureCoinbaseSpend { .. }
        | TransactionVerifyFault::SequenceLocked { .. } => RejectClass::PrematureSpend,
        TransactionVerifyFault::InputValueOutOfRange { .. }
        | TransactionVerifyFault::OutputsExceedInputs { .. }
        | TransactionVerifyFault::InputRejected { .. } => RejectClass::Consensus,
    }
}

fn policy_script_class(is_witness_stripped: bool) -> RejectClass {
    if is_witness_stripped {
        return RejectClass::WitnessStripped;
    }
    RejectClass::NotStandard
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, Txid};
    use bitcoin2050_validation::verify::TransactionVerifyFault;

    use super::{RejectReason, spends_conflicting_detail};

    #[test]
    fn passing_outputs_above_inputs_carry_the_value_message() {
        let reason = RejectReason::Inputs(TransactionVerifyFault::OutputsExceedInputs {
            input_sats: 1_000,
            output_sats: 150_000_000,
        });
        assert_eq!(
            reason.to_string(),
            "bad-txns-in-belowout, value in (0.00001) < value out (1.50)"
        );
    }

    #[test]
    fn derived_a_spend_of_a_conflicting_transaction_names_both_in_display_order() {
        let mut spender_bytes = [0u8; 32];
        spender_bytes[0] = 0xab;
        let mut conflicting_bytes = [0u8; 32];
        conflicting_bytes[31] = 0xcd;
        let spender = Txid::from_hash(Hash256::from_bytes(spender_bytes));
        let conflicting = Txid::from_hash(Hash256::from_bytes(conflicting_bytes));
        let reason = RejectReason::SpendsConflictingTransaction {
            detail: spends_conflicting_detail(&spender, &conflicting),
        };
        let spender_hex = format!("{}ab", "0".repeat(62));
        let conflicting_hex = format!("cd{}", "0".repeat(62));
        assert_eq!(
            reason.debug_message(),
            Some(format!(
                "{spender_hex} spends conflicting transaction {conflicting_hex}"
            ))
        );
    }

    #[test]
    fn neutral_a_reason_without_debug_message_displays_alone() {
        assert_eq!(
            RejectReason::TooLargeCluster.to_string(),
            "too-large-cluster"
        );
    }
}
