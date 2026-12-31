//! Why a block is refused, in the words that other nodes use: a script that fails is told with its own
//! error, which says what to correct.

use bitcoin2050_script::InputError;
use bitcoin2050_validation::BlockError;
use bitcoin2050_validation::check::CheckError;
use bitcoin2050_validation::verify::{TransactionVerifyFault, VerifyError};

use crate::mempool::script_messages::script_error_message;
use crate::mining::refusal_detail::{OUT_OF_BOUNDS_SIGOP_COUNT, TOO_MANY_SIGOPS, detail_of_reason};

/// What is said of a refusal that is no verdict on the block.
const NO_REASON: &str = "no reason";

/// The reason for `error`, followed by the words for the error of the script when one failed.
#[must_use]
pub fn refusal_text(error: &BlockError) -> String {
    let reason = error.reject_reason().unwrap_or(NO_REASON);
    match error {
        BlockError::Verify(VerifyError::Transaction {
            fault:
                TransactionVerifyFault::InputRejected {
                    error: InputError::Script(script_error),
                    ..
                },
            ..
        }) => format!("{reason} ({})", script_error_message(*script_error)),
        _ => reason.to_owned(),
    }
}

/// [`refusal_text`], and what the reason means when a sentence says it.
#[must_use]
pub fn detailed_refusal_text(error: &BlockError) -> String {
    let detail = match error {
        BlockError::Check(CheckError::LegacySigOpsTooMany { .. }) => {
            OUT_OF_BOUNDS_SIGOP_COUNT.to_owned()
        }
        BlockError::Verify(VerifyError::SigOpCostTooHigh { .. }) => TOO_MANY_SIGOPS.to_owned(),
        _ => detail_of_reason(error.reject_reason().unwrap_or_default()),
    };
    joined(&refusal_text(error), &detail)
}

/// `reason`, and the sentence that says what it means when there is one.
#[must_use]
pub fn with_detail(reason: &str) -> String {
    joined(reason, &detail_of_reason(reason))
}

fn joined(reason: &str, detail: &str) -> String {
    if detail.is_empty() {
        reason.to_owned()
    } else {
        format!("{reason}, {detail}")
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_script::ScriptError;

    use super::*;

    fn refused_input(error: InputError) -> BlockError {
        refused_transaction(TransactionVerifyFault::InputRejected {
            input_index: 0,
            error,
        })
    }

    fn refused_transaction(fault: TransactionVerifyFault) -> BlockError {
        BlockError::Verify(VerifyError::Transaction {
            transaction_position: 1,
            fault,
        })
    }

    #[test]
    fn passing_a_script_that_fails_is_told_with_its_error() {
        let error = refused_input(InputError::Script(ScriptError::NegativeLockTime));
        let expected = "block-script-verify-flag-failed (Negative locktime)";
        assert_eq!(refusal_text(&error), expected);
    }

    /// The input asked for is not there: no script ran, no error of a script is made up.
    #[test]
    fn breaking_an_input_that_is_not_there_has_no_script_to_tell_of() {
        let error = refused_input(InputError::InputIndexOutOfRange {
            input_index: 1,
            input_count: 1,
        });
        assert_eq!(refusal_text(&error), "block-script-verify-flag-failed");
    }

    #[test]
    fn neutral_every_other_reason_stays_alone() {
        let error = BlockError::Check(CheckError::SizeLimits);
        assert_eq!(refusal_text(&error), "bad-blk-length");
        let payment =
            refused_transaction(TransactionVerifyFault::InputValueOutOfRange { input_index: 0 });
        assert_eq!(refusal_text(&payment), "bad-txns-inputvalues-outofrange");
    }

    #[test]
    fn inverse_the_reason_alone_is_read_back_before_the_bracket() {
        let error = refused_input(InputError::Script(ScriptError::EvalFalse));
        let text = refusal_text(&error);
        let (reason, _) = text.split_once(" (").unwrap();
        assert_eq!(Some(reason), error.reject_reason());
    }

    #[test]
    fn passing_a_reason_is_followed_by_what_it_means() {
        assert_eq!(
            with_detail("bad-txnmrklroot"),
            "bad-txnmrklroot, hashMerkleRoot mismatch"
        );
        let error = BlockError::Verify(VerifyError::SigOpCostTooHigh { sigop_cost: 80_001 });
        assert_eq!(
            detailed_refusal_text(&error),
            "bad-blk-sigops, too many sigops"
        );
    }

    #[test]
    fn neutral_a_reason_that_says_it_all_stays_alone() {
        let error = refused_input(InputError::Script(ScriptError::OpReturn));
        assert_eq!(detailed_refusal_text(&error), refusal_text(&error));
    }

    #[test]
    fn derived_two_errors_of_a_script_are_told_apart() {
        let first = refused_input(InputError::Script(ScriptError::OpReturn));
        let second = refused_input(InputError::Script(ScriptError::SignatureDer));
        assert_ne!(refusal_text(&first), refusal_text(&second));
    }
}
