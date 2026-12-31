//! The result of a check or a submission as the mining interface gives it: `result`, `reason`
//! (BIP22) and `debug`.

use bitcoin2050_primitives::BlockHash;

use crate::mining::proposal::{BlockCheckVerdict, NOT_ON_TIP_REASON, ProposalVerdict};
use crate::mining::refusal_detail::{BlockRefusal, detail_of_reason};
use crate::services::requests::SubmitVerdict;

/// A check's or a submission's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Verdict {
    /// Accepted (a submission: a new block connected; a check: valid).
    pub(super) result: bool,
    /// The BIP22 reason, empty when accepted.
    pub(super) reason: String,
    /// The detail.
    pub(super) debug: String,
}

impl Verdict {
    fn accepted() -> Verdict {
        Verdict {
            result: true,
            reason: String::new(),
            debug: String::new(),
        }
    }

    fn refused(reason: &str, debug: String) -> Verdict {
        Verdict {
            result: false,
            reason: reason.to_owned(),
            debug,
        }
    }
}

/// `SubmitBlock`'s result for the follower's verdict on the block `block_hash`, with the fixed
/// detail for a refusal's reason.
#[must_use]
pub(super) fn of_submission(verdict: &SubmitVerdict, block_hash: &BlockHash) -> Verdict {
    match verdict {
        SubmitVerdict::Accepted | SubmitVerdict::GoodBesideTheChain => Verdict::accepted(),
        SubmitVerdict::Duplicate => Verdict::refused("duplicate", String::new()),
        SubmitVerdict::DuplicateInvalid => Verdict::refused(
            "duplicate-invalid",
            // The header alone.
            format!("block {block_hash} was previously marked invalid"),
        ),
        SubmitVerdict::Inconclusive => Verdict::refused("inconclusive", String::new()),
        SubmitVerdict::Rejected { reason } => Verdict::refused(reason, detail_of_reason(reason)),
    }
}

/// `SubmitBlock`'s result for a block the follower refused for `reason`, given the verdict of
/// the same block proposed.
#[must_use]
pub(super) fn of_rule_refusal(
    reason: &str,
    checked: &BlockCheckVerdict,
    alone: Option<BlockRefusal>,
) -> Verdict {
    match &checked.verdict {
        ProposalVerdict::Rejected {
            reason: checked_reason,
        } if checked_reason != NOT_ON_TIP_REASON => {
            Verdict::refused(checked_reason, checked.debug.clone())
        }
        ProposalVerdict::Rejected { .. }
        | ProposalVerdict::Valid
        | ProposalVerdict::NotJudged { .. }
        | ProposalVerdict::Duplicate
        | ProposalVerdict::DuplicateInvalid
        | ProposalVerdict::DuplicateInconclusive => {
            let detail = match alone {
                Some(refusal) if refusal.reason == reason => refusal.detail,
                Some(_) | None => detail_of_reason(reason),
            };
            Verdict::refused(reason, detail)
        }
    }
}

/// `checkBlock`'s result for the verdict on a proposed block.
#[must_use]
pub(super) fn of_check(checked: &BlockCheckVerdict) -> Verdict {
    match &checked.verdict {
        ProposalVerdict::Valid => Verdict::accepted(),
        ProposalVerdict::Rejected { reason } => Verdict::refused(reason, checked.debug.clone()),
        // An error of the node's own is reported with its reason.
        ProposalVerdict::NotJudged { reason } => Verdict::refused(reason, String::new()),
        // A check makes no lookup of known blocks; these come from a proposal only.
        ProposalVerdict::Duplicate => Verdict::refused("duplicate", String::new()),
        ProposalVerdict::DuplicateInvalid => Verdict::refused("duplicate-invalid", String::new()),
        ProposalVerdict::DuplicateInconclusive => {
            Verdict::refused("duplicate-inconclusive", String::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::*;

    fn checked_refusal(reason: &str, debug: &str) -> BlockCheckVerdict {
        BlockCheckVerdict {
            verdict: ProposalVerdict::Rejected {
                reason: reason.to_owned(),
            },
            debug: debug.to_owned(),
        }
    }

    #[test]
    fn passing_an_accepted_block_has_no_reason_and_no_detail() {
        let block_hash = BlockHash::from_hash(Hash256::from_bytes([1; 32]));
        assert_eq!(
            of_submission(&SubmitVerdict::Accepted, &block_hash),
            Verdict::accepted()
        );
        let valid = BlockCheckVerdict {
            verdict: ProposalVerdict::Valid,
            debug: String::new(),
        };
        assert_eq!(of_check(&valid), Verdict::accepted());
    }

    #[test]
    fn breaking_a_check_s_refusal_keeps_the_check_s_detail() {
        let verdict = of_check(&checked_refusal(
            "bad-cb-amount",
            "coinbase pays too much (actual=5000000001 vs limit=5000000000)",
        ));
        assert!(!verdict.result);
        assert_eq!(verdict.reason, "bad-cb-amount");
        assert_eq!(
            verdict.debug,
            "coinbase pays too much (actual=5000000001 vs limit=5000000000)"
        );
    }

    #[test]
    fn breaking_a_submission_refused_for_the_check_s_rule_takes_the_check_s_detail() {
        let checked = checked_refusal("bad-txns-in-belowout", "value in (1.00) < value out (2.00)");
        let verdict = of_rule_refusal("bad-txns-in-belowout", &checked, None);
        assert_eq!(
            verdict,
            Verdict::refused(
                "bad-txns-in-belowout",
                "value in (1.00) < value out (2.00)".to_owned()
            )
        );
    }

    #[test]
    fn neutral_a_check_on_another_tip_or_without_verdict_leaves_the_submission_s_reason() {
        let checked = checked_refusal("inconclusive-not-best-prevblk", "");
        assert_eq!(
            of_rule_refusal("bad-cb-height", &checked, None),
            Verdict::refused(
                "bad-cb-height",
                "block height mismatch in coinbase".to_owned()
            )
        );
        let unjudged = BlockCheckVerdict::not_judged("no chain state".to_owned());
        assert_eq!(
            of_rule_refusal("bad-cb-amount", &unjudged, None),
            Verdict::refused("bad-cb-amount", String::new())
        );
    }

    #[test]
    fn inverse_the_follower_s_script_failure_gives_way_to_an_earlier_rule() {
        let checked = checked_refusal(
            "block-script-verify-flag-failed (OP_RETURN was encountered)",
            "input 0 of aa (wtxid aa), spending bb:0",
        );
        let verdict = of_rule_refusal("block-script-verify-flag-failed", &checked, None);
        assert_eq!(
            verdict.reason,
            "block-script-verify-flag-failed (OP_RETURN was encountered)"
        );
        assert_eq!(verdict.debug, "input 0 of aa (wtxid aa), spending bb:0");
        let sigops_first = checked_refusal("bad-blk-sigops", "too many sigops");
        assert_eq!(
            of_rule_refusal("block-script-verify-flag-failed", &sigops_first, None),
            Verdict::refused("bad-blk-sigops", "too many sigops".to_owned())
        );
    }

    /// A block on another parent than the tip has no detail from the check on the tip: it is that
    /// of the block checked by itself, for the same reason only.
    #[test]
    fn breaking_a_refusal_off_the_tip_takes_the_detail_of_the_block_alone() {
        let off_the_tip = checked_refusal(NOT_ON_TIP_REASON, "");
        let alone = BlockRefusal {
            reason: "bad-blk-sigops",
            detail: "out-of-bounds SigOpCount".to_owned(),
        };
        let same_reason = of_rule_refusal("bad-blk-sigops", &off_the_tip, Some(alone.clone()));
        let other_reason = of_rule_refusal("bad-cb-height", &off_the_tip, Some(alone));

        assert_eq!(same_reason.debug, "out-of-bounds SigOpCount");
        assert_eq!(other_reason.debug, "block height mismatch in coinbase");
    }

    #[test]
    fn inverse_duplicate_invalid_names_the_block_in_display_order() {
        let mut bytes = [0_u8; 32];
        bytes[0] = 0xab;
        let block_hash = BlockHash::from_hash(Hash256::from_bytes(bytes));
        let verdict = of_submission(&SubmitVerdict::DuplicateInvalid, &block_hash);
        assert_eq!(verdict.reason, "duplicate-invalid");
        assert!(verdict.debug.starts_with("block 00"));
        assert!(verdict.debug.ends_with("ab was previously marked invalid"));
    }

    #[test]
    fn derived_a_submission_without_a_check_gives_the_fixed_detail_of_its_reason() {
        let block_hash = BlockHash::from_hash(Hash256::from_bytes([2; 32]));
        let refused = SubmitVerdict::Rejected {
            reason: "bad-version(0x00000000)".to_owned(),
        };
        assert_eq!(
            of_submission(&refused, &block_hash).debug,
            "rejected nVersion=0x00000000 block"
        );
    }
}
