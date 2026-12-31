//! The text for each script error, which its mempool puts in the reject reason of a script that
//! fails: `mempool-script-verify-flag-failed (<text>)`.

use bitcoin2050_script::ScriptError;

/// The text of `error`: one arm per error, so that an error the `script` crate adds cannot go
/// without its text.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "one arm per script error, kept exhaustive"
)]
pub fn script_error_message(error: ScriptError) -> &'static str {
    match error {
        ScriptError::EvalFalse => {
            "Script evaluated without error but finished with a false/empty top stack element"
        }
        ScriptError::Verify => "Script failed an OP_VERIFY operation",
        ScriptError::EqualVerify => "Script failed an OP_EQUALVERIFY operation",
        ScriptError::CheckMultiSigVerify => "Script failed an OP_CHECKMULTISIGVERIFY operation",
        ScriptError::CheckSigVerify => "Script failed an OP_CHECKSIGVERIFY operation",
        ScriptError::NumEqualVerify => "Script failed an OP_NUMEQUALVERIFY operation",
        ScriptError::ScriptSize => "Script is too big",
        ScriptError::PushSize => "Push value size limit exceeded",
        ScriptError::OpCount => "Operation limit exceeded",
        ScriptError::StackSize => "Stack size limit exceeded",
        ScriptError::SignatureCount => "Signature count negative or greater than pubkey count",
        ScriptError::PublicKeyCount => "Pubkey count negative or limit exceeded",
        ScriptError::BadOpcode => "Opcode missing or not understood",
        ScriptError::DisabledOpcode => "Attempted to use a disabled opcode",
        ScriptError::InvalidStackOperation => "Operation not valid with the current stack size",
        ScriptError::InvalidAltStackOperation => {
            "Operation not valid with the current altstack size"
        }
        ScriptError::OpReturn => "OP_RETURN was encountered",
        ScriptError::UnbalancedConditional => "Invalid OP_IF construction",
        ScriptError::NegativeLockTime => "Negative locktime",
        ScriptError::UnsatisfiedLockTime => "Locktime requirement not satisfied",
        ScriptError::SignatureHashType => "Signature hash type missing or not understood",
        ScriptError::SignatureDer => "Non-canonical DER signature",
        ScriptError::MinimalData => "Data push larger than necessary",
        ScriptError::SignaturePushOnly => "Only push operators allowed in signatures",
        ScriptError::SignatureHighS => "Non-canonical signature: S value is unnecessarily high",
        ScriptError::SignatureNullDummy => "Dummy CHECKMULTISIG argument must be zero",
        ScriptError::MinimalIf => "OP_IF/NOTIF argument must be minimal",
        ScriptError::SignatureNullFail => {
            "Signature must be zero for failed CHECK(MULTI)SIG operation"
        }
        ScriptError::DiscourageUpgradableNops => "NOPx reserved for soft-fork upgrades",
        ScriptError::DiscourageUpgradableWitnessProgram => {
            "Witness version reserved for soft-fork upgrades"
        }
        ScriptError::DiscourageUpgradableTaprootVersion => {
            "Taproot version reserved for soft-fork upgrades"
        }
        ScriptError::DiscourageOpSuccess => "OP_SUCCESSx reserved for soft-fork upgrades",
        ScriptError::DiscourageUpgradablePublicKeyType => {
            "Public key version reserved for soft-fork upgrades"
        }
        ScriptError::PublicKeyType => "Public key is neither compressed or uncompressed",
        ScriptError::CleanStack => "Stack size must be exactly one after execution",
        ScriptError::WitnessProgramWrongLength => "Witness program has incorrect length",
        ScriptError::WitnessProgramWitnessEmpty => "Witness program was passed an empty witness",
        ScriptError::WitnessProgramMismatch => "Witness program hash mismatch",
        ScriptError::WitnessMalleated => "Witness requires empty scriptSig",
        ScriptError::WitnessMalleatedP2sh => "Witness requires only-redeemscript scriptSig",
        ScriptError::WitnessUnexpected => "Witness provided for non-witness script",
        ScriptError::WitnessPublicKeyType => "Using non-compressed keys in segwit",
        ScriptError::SchnorrSignatureSize => "Invalid Schnorr signature size",
        ScriptError::SchnorrSignatureHashType => "Invalid Schnorr signature hash type",
        ScriptError::SchnorrSignature => "Invalid Schnorr signature",
        ScriptError::TaprootWrongControlSize => "Invalid Taproot control block size",
        ScriptError::TapscriptValidationWeight => {
            "Too much signature validation relative to witness weight"
        }
        ScriptError::TapscriptCheckMultiSig => {
            "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
        }
        ScriptError::TapscriptMinimalIf => "OP_IF/NOTIF argument must be minimal in tapscript",
        ScriptError::TapscriptEmptyPublicKey => "Empty public key in tapscript",
        ScriptError::OpCodeSeparator => "Using OP_CODESEPARATOR in non-witness script",
        ScriptError::SignatureFindAndDelete => "Signature is found in scriptCode",
        ScriptError::ScriptNumber => "Script number overflowed or is non-minimally encoded",
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_script::ScriptError;

    use super::script_error_message;

    #[test]
    fn passing_a_failed_equalverify_has_its_own_text() {
        assert_eq!(
            script_error_message(ScriptError::EqualVerify),
            "Script failed an OP_EQUALVERIFY operation"
        );
    }

    #[test]
    fn breaking_no_error_of_the_interpreter_falls_to_the_unknown_text() {
        for error in ScriptError::ALL {
            assert_ne!(script_error_message(error), "unknown error", "{error:?}");
        }
    }

    #[test]
    fn neutral_two_errors_never_share_a_text() {
        let mut seen = std::collections::HashSet::new();
        for error in ScriptError::ALL {
            assert!(seen.insert(script_error_message(error)), "{error:?}");
        }
    }

    #[test]
    fn inverse_the_policy_texts_are_those_of_the_policy_flags() {
        assert_eq!(
            script_error_message(ScriptError::DiscourageUpgradableNops),
            "NOPx reserved for soft-fork upgrades"
        );
        assert_eq!(
            script_error_message(ScriptError::SignatureHighS),
            "Non-canonical signature: S value is unnecessarily high"
        );
    }

    #[test]
    fn derived_every_text_is_one_of_the_script_error_texts() {
        let known_texts = include_str!("../../tests/data/script-error-texts.txt");
        let known_lines: Vec<&str> = known_texts.lines().collect();
        for error in ScriptError::ALL {
            let text = script_error_message(error);
            assert!(known_lines.contains(&text), "{error:?}");
        }
    }
}
