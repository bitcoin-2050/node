//! The scripts of one payment, run twice and their signatures verified once: under the rules of policy,
//! then under those of the next block. Nearly all the cost of admitting a payment is in its signatures.

use std::cell::RefCell;
use std::collections::HashSet;

use bitcoin2050_primitives::Transaction;
use bitcoin2050_script::{
    InputError, InputScripts, ScriptError, SignatureChecker, SignatureVerifier, SignatureVersion,
    SpentOutput, TaprootSpendData, TransactionDigests, TransactionSignatureChecker,
    VerificationFlags, X_ONLY_PUBLIC_KEY_BYTES, verify_script,
};
use bitcoin2050_validation::verify::{InputCounts, InputRejection};
use sha2::{Digest, Sha256};

/// Runs every script of `transaction` under `flags`, which spends `spent_outputs`. A signature that `passed`
/// holds is not verified again; those found good are added to it. What passed is that of one transaction,
/// whatever the flags: `passed` serves that transaction alone.
///
/// # Errors
///
/// The first input that fails.
pub(super) fn run_scripts(
    verifier: &SignatureVerifier,
    transaction: &Transaction,
    spent_outputs: &[SpentOutput],
    flags: VerificationFlags,
    passed: &PassedSignatures,
) -> Result<InputCounts, InputRejection> {
    let digests = TransactionDigests::new(transaction, spent_outputs).map_err(|_mismatch| {
        InputRejection {
            input_index: spent_outputs.len(),
            error: InputError::SpentOutputCount {
                input_count: transaction.inputs.len(),
                spent_output_count: spent_outputs.len(),
            },
        }
    })?;
    let mut counts = InputCounts::default();
    for (input_index, spent_output) in spent_outputs.iter().enumerate() {
        run_input(
            verifier,
            &digests,
            (input_index, spent_output),
            flags,
            passed,
        )
        .map_err(|error| InputRejection { input_index, error })?;
        counts.count_verified();
    }
    Ok(counts)
}

fn run_input(
    verifier: &SignatureVerifier,
    digests: &TransactionDigests<'_>,
    (input_index, spent_output): (usize, &SpentOutput),
    flags: VerificationFlags,
    passed: &PassedSignatures,
) -> Result<(), InputError> {
    let inner = TransactionSignatureChecker::new(verifier, digests, input_index)?;
    let input = inner.input();
    let witness_items = input.witness.to_items();
    let scripts = InputScripts {
        script_sig: &input.script_sig,
        script_pubkey: &spent_output.script_pubkey,
        witness: &witness_items,
    };
    let checker = RememberingChecker {
        inner,
        input_index,
        passed,
    };
    verify_script(verifier, &scripts, flags, &checker)?;
    Ok(())
}

/// The signatures of one transaction found good, each with all that it was verified against.
#[derive(Debug, Clone, Default)]
pub(crate) struct PassedSignatures {
    checks: RefCell<HashSet<CheckIdentity>>,
    /// How many signatures were verified, for the tests.
    #[cfg(test)]
    verified_count: std::cell::Cell<usize>,
}

/// The SHA-256 of what a signature was verified against, beside the transaction and its coins: two checks
/// that differ in anything have two identities.
type CheckIdentity = [u8; 32];

impl PassedSignatures {
    fn holds(&self, identity: &CheckIdentity) -> bool {
        self.checks.borrow().contains(identity)
    }

    fn add(&self, identity: CheckIdentity) {
        self.checks.borrow_mut().insert(identity);
    }

    #[cfg(test)]
    fn count_verified(&self) {
        self.verified_count.set(self.verified_count.get() + 1);
    }

    #[cfg(test)]
    pub(crate) fn verified_count(&self) -> usize {
        self.verified_count.get()
    }
}

/// The kinds of check, which are never one for the other.
#[derive(Debug, Clone, Copy)]
enum CheckKind {
    EcdsaLegacy = 0,
    EcdsaWitnessV0 = 1,
    Schnorr = 2,
}

/// The checker of the `script` crate, that a signature found good is not given twice.
struct RememberingChecker<'checker, 'transaction> {
    inner: TransactionSignatureChecker<'checker, 'transaction>,
    input_index: usize,
    passed: &'checker PassedSignatures,
}

impl RememberingChecker<'_, '_> {
    /// Each part comes after its length: no two lists of parts make the same bytes.
    fn identity_of(&self, kind: CheckKind, parts: &[&[u8]]) -> CheckIdentity {
        let mut hasher = Sha256::new();
        hasher.update([kind as u8]);
        hasher.update(self.input_index.to_le_bytes());
        for part in parts {
            hasher.update(part.len().to_le_bytes());
            hasher.update(part);
        }
        hasher.finalize().into()
    }
}

impl SignatureChecker for RememberingChecker<'_, '_> {
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        script_code: &[u8],
        version: SignatureVersion,
    ) -> bool {
        let kind = match version {
            SignatureVersion::Legacy => CheckKind::EcdsaLegacy,
            SignatureVersion::WitnessV0 => CheckKind::EcdsaWitnessV0,
        };
        let identity = self.identity_of(kind, &[signature, public_key, script_code]);
        if self.passed.holds(&identity) {
            return true;
        }
        #[cfg(test)]
        self.passed.count_verified();
        let is_valid =
            self.inner
                .is_valid_ecdsa_signature(signature, public_key, script_code, version);
        if is_valid {
            self.passed.add(identity);
        }
        is_valid
    }

    fn is_lock_time_satisfied(&self, required_lock_time: i64) -> bool {
        self.inner.is_lock_time_satisfied(required_lock_time)
    }

    fn is_sequence_satisfied(&self, required_sequence: i64) -> bool {
        self.inner.is_sequence_satisfied(required_sequence)
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        public_key: &[u8; X_ONLY_PUBLIC_KEY_BYTES],
        spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        let annex_hash = spend.annex_hash.as_ref().map_or(&[][..], |hash| &hash[..]);
        let (leaf_hash, separator) = match &spend.leaf {
            Some(leaf) => (
                &leaf.tapleaf_hash[..],
                leaf.code_separator_position.to_le_bytes(),
            ),
            None => (&[][..], [0; 4]),
        };
        let parts = [signature, public_key, annex_hash, leaf_hash, &separator];
        let identity = self.identity_of(CheckKind::Schnorr, &parts);
        if self.passed.holds(&identity) {
            return Ok(());
        }
        #[cfg(test)]
        self.passed.count_verified();
        self.inner
            .check_schnorr_signature(signature, public_key, spend)?;
        self.passed.add(identity);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_block_template::script_checks::verify_transaction_scripts;
    use bitcoin2050_primitives::{
        Hash256, OutPoint, SerializedAmount, TransactionInput, TransactionOutput, Txid, Witness,
    };
    use bitcoin2050_script::ScriptFlags;
    use bitcoin2050_script::sighash::{TaprootExtension, TapscriptLeaf};
    use secp256k1::{Keypair, schnorr};

    use super::*;
    use crate::mempool::Mempool;
    use crate::mempool::accept::Workspace;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::pre_checks::{CoinOrigin, SpentInput};
    use crate::script_signing::Keystore;
    use crate::script_signing::raw::{RawSigner, SpentCoins};
    use crate::test_mempool::{TestChain, bytes_of, context_on};
    use crate::wallet::keys::PrivateKey;
    use crate::wallet::script::{
        pay_to_public_key_hash, pay_to_taproot, pay_to_witness_public_key_hash,
    };

    const COIN_SATS: i64 = 10_000;
    const COINS_OF_EACH_KIND: usize = 4;
    const COIN_COUNT: usize = 3 * COINS_OF_EACH_KIND;
    const BLOCK_FLAGS: ScriptFlags = ScriptFlags::POST_TAPROOT;

    /// A payment that spends coins of one key: legacy, of witness version 0 and taproot ones by turns, each
    /// with its signature.
    struct SignedPayment {
        transaction: Transaction,
        spent_outputs: Vec<SpentOutput>,
    }

    impl SignedPayment {
        fn new() -> SignedPayment {
            let key = PrivateKey::from_bytes(&[5; 32], true).unwrap();
            let public_key = key.public_key();
            let key_hash = public_key.key_id().0;
            let kinds = [
                pay_to_public_key_hash(&key_hash),
                pay_to_witness_public_key_hash(&key_hash),
                pay_to_taproot(&public_key.x_only()),
            ];
            let mut coins = SpentCoins::new();
            let mut inputs = Vec::new();
            let mut spent_outputs = Vec::new();
            for (output_index, script_pubkey) in (0..).zip(kinds.iter().cycle()).take(COIN_COUNT) {
                let previous_output = OutPoint {
                    txid: Txid::from_hash(Hash256::from_bytes([6; 32])),
                    output_index,
                };
                let coin = TransactionOutput {
                    value: SerializedAmount(COIN_SATS),
                    script_pubkey: script_pubkey.clone().into(),
                };
                coins.insert(previous_output, coin);
                spent_outputs.push(SpentOutput {
                    amount_sats: COIN_SATS.unsigned_abs(),
                    script_pubkey: script_pubkey.clone(),
                });
                inputs.push(TransactionInput {
                    previous_output,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: Witness::default(),
                });
            }
            let mut transaction = Transaction {
                version: 2,
                inputs,
                outputs: vec![TransactionOutput {
                    value: SerializedAmount(COIN_SATS),
                    script_pubkey: kinds[1].clone().into(),
                }],
                lock_time: 0,
            };
            let mut keystore = Keystore::default();
            keystore.add_key(key);
            let signer = RawSigner {
                keystore: &keystore,
                coins: &coins,
                hash_type: 0,
                auxiliary: [0; 32],
            };
            assert!(signer.sign(&mut transaction).unwrap().is_empty());
            SignedPayment {
                transaction,
                spent_outputs,
            }
        }

        fn run(
            &self,
            flags: VerificationFlags,
            passed: &PassedSignatures,
        ) -> Result<InputCounts, InputRejection> {
            let verifier = SignatureVerifier::new();
            run_scripts(
                &verifier,
                &self.transaction,
                &self.spent_outputs,
                flags,
                passed,
            )
        }

        /// The verdict of the `block-template` crate, which verifies every signature each time.
        fn verdict_without_memory(&self, flags: VerificationFlags) -> Result<(), InputRejection> {
            let verifier = SignatureVerifier::new();
            verify_transaction_scripts(&verifier, &self.transaction, &self.spent_outputs, flags)
        }

        /// One bit of the signature of the input changed: it stays a signature, and signs nothing.
        fn with_wrong_signature_at(mut self, input_index: usize) -> SignedPayment {
            /// Past the lengths that begin a signature in DER, and in a script.
            const BYTE_OF_THE_SIGNATURE: usize = 20;
            let input = &mut self.transaction.inputs[input_index];
            let mut items = input.witness.to_items();
            match items.first_mut() {
                Some(signature) => signature[BYTE_OF_THE_SIGNATURE] ^= 1,
                None => input.script_sig[BYTE_OF_THE_SIGNATURE] ^= 1,
            }
            input.witness = Witness::from_items(items);
            self
        }

        fn workspace(&self) -> Workspace {
            let bytes = bytes_of(&self.transaction);
            let mut workspace = Workspace::new(self.transaction.clone(), bytes);
            for output in &self.spent_outputs {
                workspace.spent.push(SpentInput {
                    amount_sats: output.amount_sats,
                    script_pubkey: output.script_pubkey.clone(),
                    height: 1,
                    is_coinbase: false,
                    origin: CoinOrigin::Chain,
                });
            }
            workspace
        }
    }

    fn block_flags() -> VerificationFlags {
        VerificationFlags::from(BLOCK_FLAGS)
    }

    /// The admission of a payment, whole: its scripts run under both sets of rules, and as many signatures
    /// are verified as it has.
    #[test]
    fn derived_a_payment_admitted_has_each_signature_verified_once() {
        let workspace = SignedPayment::new().workspace();
        let chain = TestChain::with_coins(1);
        let mempool = Mempool::new(MempoolOptions::default());

        let passed_under = mempool.check_scripts(&workspace, context_on(&chain));

        assert!(passed_under.unwrap().is_some());
        assert_eq!(workspace.passed_signatures.verified_count(), COIN_COUNT);
    }

    #[test]
    fn inverse_the_rules_of_a_block_first_or_last_find_the_same_signatures() {
        let payment = SignedPayment::new();
        for (first, second) in [
            (VerificationFlags::STANDARD, block_flags()),
            (block_flags(), VerificationFlags::STANDARD),
        ] {
            let passed = PassedSignatures::default();

            assert!(payment.run(first, &passed).is_ok());
            assert!(payment.run(second, &passed).is_ok());

            assert_eq!(passed.verified_count(), COIN_COUNT);
        }
    }

    /// Whatever passed before it, a wrong signature is refused by both runs, at its own input.
    #[test]
    fn breaking_a_wrong_signature_is_never_taken_for_a_good_one() {
        for input_index in 0..COIN_COUNT {
            let good = SignedPayment::new();
            let passed = PassedSignatures::default();
            assert!(good.run(VerificationFlags::STANDARD, &passed).is_ok());

            let wrong = good.with_wrong_signature_at(input_index);

            for flags in [VerificationFlags::STANDARD, block_flags()] {
                let refused = wrong.run(flags, &passed).unwrap_err();
                assert_eq!(refused.input_index, input_index);
                assert_eq!(Err(refused), wrong.verdict_without_memory(flags));
            }
        }
    }

    /// Two coins of one key and one script differ by their place alone: the signature of the one, found good,
    /// says nothing of the other.
    #[test]
    fn breaking_a_signature_moved_to_another_input_is_refused() {
        let mut payment = SignedPayment::new();
        let passed = PassedSignatures::default();
        assert!(payment.run(VerificationFlags::STANDARD, &passed).is_ok());
        let kinds = COIN_COUNT / COINS_OF_EACH_KIND;
        for input_index in 0..kinds {
            let other = &payment.transaction.inputs[input_index + kinds];
            let (script_sig, witness) = (other.script_sig.clone(), other.witness.clone());
            let input = &mut payment.transaction.inputs[input_index];
            input.script_sig = script_sig;
            input.witness = witness;
        }

        let refused = payment.run(block_flags(), &passed).unwrap_err();

        assert_eq!(refused.input_index, 0);
        assert_eq!(Err(refused), payment.verdict_without_memory(block_flags()));
    }

    /// Everything that a signature was verified against counts: another key, another script or another version
    /// of the hash is another check.
    #[test]
    fn breaking_an_ecdsa_signature_found_good_is_not_good_for_anything_else() {
        /// The second coin is of witness version 0.
        const INPUT_INDEX: usize = 1;
        let payment = SignedPayment::new();
        let digests =
            TransactionDigests::new(&payment.transaction, &payment.spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let passed = PassedSignatures::default();
        let checker = RememberingChecker {
            inner: TransactionSignatureChecker::new(&verifier, &digests, INPUT_INDEX).unwrap(),
            input_index: INPUT_INDEX,
            passed: &passed,
        };
        let items = payment.transaction.inputs[INPUT_INDEX].witness.to_items();
        let (signature, public_key) = (&items[0], &items[1]);
        let script_code = &payment.spent_outputs[0].script_pubkey;
        let other_key = PrivateKey::from_bytes(&[7; 32], true).unwrap();
        let other_key = other_key.public_key().to_bytes();
        let is_valid = |tried_key: &[u8], tried_script: &[u8], version| {
            checker.is_valid_ecdsa_signature(signature, tried_key, tried_script, version)
        };

        assert!(is_valid(
            public_key,
            script_code,
            SignatureVersion::WitnessV0
        ));

        assert!(!is_valid(
            &other_key,
            script_code,
            SignatureVersion::WitnessV0
        ));
        assert!(!is_valid(public_key, &[0x51], SignatureVersion::WitnessV0));
        assert!(!is_valid(public_key, script_code, SignatureVersion::Legacy));
        assert_eq!(passed.verified_count(), 4);
    }

    #[test]
    fn breaking_a_schnorr_signature_found_good_is_not_good_for_anything_else() {
        /// The third coin is a taproot one.
        const INPUT_INDEX: usize = 2;
        let payment = SignedPayment::new();
        let digests =
            TransactionDigests::new(&payment.transaction, &payment.spent_outputs).unwrap();
        let verifier = SignatureVerifier::new();
        let passed = PassedSignatures::default();
        let checker = RememberingChecker {
            inner: TransactionSignatureChecker::new(&verifier, &digests, INPUT_INDEX).unwrap(),
            input_index: INPUT_INDEX,
            passed: &passed,
        };
        let key = PrivateKey::from_bytes(&[5; 32], true).unwrap();
        let output_key = key.public_key().x_only();
        let leaf = |leaf_byte: u8, code_separator_position| {
            Some(TapscriptLeaf {
                tapleaf_hash: [leaf_byte; 32],
                code_separator_position,
            })
        };
        let signed_leaf = leaf(8, 3);
        let extension = TaprootExtension {
            annex: None,
            leaf: signed_leaf,
        };
        let digest = digests.taproot(INPUT_INDEX, 0, &extension).unwrap().digest;
        let pair = Keypair::from_secret_key(key.secret());
        let signature = schnorr::sign_with_aux_rand(&digest, &pair, &[0; 32]).to_byte_array();
        let check = |annex_hash, tried_leaf| {
            let spend = TaprootSpendData {
                annex_hash,
                leaf: tried_leaf,
            };
            checker.check_schnorr_signature(&signature, &output_key, &spend)
        };

        assert_eq!(check(None, signed_leaf), Ok(()));

        for (annex_hash, other_leaf) in [
            (None, leaf(8, 4)),
            (None, leaf(9, 3)),
            (None, None),
            (Some([9; 32]), signed_leaf),
        ] {
            let verdict = check(annex_hash, other_leaf);
            assert_eq!(verdict, Err(ScriptError::SchnorrSignature));
        }
        assert_eq!(passed.verified_count(), 5);
    }

    #[test]
    fn neutral_the_verdict_on_a_good_payment_is_the_one_without_memory() {
        let payment = SignedPayment::new();
        for flags in [VerificationFlags::STANDARD, block_flags()] {
            let counts = payment.run(flags, &PassedSignatures::default()).unwrap();

            assert_eq!(usize::try_from(counts.verified_inputs), Ok(COIN_COUNT));
            assert_eq!(counts.uncovered_inputs, 0);
            assert_eq!(payment.verdict_without_memory(flags), Ok(()));
        }
    }

    #[test]
    fn breaking_coins_that_are_not_one_for_each_input_run_nothing() {
        let mut payment = SignedPayment::new();
        payment.spent_outputs.pop();

        let refused = payment.run(block_flags(), &PassedSignatures::default());

        assert_eq!(
            refused.unwrap_err().error,
            InputError::SpentOutputCount {
                input_count: COIN_COUNT,
                spent_output_count: COIN_COUNT - 1,
            }
        );
    }
}
