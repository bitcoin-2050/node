//! What an input already carries, read.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use bitcoin2050_script::sighash::TransactionDigests;
use bitcoin2050_script::{
    InputScripts, ScriptError, SignatureChecker, SignatureVerifier, SignatureVersion,
    TaprootSpendData, TransactionSignatureChecker, VerificationFlags, X_ONLY_PUBLIC_KEY_BYTES,
    verify_script,
};

use super::EVEN_KEY_PREFIX;
use super::musig::MusigData;
use super::musig_shares::NonceTrouble;
use super::work::WorkLeft;
use crate::psbt::{KeyPaths, Preimages, TaprootKeyPaths, TaprootLeafScripts, TreeLeaf};
use crate::rpc::script_display::{OutputType, solve};
use crate::script_forms::pushes_before_a_failure;
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::hashes::hash160;

/// A key's HASH160, under which keys, scripts and signatures are found.
pub(crate) type KeyHash = [u8; 20];
/// The signatures known, by key: the key's bytes and the signature.
pub(crate) type KnownSignatures = BTreeMap<KeyHash, (Vec<u8>, Vec<u8>)>;

#[cfg(test)]
thread_local! {
    /// How many keys this thread hashed to find them again.
    pub(crate) static KEYS_HASHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many signatures this thread tried with a key, among those that a transaction carries.
    static SIGNATURES_TRIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The keys told with where they come from, by their hash, once one was asked for: a stranger may name thousands of keys, and give a script that
/// asks for thousands.
#[derive(Debug, Clone, Default)]
pub(crate) struct NamedKeys(OnceCell<BTreeMap<KeyHash, Vec<u8>>>);

/// What signing one input knows and leaves (`SignatureData`).
#[derive(Debug, Clone, Default)]
pub(crate) struct SignatureData {
    /// The input's scripts verify (`complete`).
    pub(crate) is_complete: bool,
    /// The input spends a witness program (`witness`).
    pub(crate) is_witness: bool,
    /// Its scriptSig.
    pub(crate) script_sig: Vec<u8>,
    /// Its witness stack.
    pub(crate) witness: Vec<Vec<u8>>,
    /// The P2SH redeem script found or used, empty if none.
    pub(crate) redeem_script: Vec<u8>,
    /// The P2WSH witness script found or used, empty if none.
    pub(crate) witness_script: Vec<u8>,
    /// The signatures that verify or were made, by key.
    pub(crate) signatures: KnownSignatures,
    /// The keys met and where they come from, for whoever signs next.
    pub(crate) key_paths: KeyPaths,
    /// The preimages the scripts may ask for.
    pub(crate) preimages: Preimages,
    /// What spends a taproot output.
    pub(crate) taproot: TaprootData,
    /// What was looked for and not found.
    pub(crate) missing: MissingData,
    pub(crate) named_keys: NamedKeys,
    /// What may still be computed for the payment.
    pub(crate) work: WorkLeft,
}

impl SignatureData {
    /// The key of `key_hash` among those told with where they come from. An x-only one, hashed alone, stands for the key whose Y is even.
    pub(crate) fn named_key(&self, key_hash: &KeyHash) -> Option<&[u8]> {
        let named_keys = self.named_keys.0.get_or_init(|| {
            let mut by_hash = BTreeMap::new();
            for x_only in self.taproot.key_paths.keys() {
                by_hash.insert(hash_of_key(x_only), with_even_y(x_only));
            }
            for public_key in self.key_paths.keys() {
                by_hash.insert(hash_of_key(public_key), public_key.clone());
            }
            by_hash
        });
        named_keys.get(key_hash).map(Vec::as_slice)
    }

    /// Tells once where `public_key` comes from.
    pub(crate) fn tell_key_path(&mut self, public_key: &[u8], origin: &KeyOrigin) {
        if self.key_paths.contains_key(public_key) {
            return;
        }
        self.key_paths.insert(public_key.to_vec(), origin.clone());
        if let Some(named_keys) = self.named_keys.0.get_mut() {
            named_keys.insert(hash_of_key(public_key), public_key.to_vec());
        }
    }

    /// Tells once where the x-only key `key` comes from.
    pub(crate) fn tell_taproot_key_path(&mut self, key: &[u8; 32], origin: &KeyOrigin) {
        let known = &mut self.taproot.key_paths;
        if known.contains_key(key) {
            return;
        }
        known.insert(*key, (BTreeSet::new(), origin.clone()));
        if let Some(named_keys) = self.named_keys.0.get_mut() {
            named_keys
                .entry(hash_of_key(key))
                .or_insert_with(|| with_even_y(key));
        }
    }

    /// Adds what `other`, read from the same input elsewhere, knows more. Whichever is complete is kept
    /// whole.
    pub(crate) fn merge(&mut self, other: SignatureData) {
        if self.is_complete {
            return;
        }
        if other.is_complete {
            *self = other;
            return;
        }
        if self.redeem_script.is_empty() {
            self.redeem_script = other.redeem_script;
        }
        if self.witness_script.is_empty() {
            self.witness_script = other.witness_script;
        }
        for (key_hash, signature) in other.signatures {
            self.signatures.entry(key_hash).or_insert(signature);
        }
    }
}

fn hash_of_key(key: &[u8]) -> KeyHash {
    #[cfg(test)]
    KEYS_HASHED.with(|hashed| hashed.set(hashed.get() + 1));
    hash160(key)
}

fn with_even_y(x_only: &[u8; 32]) -> Vec<u8> {
    [&[EVEN_KEY_PREFIX][..], x_only].concat()
}

/// What spends a taproot output: its tree as far as it is known, and the signatures.
#[derive(Debug, Clone, Default)]
pub(crate) struct TaprootData {
    /// The signature that spends by the key.
    pub(crate) key_signature: Vec<u8>,
    /// The signatures in a leaf, by key and leaf hash.
    pub(crate) script_signatures: BTreeMap<([u8; 32], [u8; 32]), Vec<u8>>,
    /// The keys that were asked for a signature in a leaf and have none, by key and leaf hash: a leaf may ask again and again.
    pub(crate) missing_script_signatures: BTreeSet<([u8; 32], [u8; 32])>,
    pub(crate) internal_key: Option<[u8; 32]>,
    pub(crate) merkle_root: Option<[u8; 32]>,
    pub(crate) leaf_scripts: TaprootLeafScripts,
    /// The whole tree, when the output is one of the keystore's.
    pub(crate) tree: Vec<TreeLeaf>,
    pub(crate) key_paths: TaprootKeyPaths,
    pub(crate) musig: MusigData,
    /// The keys that make others together and whose origin the keystore tells.
    pub(super) known_participants: BTreeMap<[u8; 32], KeyOrigin>,
    /// Where keys come from, as the keystore knows it: it serves here before what the input says, and is written nowhere.
    pub(super) known_origins: BTreeMap<[u8; 32], KeyOrigin>,
}

impl TaprootData {
    /// Where the key `x_only` comes from: as the keystore knows it first, then as the input says, when that is something else. Anybody may have
    /// written the second one.
    pub(super) fn origins_of(&self, x_only: &[u8; 32]) -> impl Iterator<Item = &KeyOrigin> {
        let known = self.known_origins.get(x_only);
        let told = self.key_paths.get(x_only);
        let told = told.map(|(_leaf_hashes, origin)| origin);
        known
            .into_iter()
            .chain(told.filter(|told| Some(*told) != known))
    }
}

/// What an input still needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MissingData {
    /// The hashes of public keys nobody gave.
    pub(crate) public_keys: Vec<KeyHash>,
    /// The hashes of the keys that have not signed.
    pub(crate) signatures: Vec<KeyHash>,
    pub(crate) redeem_script: Option<KeyHash>,
    pub(crate) witness_script: Option<[u8; 32]>,
    /// Why this wallet does not take its part in a signature that several make.
    pub(crate) nonce_trouble: Option<NonceTrouble>,
}

/// The transaction's checker, which also remembers each ECDSA signature that verifies, by its key.
pub(crate) struct ExtractingChecker<'checker, 'transaction> {
    inner: TransactionSignatureChecker<'checker, 'transaction>,
    signatures: RefCell<KnownSignatures>,
}

impl<'checker, 'transaction> ExtractingChecker<'checker, 'transaction> {
    /// The checker of input `input_index`, `None` when the input does not exist.
    #[must_use]
    pub(crate) fn new(
        verifier: &'checker SignatureVerifier,
        digests: &'checker TransactionDigests<'transaction>,
        input_index: usize,
    ) -> Option<Self> {
        let inner = TransactionSignatureChecker::new(verifier, digests, input_index).ok()?;
        Some(ExtractingChecker {
            inner,
            signatures: RefCell::new(KnownSignatures::new()),
        })
    }

    /// The signatures that verified, the first one of each key kept (`emplace`).
    #[must_use]
    pub(crate) fn into_signatures(self) -> KnownSignatures {
        self.signatures.into_inner()
    }
}

impl SignatureChecker for ExtractingChecker<'_, '_> {
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        script_code: &[u8],
        version: SignatureVersion,
    ) -> bool {
        #[cfg(test)]
        SIGNATURES_TRIED.with(|tried| tried.set(tried.get() + 1));
        let is_valid =
            self.inner
                .is_valid_ecdsa_signature(signature, public_key, script_code, version);
        if is_valid {
            self.signatures
                .borrow_mut()
                .entry(hash160(public_key))
                .or_insert_with(|| (public_key.to_vec(), signature.to_vec()));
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
        self.inner
            .check_schnorr_signature(signature, public_key, spend)
    }
}

/// The input's scripts as signing finds them: complete if they verify under the standard flags.
#[must_use]
pub(crate) fn data_from_transaction(
    digests: &TransactionDigests<'_>,
    input_index: usize,
    script_pubkey: &[u8],
) -> SignatureData {
    let Some(input) = digests.transaction().inputs.get(input_index) else {
        return SignatureData::default();
    };
    let mut data = SignatureData {
        script_sig: input.script_sig.clone(),
        witness: input.witness.to_items(),
        ..SignatureData::default()
    };
    let verifier = SignatureVerifier::new();
    let Some(checker) = ExtractingChecker::new(&verifier, digests, input_index) else {
        return data;
    };
    let scripts = InputScripts {
        script_sig: &data.script_sig,
        script_pubkey,
        witness: &data.witness,
    };
    let verdict = verify_script(&verifier, &scripts, VerificationFlags::STANDARD, &checker);
    if verdict.is_ok() {
        data.is_complete = true;
        data.signatures = checker.into_signatures();
        return data;
    }
    let found = found_scripts(&mut data, script_pubkey);
    if let OutputType::Multisig { keys, .. } = solve(&found.script) {
        match_multisig_signatures(&checker, &found, &keys);
    }
    data.signatures = checker.into_signatures();
    data
}

/// The script whose signatures the input carries, the stack they sit on, and the hash they sign.
struct FoundScripts {
    script: Vec<u8>,
    stack: Vec<Vec<u8>>,
    version: SignatureVersion,
}

/// The redeem and witness scripts at the top of the input's stacks, recorded in `data`.
fn found_scripts(data: &mut SignatureData, script_pubkey: &[u8]) -> FoundScripts {
    let mut script_stack = pushes_before_a_failure(&data.script_sig);
    let mut witness_stack = data.witness.clone();
    let mut script = script_pubkey.to_vec();
    let mut version = SignatureVersion::Legacy;
    if matches!(solve(&script), OutputType::ScriptHash(_))
        && let Some(redeem_script) = script_stack.pop_if(|top| !top.is_empty())
    {
        data.redeem_script.clone_from(&redeem_script);
        script = redeem_script;
    }
    if matches!(solve(&script), OutputType::WitnessV0ScriptHash(_))
        && let Some(witness_script) = witness_stack.pop_if(|top| !top.is_empty())
    {
        data.witness_script.clone_from(&witness_script);
        script = witness_script;
        script_stack = std::mem::take(&mut witness_stack);
        version = SignatureVersion::WitnessV0;
    }
    FoundScripts {
        script,
        stack: script_stack,
        version,
    }
}

/// Each element of the stack matched to the first key at or after the last one matched that has a
/// signature already or that it signs for. Only those that the multisig reads are looked at: one for each key at most, and the one it ignores.
fn match_multisig_signatures(
    checker: &ExtractingChecker<'_, '_>,
    found: &FoundScripts,
    keys: &[Vec<u8>],
) {
    let mut first_candidate = 0;
    let most_read = keys.len().saturating_add(1);
    let unread_count = found.stack.len().saturating_sub(most_read);
    for signature in found.stack.iter().skip(unread_count) {
        let candidates = keys.iter().enumerate().skip(first_candidate);
        for (key_position, public_key) in candidates {
            let is_known = checker
                .signatures
                .borrow()
                .contains_key(&hash160(public_key));
            let is_match = is_known
                || checker.is_valid_ecdsa_signature(
                    signature,
                    public_key,
                    &found.script,
                    found.version,
                );
            if is_match {
                first_candidate = key_position.saturating_add(1);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Witness;
    use bitcoin2050_script::sighash::SpentOutput;

    use super::*;
    use crate::script_signing::Keystore;
    use crate::script_signing::produce::{Creator, SignatureSource, produce_signature};
    use crate::script_signing::taproot::TaprootSigning;
    use crate::wallet::keys::PrivateKey;
    use crate::wallet::keys::path::KeyPath;
    use crate::wallet::model::test_support::{foreign_script, payment};
    use crate::wallet::script::{multisig, pay_to_witness_script_hash};

    fn origin() -> KeyOrigin {
        KeyOrigin {
            fingerprint: [3; 4],
            path: KeyPath::default(),
        }
    }

    /// A key told while the input is signed is found as one told before the first question.
    #[test]
    fn neutral_a_key_told_after_the_first_question_is_found_too() {
        let x_only = [5; 32];
        let compressed = [&[3][..], &[6; 32]].concat();
        let mut data = SignatureData::default();
        assert_eq!(data.named_key(&hash160(&x_only)), None);

        data.tell_taproot_key_path(&x_only, &origin());
        data.tell_key_path(&compressed, &origin());

        let with_even_y = [&[2][..], &x_only].concat();
        assert_eq!(data.named_key(&hash160(&x_only)), Some(&with_even_y[..]));
        assert_eq!(data.named_key(&hash160(&compressed)), Some(&compressed[..]));
        let asked_again = SignatureData {
            named_keys: NamedKeys::default(),
            ..data.clone()
        };
        for key_hash in [hash160(&x_only), hash160(&compressed), [0; 20]] {
            assert_eq!(asked_again.named_key(&key_hash), data.named_key(&key_hash));
        }
    }

    /// A coin that two of twenty keys spend, signed by the last of them alone.
    struct MultisigSpend {
        coin: [SpentOutput; 1],
        /// The element that a multisig ignores, the signature, the place of the other one, then the script.
        witness: Vec<Vec<u8>>,
        signer: KeyHash,
    }

    impl MultisigSpend {
        fn signed() -> MultisigSpend {
            let keys = (1..=20).map(|byte| PrivateKey::from_bytes(&[byte; 32], true).unwrap());
            let keys: Vec<PrivateKey> = keys.collect();
            let public_keys: Vec<_> = keys.iter().map(PrivateKey::public_key).collect();
            let script = multisig(2, &public_keys);
            let coin = [SpentOutput {
                amount_sats: 50_000,
                script_pubkey: pay_to_witness_script_hash(&script),
            }];
            let mut keystore = Keystore::default();
            keystore.add_script(script);
            keystore.add_bare_key(keys[19].clone());
            let transaction = payment(&[], &[(foreign_script(), 49_000)]);
            let digests = TransactionDigests::new(&transaction, &coin).unwrap();
            let creator = Creator {
                digests: &digests,
                input_index: 0,
                hash_type: 1,
                keystore: &keystore,
                taproot: TaprootSigning::Refused,
                source: SignatureSource::PrivateKeys,
            };
            let mut data = SignatureData::default();
            produce_signature(&creator, &coin[0].script_pubkey, &mut data);
            MultisigSpend {
                coin,
                witness: data.witness,
                signer: hash160(&public_keys[19].to_bytes()),
            }
        }

        /// What is read of the coin's spending with `front` before its witness, and how many signatures were tried.
        fn read_behind(&self, front: Vec<Vec<u8>>) -> (SignatureData, usize) {
            let mut transaction = payment(&[], &[(foreign_script(), 49_000)]);
            let witness = [front, self.witness.clone()].concat();
            transaction.inputs[0].witness = Witness::from_items(witness);
            let digests = TransactionDigests::new(&transaction, &self.coin).unwrap();
            let tried_before = SIGNATURES_TRIED.with(std::cell::Cell::get);
            let data = data_from_transaction(&digests, 0, &self.coin[0].script_pubkey);
            let tried = SIGNATURES_TRIED.with(std::cell::Cell::get) - tried_before;
            (data, tried)
        }
    }

    /// A witness may be as long as the transaction: only what the multisig reads of it is tried with its keys.
    #[test]
    fn breaking_thousands_of_signatures_before_a_multisig_are_not_tried() {
        const WELL_FORMED: [u8; 9] = [0x30, 6, 2, 1, 1, 2, 1, 1, 1];
        let spend = MultisigSpend::signed();

        let (data, tried) = spend.read_behind(vec![WELL_FORMED.to_vec(); 3_000]);

        assert!(!data.is_complete);
        assert_eq!(data.signatures.keys().collect::<Vec<_>>(), [&spend.signer]);
        // The script itself tries its twenty keys, then each of the twenty-one elements that it may read.
        assert!(tried <= 20 + 21 * 20, "{tried}");
    }

    #[test]
    fn neutral_a_multisig_with_little_before_it_is_read_as_before() {
        let spend = MultisigSpend::signed();

        for front in [Vec::new(), vec![vec![1]], vec![vec![1]; 17]] {
            let (data, _tried) = spend.read_behind(front);

            assert_eq!(data.signatures.keys().collect::<Vec<_>>(), [&spend.signer]);
        }
    }
}
