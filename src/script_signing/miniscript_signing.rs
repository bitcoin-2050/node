//! The Miniscript satisfaction of a witness script, or of a leaf of a taproot output, that has none of
//! the simple forms.

use std::cell::RefCell;

use bitcoin2050_miniscript::{HashKind, Miniscript, Satisfier, ScriptContext};
use bitcoin2050_script::{SignatureChecker, SignatureVerifier, TransactionSignatureChecker};

use super::data::SignatureData;
use super::placeholder::PlaceholderChecker;
use super::produce::{Creator, SignatureSource, SignatureVersion, create_signature, public_key_of};
use super::taproot::leaf_signature;
#[cfg(test)]
use crate::tools::tx_tool::miniscript::STACKS_COMPARED;
use crate::tools::tx_tool::miniscript::is_public_key_encoding;

/// The bytes of the key of a leaf, which a compressed key has after its first one.
const X_ONLY_KEY_BYTES: usize = 32;

/// The script that is satisfied, and what its signatures sign of it.
#[derive(Debug, Clone, Copy)]
enum SignedScript<'script> {
    Witness(&'script [u8]),
    Leaf { leaf_hash: [u8; 32] },
}

/// What the keys, the signatures and the preimages of one input satisfy.
struct InputSatisfier<'sign, 'data> {
    creator: &'sign Creator<'sign>,
    data: RefCell<&'data mut SignatureData>,
    script: SignedScript<'sign>,
    verifier: SignatureVerifier,
}

impl Satisfier<Vec<u8>> for InputSatisfier<'_, '_> {
    fn sign(&self, public_key: &Vec<u8>) -> Option<Vec<u8>> {
        let mut data = self.data.borrow_mut();
        match self.script {
            SignedScript::Witness(witness_script) => create_signature(
                self.creator,
                &mut data,
                public_key,
                witness_script,
                SignatureVersion::WitnessV0,
            ),
            SignedScript::Leaf { leaf_hash } => {
                let key = public_key.as_slice().try_into().ok()?;
                leaf_signature(self.creator, &mut data, key, leaf_hash)
            }
        }
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.checks_lock(|checker| checker.is_lock_time_satisfied(i64::from(lock)))
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.checks_lock(|checker| checker.is_sequence_satisfied(i64::from(lock)))
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        let is_allowed = self.data.borrow().work.allows_comparisons(count);
        #[cfg(test)]
        if is_allowed {
            STACKS_COMPARED.set(STACKS_COMPARED.get() + count);
        }
        is_allowed
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        let data = self.data.borrow();
        let known = match kind {
            HashKind::Sha256 => &data.preimages.sha256,
            HashKind::Hash256 => &data.preimages.hash256,
            HashKind::Ripemd160 => &data.preimages.ripemd160,
            HashKind::Hash160 => &data.preimages.hash160,
        };
        known.get(hash).cloned()
    }
}

impl InputSatisfier<'_, '_> {
    /// The elements that satisfy `script`; `None` when it is not Miniscript, or when what is at hand does not satisfy it in a way that
    /// nobody else can change.
    fn satisfy(&self, script: &[u8]) -> Option<Vec<Vec<u8>>> {
        let context = match self.script {
            SignedScript::Witness(_) => ScriptContext::WitnessV0,
            SignedScript::Leaf { .. } => ScriptContext::Tapscript,
        };
        let read_key = |bytes: &[u8]| self.read_key(bytes);
        let key_of_hash = |hash: &[u8; 20]| self.key_of_hash(hash);
        // Why it is not Miniscript, or not satisfied, is told to nobody: the input is left as it is.
        let expression = Miniscript::from_script(script, context, read_key, key_of_hash).ok()?;
        expression.satisfy(self).ok()
    }

    fn read_key(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let is_key = match self.script {
            SignedScript::Witness(_) => is_public_key_encoding(bytes),
            SignedScript::Leaf { .. } => bytes.len() == X_ONLY_KEY_BYTES,
        };
        is_key.then(|| bytes.to_vec())
    }

    fn key_of_hash(&self, key_hash: &[u8; 20]) -> Option<Vec<u8>> {
        let public_key = public_key_of(self.creator, &self.data.borrow(), key_hash);
        if public_key.is_none() {
            let mut data = self.data.borrow_mut();
            data.missing.public_keys.push(*key_hash);
        }
        match self.script {
            SignedScript::Witness(_) => public_key,
            SignedScript::Leaf { .. } => {
                let x_only = public_key?.get(1..=X_ONLY_KEY_BYTES)?.to_vec();
                Some(x_only)
            }
        }
    }

    /// Whether a lock is open, asked of the input; every lock is, when the input is only measured.
    fn checks_lock(&self, is_open: impl Fn(&dyn SignatureChecker) -> bool) -> bool {
        if self.creator.source == SignatureSource::Placeholders {
            return is_open(&PlaceholderChecker);
        }
        let (digests, index) = (self.creator.digests, self.creator.input_index);
        TransactionSignatureChecker::new(&self.verifier, digests, index)
            .is_ok_and(|checker| is_open(&checker))
    }
}

/// The stack the Miniscript satisfaction leaves for `witness_script`: empty when the script is not
/// Miniscript or the node returns before touching the stack.
pub(crate) fn satisfy_with_miniscript(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    witness_script: &[u8],
) -> Vec<Vec<u8>> {
    let satisfier = InputSatisfier {
        creator,
        data: RefCell::new(data),
        script: SignedScript::Witness(witness_script),
        verifier: SignatureVerifier::new(),
    };
    satisfier.satisfy(witness_script).unwrap_or_default()
}

/// The elements that open `leaf`, the script of `leaf_hash`; `None` when it is not Miniscript, or when
/// what is at hand does not open it.
pub(super) fn open_leaf_with_miniscript(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    leaf: &[u8],
    leaf_hash: [u8; 32],
) -> Option<Vec<Vec<u8>>> {
    let satisfier = InputSatisfier {
        creator,
        data: RefCell::new(data),
        script: SignedScript::Leaf { leaf_hash },
        verifier: SignatureVerifier::new(),
    };
    satisfier.satisfy(leaf)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Transaction, Witness};
    use bitcoin2050_script::SpentOutput;
    use bitcoin2050_script::sighash::TransactionDigests;

    use super::*;
    use crate::script_signing::data::data_from_transaction;
    use crate::script_signing::produce::produce_signature;
    use crate::script_signing::taproot::TaprootSigning;
    use crate::script_signing::{EVEN_KEY_PREFIX, Keystore};
    use crate::wallet::descriptor::KeyOrigin;
    use crate::wallet::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, build_output};
    use crate::wallet::hashes::{hash160, sha256};
    use crate::wallet::keys::PrivateKey;
    use crate::wallet::keys::path::KeyPath;
    use crate::wallet::model::test_support::{foreign_script, payment};
    use crate::wallet::script::{
        OP_CHECKSIG, OP_CHECKSIGADD, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_NUMEQUAL,
        pay_to_taproot, push_data, push_number,
    };

    /// The key of BIP341 that nobody holds, so that only the leaf spends.
    const NOBODY: [u8; 32] = [
        0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a,
        0x5e, 0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80,
        0x3a, 0xc0,
    ];
    const PREIMAGE: [u8; 32] = [0x42; 32];
    const RELATIVE_LOCK_BLOCKS: u32 = 5;
    const LOCKED_SATS: u64 = 50_000;

    const OP_IF: u8 = 0x63;
    const OP_NOTIF: u8 = 0x64;
    const OP_ENDIF: u8 = 0x68;
    const OP_VERIFY: u8 = 0x69;
    const OP_TOALTSTACK: u8 = 0x6b;
    const OP_FROMALTSTACK: u8 = 0x6c;
    const OP_IFDUP: u8 = 0x73;
    const OP_SWAP: u8 = 0x7c;
    const OP_SIZE: u8 = 0x82;
    const OP_ADD: u8 = 0x93;
    const OP_SHA256: u8 = 0xa8;
    const OP_CHECKSIGVERIFY: u8 = 0xad;
    const OP_CHECKMULTISIG: u8 = 0xae;
    const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;

    fn private_key(number: u8) -> PrivateKey {
        PrivateKey::from_bytes(&[number; 32], true).unwrap()
    }

    fn x_only(number: u8) -> [u8; 32] {
        let compressed = private_key(number).public_key().to_bytes();
        compressed[1..].try_into().unwrap()
    }

    fn push_check(script: &mut Vec<u8>, key: u8, check: u8) {
        push_data(script, &x_only(key));
        script.push(check);
    }

    /// `or_d(multi_a(2,1,2,3),and_v(v:pkh(4),sha256(H)))`: two of three keys, or the fourth one with
    /// a secret.
    fn keys_or_a_secret() -> Vec<u8> {
        let mut script = Vec::new();
        push_check(&mut script, 1, OP_CHECKSIG);
        push_check(&mut script, 2, OP_CHECKSIGADD);
        push_check(&mut script, 3, OP_CHECKSIGADD);
        push_number(&mut script, 2);
        script.extend([OP_NUMEQUAL, OP_IFDUP, OP_NOTIF, OP_DUP, OP_HASH160]);
        push_data(&mut script, &hash160(&x_only(4)));
        script.extend([OP_EQUALVERIFY, OP_CHECKSIGVERIFY, OP_SIZE]);
        push_number(&mut script, 32);
        script.extend([OP_EQUALVERIFY, OP_SHA256]);
        push_data(&mut script, &sha256(&PREIMAGE));
        script.extend([OP_EQUAL, OP_ENDIF]);
        script
    }

    /// `thresh(2,pk(1),s:pk(2),a:dv:older(5))`: two of a key, another, and five blocks waited. `d:`
    /// counts for one here only because a leaf asks for an exact 1.
    fn two_of_a_key_another_and_time() -> Vec<u8> {
        let mut script = Vec::new();
        push_check(&mut script, 1, OP_CHECKSIG);
        script.push(OP_SWAP);
        push_check(&mut script, 2, OP_CHECKSIG);
        script.extend([OP_ADD, OP_TOALTSTACK, OP_DUP, OP_IF]);
        push_number(&mut script, i64::from(RELATIVE_LOCK_BLOCKS));
        script.extend([OP_CHECKSEQUENCEVERIFY, OP_VERIFY, OP_ENDIF]);
        script.extend([OP_FROMALTSTACK, OP_ADD]);
        push_number(&mut script, 2);
        script.push(OP_EQUAL);
        script
    }

    /// The spending of a coin locked by one leaf.
    struct LeafSpend {
        transaction: Transaction,
        coin: [SpentOutput; 1],
        keystore: Keystore,
        data: SignatureData,
    }

    impl LeafSpend {
        /// `leaf` spent by those who hold `keys`, `waited` blocks after the coin came.
        fn new(leaf: Vec<u8>, keys: &[u8], waited: u32) -> LeafSpend {
            let output = build_output(&NOBODY, &[(0, leaf)]).unwrap();
            let coin = [SpentOutput {
                amount_sats: LOCKED_SATS,
                script_pubkey: pay_to_taproot(&output.output_key),
            }];
            let mut transaction = payment(&[], &[(foreign_script(), 49_000)]);
            transaction.version = 2;
            transaction.inputs[0].sequence = waited;
            let mut keystore = Keystore::default();
            for key in keys {
                keystore.add_key(private_key(*key));
            }
            keystore.taproot_outputs.insert(output.output_key, output);
            LeafSpend {
                transaction,
                coin,
                keystore,
                data: SignatureData::default(),
            }
        }

        /// The fourth key, of which the leaf has only the hash, as a PSBT tells it to its signers.
        fn told_the_fourth_key(mut self) -> LeafSpend {
            let origin = KeyOrigin {
                fingerprint: [0; 4],
                path: KeyPath::default(),
            };
            let known_keys = &mut self.data.taproot.key_paths;
            known_keys.insert(x_only(4), (std::collections::BTreeSet::new(), origin));
            self
        }

        fn told_the_secret(mut self) -> LeafSpend {
            let digest = sha256(&PREIMAGE).to_vec();
            self.data.preimages.sha256.insert(digest, PREIMAGE.to_vec());
            self
        }

        /// The elements put before the leaf and its control block, and whether the rules of the network
        /// accept them.
        fn open(&mut self) -> (Vec<Vec<u8>>, bool) {
            let digests = TransactionDigests::new(&self.transaction, &self.coin).unwrap();
            let creator = Creator {
                digests: &digests,
                input_index: 0,
                hash_type: 0,
                keystore: &self.keystore,
                taproot: TaprootSigning::Signed { auxiliary: [7; 32] },
                source: SignatureSource::PrivateKeys,
            };
            produce_signature(&creator, &self.coin[0].script_pubkey, &mut self.data);
            let mut elements = std::mem::take(&mut self.data.witness);
            let mut signed = self.transaction.clone();
            signed.inputs[0].witness = Witness::from_items(&elements);
            let signed_digests = TransactionDigests::new(&signed, &self.coin).unwrap();
            let verdict = data_from_transaction(&signed_digests, 0, &self.coin[0].script_pubkey);
            elements.truncate(elements.len().saturating_sub(2));
            (elements, verdict.is_complete)
        }
    }

    fn lengths(elements: &[Vec<u8>]) -> Vec<usize> {
        elements.iter().map(Vec::len).collect()
    }

    /// `or_d(pk(1),pk(2))` with the first key in its 33 bytes, and `multi(1,1)`: a leaf has neither.
    #[test]
    fn breaking_what_only_another_kind_of_script_may_hold_is_not_opened() {
        let mut long_key = Vec::new();
        push_data(&mut long_key, &private_key(1).public_key().to_bytes());
        long_key.extend([OP_CHECKSIG, OP_IFDUP, OP_NOTIF]);
        push_check(&mut long_key, 2, OP_CHECKSIG);
        long_key.push(OP_ENDIF);
        let mut multi = Vec::new();
        push_number(&mut multi, 1);
        push_data(&mut multi, &x_only(1));
        push_number(&mut multi, 1);
        multi.push(OP_CHECKMULTISIG);

        for leaf in [long_key, multi] {
            let opened = LeafSpend::new(leaf, &[1, 2], 0).open();
            assert_eq!(opened, (Vec::new(), false));
        }
    }

    #[test]
    fn passing_a_leaf_opens_by_each_of_its_ways() {
        let by_two_keys = LeafSpend::new(keys_or_a_secret(), &[1, 3], 0)
            .told_the_fourth_key()
            .open();
        let by_the_secret = LeafSpend::new(keys_or_a_secret(), &[4], 0)
            .told_the_fourth_key()
            .told_the_secret()
            .open();
        let by_waiting = LeafSpend::new(two_of_a_key_another_and_time(), &[2], 5).open();
        let by_the_keys = LeafSpend::new(two_of_a_key_another_and_time(), &[1, 2], 0).open();

        assert_eq!(
            (lengths(&by_two_keys.0), by_two_keys.1),
            (vec![64, 0, 64], true)
        );
        assert_eq!(
            (lengths(&by_the_secret.0), by_the_secret.1),
            (vec![32, 64, 32, 0, 0, 0], true)
        );
        assert_eq!(
            (lengths(&by_waiting.0), by_waiting.1),
            (vec![1, 64, 0], true)
        );
        assert_eq!(
            (lengths(&by_the_keys.0), by_the_keys.1),
            (vec![0, 64, 64], true)
        );
    }

    /// One key short, a key of which only the hash is known, a secret nobody told, four blocks out of
    /// five, or no key at all: nothing is written, and the network refuses.
    #[test]
    fn breaking_a_leaf_that_lacks_something_stays_closed() {
        let closed = [
            LeafSpend::new(keys_or_a_secret(), &[2], 0)
                .told_the_fourth_key()
                .told_the_secret(),
            LeafSpend::new(keys_or_a_secret(), &[4], 0).told_the_secret(),
            LeafSpend::new(keys_or_a_secret(), &[1, 4], 0).told_the_fourth_key(),
            LeafSpend::new(two_of_a_key_another_and_time(), &[1], 4),
            LeafSpend::new(two_of_a_key_another_and_time(), &[], 5),
        ];

        for mut spend in closed {
            assert_eq!(spend.open(), (Vec::new(), false));
        }
    }

    /// A key of which the leaf has only the hash is named as missing, so that somebody can tell it, and only when it is.
    #[test]
    fn derived_the_hash_of_an_unknown_key_is_told_as_missing() {
        let missing_from = |mut spend: LeafSpend| {
            spend.open();
            spend.data.missing.public_keys
        };
        let unknown = LeafSpend::new(keys_or_a_secret(), &[4], 0);
        let known = LeafSpend::new(keys_or_a_secret(), &[4], 0).told_the_fourth_key();

        assert_eq!(missing_from(unknown), [hash160(&x_only(4))]);
        assert_eq!(missing_from(known), Vec::<[u8; 20]>::new());
    }

    /// `multi` belongs to witness scripts, and keys of 33 bytes too: a leaf that has them is not read.
    #[test]
    fn breaking_a_leaf_with_the_words_of_a_witness_script_is_not_opened() {
        const OP_CHECKMULTISIG: u8 = 0xae;
        let mut long_key = [EVEN_KEY_PREFIX; 33];
        long_key[1..].copy_from_slice(&x_only(1));
        let mut multi = Vec::new();
        push_number(&mut multi, 1);
        push_data(&mut multi, &long_key);
        push_number(&mut multi, 1);
        multi.push(OP_CHECKMULTISIG);
        let mut checked_long_key = Vec::new();
        push_data(&mut checked_long_key, &long_key);
        checked_long_key.extend([OP_CHECKSIGVERIFY]);
        push_check(&mut checked_long_key, 2, OP_CHECKSIG);

        for leaf in [multi, checked_long_key] {
            assert_eq!(LeafSpend::new(leaf, &[1, 2], 0).open(), (Vec::new(), false));
        }
    }

    /// A leaf nobody can open yet still gathers the signatures that its holders can give, for the next
    /// signer, who then finds them.
    #[test]
    fn inverse_two_signers_open_a_leaf_one_after_the_other() {
        let mut first = LeafSpend::new(keys_or_a_secret(), &[1], 0).told_the_fourth_key();
        assert_eq!(first.open(), (Vec::new(), false));
        assert_eq!(first.data.taproot.script_signatures.len(), 1);
        let mut second = LeafSpend::new(keys_or_a_secret(), &[2], 0);
        second.data = first.data;

        let (elements, is_accepted) = second.open();

        assert_eq!((lengths(&elements), is_accepted), (vec![0, 64, 64], true));
    }

    /// A leaf of keys alone gives the same witness by the short way and by the general one.
    #[test]
    fn neutral_a_leaf_of_keys_alone_is_opened_alike_by_both_ways() {
        let keys = [x_only(1), x_only(2), x_only(3)];
        let leaf = crate::wallet::script::multi_a(2, &keys);
        let mut spend = LeafSpend::new(leaf.clone(), &[1, 2, 3], 0);
        let (by_the_short_way, is_accepted) = spend.open();

        let digests = TransactionDigests::new(&spend.transaction, &spend.coin).unwrap();
        let creator = Creator {
            digests: &digests,
            input_index: 0,
            hash_type: 0,
            keystore: &spend.keystore,
            taproot: TaprootSigning::Signed { auxiliary: [7; 32] },
            source: SignatureSource::PrivateKeys,
        };
        let leaf_hash =
            crate::wallet::descriptor::taproot::leaf_hash(TAPSCRIPT_LEAF_VERSION, &leaf);
        let mut data = SignatureData::default();
        let by_the_general_way = open_leaf_with_miniscript(&creator, &mut data, &leaf, leaf_hash);

        assert!(is_accepted);
        assert_eq!(by_the_general_way, Some(by_the_short_way));
    }

    /// A coin that is only measured counts with full signatures, its locks open.
    #[test]
    fn derived_a_leaf_is_measured_with_the_witness_it_will_have() {
        let spend = LeafSpend::new(two_of_a_key_another_and_time(), &[], 0);
        let digests = TransactionDigests::new(&spend.transaction, &spend.coin).unwrap();
        let creator = Creator {
            digests: &digests,
            input_index: 0,
            hash_type: 0,
            keystore: &spend.keystore,
            taproot: TaprootSigning::Described,
            source: SignatureSource::Placeholders,
        };
        let leaf = two_of_a_key_another_and_time();
        let mut data = SignatureData::default();

        let measured = open_leaf_with_miniscript(&creator, &mut data, &leaf, [0; 32]).unwrap();

        assert_eq!(lengths(&measured), [1, 64, 0]);
    }
}
