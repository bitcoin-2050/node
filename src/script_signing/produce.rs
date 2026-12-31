//! One input signed as far as the keys, the scripts and the signatures it already carries allow.

use bitcoin2050_script::sighash::TransactionDigests;

use super::data::{KeyHash, SignatureData};
use super::miniscript_signing::satisfy_with_miniscript;
use super::placeholder::ecdsa_placeholder;
use super::taproot::{TaprootSigning, taproot_witness};
use super::{KeyPair, Keystore};
use crate::rpc::script_display::{OutputType, solve};
use crate::wallet::hashes::{hash160, ripemd160};
use crate::wallet::script::{pay_to_public_key_hash, push_data, push_number};

/// `SIGHASH_ALL`, which a `SIGHASH_DEFAULT` request signs as before taproot.
const SIGHASH_ALL: i32 = 0x01;
/// The low byte of a hash type, appended to the signature.
const HASH_TYPE_BYTE_MASK: i32 = 0xff;
/// The byte `OP_1NEGATE` pushes.
const NEGATIVE_ONE_BYTE: u8 = 0x81;

/// Which hash a signature signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureVersion {
    /// The legacy hash.
    Base,
    /// The BIP143 hash.
    WitnessV0,
}

/// Where new signatures come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureSource {
    /// The private keys of the keystore.
    PrivateKeys,
    /// Nobody: bytes as long as a signature, whatever the key, to know what an input will weigh.
    Placeholders,
}

/// What signing one input needs.
pub(crate) struct Creator<'sign> {
    /// The transaction's hashes.
    pub(crate) digests: &'sign TransactionDigests<'sign>,
    /// The input signed.
    pub(crate) input_index: usize,
    /// The hash type asked.
    pub(crate) hash_type: i32,
    /// The keys and scripts to sign with.
    pub(crate) keystore: &'sign Keystore,
    /// Whether a taproot output is signed here.
    pub(crate) taproot: TaprootSigning,
    pub(crate) source: SignatureSource,
}

impl Creator<'_> {
    /// A new signature by the key of `key_hash` over `script_code`, checked with its public key: one made while a bit of the memory was wrong may tell
    /// something of the private key, and nobody gets it.
    fn new_signature(
        &self,
        key_hash: &KeyHash,
        script_code: &[u8],
        version: SignatureVersion,
    ) -> Option<Vec<u8>> {
        if self.source == SignatureSource::Placeholders {
            return Some(ecdsa_placeholder());
        }
        let KeyPair {
            private: key,
            public,
        } = self.keystore.keys.get(key_hash)?;
        if version == SignatureVersion::WitnessV0 && !key.is_compressed() {
            return None;
        }
        let hash_type = if self.hash_type == 0 {
            SIGHASH_ALL
        } else {
            self.hash_type
        };
        let hash = match version {
            SignatureVersion::Base => self
                .digests
                .legacy(self.input_index, script_code, hash_type),
            SignatureVersion::WitnessV0 => {
                self.digests
                    .segwit_v0(self.input_index, script_code, hash_type)
            }
        }
        .ok()?;
        let message = secp256k1::Message::from_digest(hash.digest);
        let signature = secp256k1::ecdsa::sign_low_r(message, key.secret());
        secp256k1::ecdsa::verify(&signature, message, public.inner()).ok()?;
        let mut bytes = signature.serialize_der().to_vec();
        bytes.push(u8::try_from(hash_type & HASH_TYPE_BYTE_MASK).unwrap_or(0));
        Some(bytes)
    }
}

/// The signature already known for the key, or a new one, then known.
pub(crate) fn create_signature(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    public_key: &[u8],
    script_code: &[u8],
    version: SignatureVersion,
) -> Option<Vec<u8>> {
    let key_hash = hash160(public_key);
    if let Some((_, known)) = data.signatures.get(&key_hash) {
        return Some(known.clone());
    }
    if let Some(origin) = creator.keystore.origins.get(&key_hash) {
        data.tell_key_path(public_key, origin);
    }
    let Some(signature) = creator.new_signature(&key_hash, script_code, version) else {
        data.missing.signatures.push(key_hash);
        return None;
    };
    data.signatures
        .insert(key_hash, (public_key.to_vec(), signature.clone()));
    Some(signature)
}

/// The key of a signature known, one met with where it comes from, or one of the keystore's.
pub(crate) fn public_key_of(
    creator: &Creator<'_>,
    data: &SignatureData,
    key_hash: &KeyHash,
) -> Option<Vec<u8>> {
    if let Some((public_key, _)) = data.signatures.get(key_hash) {
        return Some(public_key.clone());
    }
    if let Some(public_key) = data.named_key(key_hash) {
        return Some(public_key.to_vec());
    }
    if let Some(pair) = creator.keystore.keys.get(key_hash) {
        return Some(pair.public.to_bytes());
    }
    let public_key = creator.keystore.public_keys.get(key_hash)?;
    Some(public_key.to_bytes())
}

/// A script of the keystore, or the redeem or witness script the input carries, whichever has
/// `script_hash` as HASH160.
fn script_of(
    creator: &Creator<'_>,
    data: &SignatureData,
    script_hash: &KeyHash,
) -> Option<Vec<u8>> {
    if let Some(script) = creator.keystore.scripts.get(script_hash) {
        return Some(script.clone());
    }
    if hash160(&data.redeem_script) == *script_hash {
        return Some(data.redeem_script.clone());
    }
    if hash160(&data.witness_script) == *script_hash {
        return Some(data.witness_script.clone());
    }
    None
}

/// A script's type, whether a step solved it, and what it pushed.
pub(crate) struct Step {
    /// The script's type.
    pub(crate) output_type: OutputType,
    /// Whether it was solved.
    pub(crate) is_solved: bool,
    /// What it pushed, even unsolved (a multisig's partial signatures).
    pub(crate) pushes: Vec<Vec<u8>>,
}

/// One script's satisfaction.
fn sign_step(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    script: &[u8],
    version: SignatureVersion,
) -> Step {
    let output_type = solve(script);
    let (is_solved, pushes) = match &output_type {
        OutputType::NonStandard | OutputType::NullData | OutputType::WitnessUnknown { .. } => {
            (false, Vec::new())
        }
        OutputType::WitnessV1Taproot(output_key) => {
            match taproot_witness(creator, data, output_key) {
                Some(witness) => (true, witness),
                None => (false, Vec::new()),
            }
        }
        OutputType::Anchor => (true, Vec::new()),
        OutputType::PublicKey(public_key) => {
            match create_signature(creator, data, public_key, script, version) {
                Some(signature) => (true, vec![signature]),
                None => (false, Vec::new()),
            }
        }
        OutputType::PublicKeyHash(key_hash) => {
            sign_public_key_hash(creator, data, key_hash, script, version)
        }
        OutputType::ScriptHash(script_hash) => {
            if let Some(redeem_script) = script_of(creator, data, script_hash) {
                (true, vec![redeem_script])
            } else {
                data.missing.redeem_script = Some(*script_hash);
                (false, Vec::new())
            }
        }
        OutputType::Multisig { required, keys } => {
            let template = MultisigTemplate {
                required: *required,
                keys,
            };
            sign_multisig(creator, data, &template, script, version)
        }
        OutputType::WitnessV0KeyHash(key_hash) => (true, vec![key_hash.to_vec()]),
        OutputType::WitnessV0ScriptHash(program) => {
            // The keystore holds a witness script under its HASH160, the RIPEMD-160 of the program.
            if let Some(witness_script) = script_of(creator, data, &ripemd160(program)) {
                (true, vec![witness_script])
            } else {
                data.missing.witness_script = Some(*program);
                (false, Vec::new())
            }
        }
    };
    Step {
        output_type,
        is_solved,
        pushes,
    }
}

fn sign_public_key_hash(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    key_hash: &KeyHash,
    script: &[u8],
    version: SignatureVersion,
) -> (bool, Vec<Vec<u8>>) {
    let Some(public_key) = public_key_of(creator, data, key_hash) else {
        data.missing.public_keys.push(*key_hash);
        return (false, Vec::new());
    };
    match create_signature(creator, data, &public_key, script, version) {
        Some(signature) => (true, vec![signature, public_key]),
        None => (false, Vec::new()),
    }
}

/// A multisig's signatures required and keys, in the script's order.
struct MultisigTemplate<'script> {
    required: u8,
    keys: &'script [Vec<u8>],
}

/// `OP_0`, then a signature for each key with one known or made until enough. Every key is asked, so
/// that every signature possible is known. When some are missing, half of their places are filled with
/// empty pushes: the bytes that the network's software writes for a transaction half signed.
fn sign_multisig(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    template: &MultisigTemplate<'_>,
    script: &[u8],
    version: SignatureVersion,
) -> (bool, Vec<Vec<u8>>) {
    let wanted = usize::from(template.required).saturating_add(1);
    let mut pushes = vec![Vec::new()];
    for public_key in template.keys {
        let signature = create_signature(creator, data, public_key, script, version);
        if let Some(signature) = signature
            && pushes.len() < wanted
        {
            pushes.push(signature);
        }
    }
    let is_solved = pushes.len() == wanted;
    let missing = wanted.saturating_sub(pushes.len());
    pushes.resize(pushes.len().saturating_add(missing.div_ceil(2)), Vec::new());
    (is_solved, pushes)
}

/// The output script solved, then its redeem script, then its witness program; the input's
/// scriptSig and witness written into `data`.
pub(crate) fn produce_signature(
    creator: &Creator<'_>,
    script_pubkey: &[u8],
    data: &mut SignatureData,
) {
    if data.is_complete {
        return;
    }
    let mut step = sign_step(creator, data, script_pubkey, SignatureVersion::Base);
    let mut redeem_script = None;
    if step.is_solved && matches!(step.output_type, OutputType::ScriptHash(_)) {
        let subscript = step.pushes.first().cloned().unwrap_or_default();
        data.redeem_script.clone_from(&subscript);
        let inner = sign_step(creator, data, &subscript, SignatureVersion::Base);
        let is_nested_script_hash = matches!(inner.output_type, OutputType::ScriptHash(_));
        step = Step {
            is_solved: inner.is_solved && !is_nested_script_hash,
            ..inner
        };
        redeem_script = Some(subscript);
    }
    let mut script_pushes = witness_step(creator, data, step, redeem_script.is_some());
    if !data.is_witness {
        data.witness.clear();
    }
    if let Some(subscript) = redeem_script {
        script_pushes.push(subscript);
    }
    data.script_sig = push_all(&script_pushes);
}

/// The witness a step leads to, written into `data`; what stays for the scriptSig.
fn witness_step(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    step: Step,
    is_nested: bool,
) -> Vec<Vec<u8>> {
    match (&step.output_type, step.is_solved) {
        (OutputType::WitnessV0KeyHash(key_hash), true) => {
            let witness_script = pay_to_public_key_hash(key_hash);
            let inner = sign_step(creator, data, &witness_script, SignatureVersion::WitnessV0);
            data.witness = inner.pushes;
            data.is_witness = true;
            Vec::new()
        }
        (OutputType::WitnessV0ScriptHash(_), true) => {
            let witness_script = step.pushes.first().cloned().unwrap_or_default();
            data.witness = witness_script_stack(creator, data, &witness_script);
            data.is_witness = true;
            Vec::new()
        }
        (OutputType::WitnessV1Taproot(_), is_solved) if !is_nested => {
            data.is_witness = true;
            // Unsolved, the witness the input carries stays.
            if is_solved {
                data.witness = step.pushes;
            }
            Vec::new()
        }
        (OutputType::WitnessUnknown { .. }, true) => {
            data.is_witness = true;
            step.pushes
        }
        _ => step.pushes,
    }
}

/// A P2WSH input's witness: the witness script satisfied by the legacy solver, or failing that and
/// with nothing pushed, by Miniscript; then the script itself.
fn witness_script_stack(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    witness_script: &[u8],
) -> Vec<Vec<u8>> {
    data.witness_script = witness_script.to_vec();
    let inner = sign_step(creator, data, witness_script, SignatureVersion::WitnessV0);
    let is_refused_inner_type = matches!(
        inner.output_type,
        OutputType::ScriptHash(_)
            | OutputType::WitnessV0ScriptHash(_)
            | OutputType::WitnessV0KeyHash(_)
    );
    let is_solved = inner.is_solved && !is_refused_inner_type;
    let mut stack = inner.pushes;
    if !is_solved && stack.is_empty() {
        stack = satisfy_with_miniscript(creator, data, witness_script);
    }
    stack.push(witness_script.to_vec());
    stack
}

/// Every element pushed: an empty one as `OP_0`, 1 to 16 and -1 as their opcodes, the rest as data.
fn push_all(elements: &[Vec<u8>]) -> Vec<u8> {
    let mut script = Vec::new();
    for element in elements {
        match element.as_slice() {
            [] => push_number(&mut script, 0),
            [small @ 1..=16] => push_number(&mut script, i64::from(*small)),
            [NEGATIVE_ONE_BYTE] => push_number(&mut script, -1),
            data => push_data(&mut script, data),
        }
    }
    script
}
