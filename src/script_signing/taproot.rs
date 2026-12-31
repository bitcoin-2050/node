//! A taproot output signed: by its internal key tweaked, else by its output key itself, else in the
//! leaf that makes the smallest witness (BIP341, BIP342).

use bitcoin2050_script::sighash::{TaprootExtension, TapscriptLeaf};

use super::Keystore;
use super::data::SignatureData;
use super::miniscript_signing::open_leaf_with_miniscript;
use super::musig::{JoinedPlace, aggregate_keys_leading_to, joined_signature, take_part};
use super::placeholder::schnorr_placeholder;
use super::produce::{Creator, SignatureSource};
use super::signing_pair::TaprootSigner;
use crate::psbt::{ControlBlock, NO_LEAF, TreeLeaf};
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::descriptor::taproot::{
    TAPSCRIPT_LEAF_VERSION, TaprootOutput, leaf_hash, tap_tweak,
};
use crate::wallet::spend::taproot_signing::{LeafTemplate, NO_CODE_SEPARATOR, control_block};

/// Whether taproot outputs are signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaprootSigning {
    /// They are left as they are.
    Refused,
    /// A coin of the transaction is unknown: nothing can be signed, but what the signers need is
    /// still told.
    Described,
    /// Signed, with these bytes for the signatures of one key (BIP340), where any would do. The nonces of a signature that several make have their
    /// own randomness, which nobody chooses: see [`super::musig_shares::PaymentNonces::new_nonce`].
    Signed { auxiliary: [u8; 32] },
}

/// What a signature is made for.
#[derive(Debug, Clone, Copy)]
enum SignedPlace<'tree> {
    /// The key path, the internal key tweaked by the root of the tree.
    InternalKey {
        merkle_root: Option<&'tree [u8; 32]>,
    },
    /// The key path, the output key as it is.
    OutputKey,
    /// A leaf.
    Leaf { leaf_hash: [u8; 32] },
}

/// The witness that spends `output_key`, as far as the keys and signatures at hand allow; what they
/// teach the next signer is written into `data`.
pub(super) fn taproot_witness(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    output_key: &[u8; 32],
) -> Option<Vec<Vec<u8>>> {
    if creator.taproot == TaprootSigning::Refused {
        return None;
    }
    if let Some(output) = creator.keystore.taproot_outputs.get(output_key) {
        learn_tree(data, output);
    }
    learn_aggregate_keys(data, creator.keystore);
    let internal_key = data.taproot.internal_key;
    for key in internal_key.iter().chain([output_key]) {
        tell_origin(creator, data, key);
    }
    if data.taproot.key_signature.is_empty()
        && let Some(signature) = key_path_signature(creator, data, output_key)
    {
        data.taproot.key_signature = signature;
    }
    if data.taproot.key_signature.is_empty() {
        tell_every_participant(data);
        let merkle_root = data.taproot.merkle_root;
        if let Some(internal_key) = internal_key {
            let merkle_root = merkle_root.as_ref();
            take_part_in(
                creator,
                data,
                &internal_key,
                SignedPlace::InternalKey { merkle_root },
            );
        }
        take_part_in(creator, data, output_key, SignedPlace::OutputKey);
    }
    if !data.taproot.key_signature.is_empty() {
        return Some(vec![data.taproot.key_signature.clone()]);
    }
    smallest_leaf_witness(creator, data)
}

/// Adds the keystore's tree to what the input already told; what it told is kept.
fn learn_tree(data: &mut SignatureData, output: &TaprootOutput) {
    let known = &mut data.taproot;
    known.internal_key.get_or_insert(output.internal_key);
    if known.merkle_root.is_none() {
        known.merkle_root = output.merkle_root;
    }
    known.tree.clear();
    for leaf in &output.leaves {
        let control_block = ControlBlock(control_block(output, leaf));
        known
            .leaf_scripts
            .entry((leaf.script.clone(), TAPSCRIPT_LEAF_VERSION))
            .or_default()
            .insert(control_block);
        known.tree.push(TreeLeaf {
            depth: u8::try_from(leaf.merkle_branch.len()).unwrap_or(u8::MAX),
            leaf_version: TAPSCRIPT_LEAF_VERSION,
            script: leaf.script.clone(),
        });
    }
}

/// Adds the keys that the keystore knows as made by several to those that the input told. Of a key that it knows, its own list of those who make it
/// is the right one, whatever the input says of it.
fn learn_aggregate_keys(data: &mut SignatureData, keystore: &Keystore) {
    let told = &mut data.taproot.musig.participants;
    for (aggregate, participants) in &keystore.aggregate_keys {
        told.insert(*aggregate, participants.clone());
    }
    data.taproot.known_participants = keystore.known_participants(told);
}

/// Where the keys come from that make others together, for those who sign with them by the key path.
fn tell_every_participant(data: &mut SignatureData) {
    let known = std::mem::take(&mut data.taproot.known_participants);
    for (participant, origin) in &known {
        data.tell_taproot_key_path(participant, origin);
    }
    data.taproot.known_participants = known;
}

/// Where the keys come from that make `key` together, each told with the leaf of `leaf_hash`, which asks for it.
fn tell_participants_in_leaf(data: &mut SignatureData, key: &[u8; 32], leaf_hash: [u8; 32]) {
    if data.taproot.known_participants.is_empty() {
        return;
    }
    let known = std::mem::take(&mut data.taproot.known_participants);
    for aggregate_key in aggregate_keys_leading_to(data, key) {
        let told = data.taproot.musig.participants.get(&aggregate_key);
        let participants = told.map_or(&[][..], Vec::as_slice);
        // Every leaf may ask for the same long list.
        if !data.work.allows_searches(participants.len()) {
            break;
        }
        let mut own: Vec<([u8; 32], &KeyOrigin)> = Vec::new();
        for [_parity, x_only @ ..] in participants {
            if let Some(origin) = known.get(x_only) {
                own.push((*x_only, origin));
            }
        }
        for (participant, origin) in own {
            data.tell_taproot_key_path(&participant, origin);
            if let Some((leaf_hashes, _)) = data.taproot.key_paths.get_mut(&participant) {
                leaf_hashes.insert(leaf_hash);
            }
        }
    }
    data.taproot.known_participants = known;
}

/// Where `key` comes from, told once when the keystore wants it told, and kept here in any case.
fn tell_origin(creator: &Creator<'_>, data: &mut SignatureData, key: &[u8; 32]) {
    let told = creator.keystore.origin_of_x_only(key);
    if let Some(origin) = told {
        data.tell_taproot_key_path(key, origin);
    }
    let known = told.or_else(|| creator.keystore.hidden_origin_of_x_only(key));
    if let Some(origin) = known {
        let known_origins = &mut data.taproot.known_origins;
        known_origins.entry(*key).or_insert_with(|| origin.clone());
    }
}

fn key_path_signature(
    creator: &Creator<'_>,
    data: &SignatureData,
    output_key: &[u8; 32],
) -> Option<Vec<u8>> {
    let place = SignedPlace::InternalKey {
        merkle_root: data.taproot.merkle_root.as_ref(),
    };
    let by_internal_key = data
        .taproot
        .internal_key
        .and_then(|internal_key| signature_by(creator, data, &internal_key, place));
    by_internal_key.or_else(|| signature_by(creator, data, output_key, SignedPlace::OutputKey))
}

#[cfg(test)]
thread_local! {
    /// How many leaves this thread looked into.
    pub(crate) static LEAVES_LOOKED_INTO: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Every leaf signed as far as it goes, then the smallest whole witness. Nothing more is looked into once the work allowed is done.
fn smallest_leaf_witness(creator: &Creator<'_>, data: &mut SignatureData) -> Option<Vec<Vec<u8>>> {
    let mut smallest: Option<(usize, Vec<Vec<u8>>)> = None;
    data.taproot.missing_script_signatures.clear();
    let leaves = data.taproot.leaf_scripts.clone();
    for ((script, leaf_version), control_blocks) in leaves {
        if leaf_version != TAPSCRIPT_LEAF_VERSION {
            continue;
        }
        if data.work.is_over() {
            return None;
        }
        #[cfg(test)]
        LEAVES_LOOKED_INTO.with(|looked_into| looked_into.set(looked_into.get() + 1));
        let Some(mut witness) = leaf_elements(creator, data, &script) else {
            continue;
        };
        let Some(control_block) = control_blocks.first() else {
            continue;
        };
        witness.push(script);
        witness.push(control_block.0.clone());
        let size_bytes = serialized_bytes(&witness);
        let is_smaller = smallest
            .as_ref()
            .is_none_or(|(kept_bytes, _kept)| size_bytes < *kept_bytes);
        if is_smaller {
            smallest = Some((size_bytes, witness));
        }
    }
    smallest.map(|(_size_bytes, witness)| witness)
}

/// The elements that open a leaf.
fn leaf_elements(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    script: &[u8],
) -> Option<Vec<Vec<u8>>> {
    let leaf_hash = leaf_hash(TAPSCRIPT_LEAF_VERSION, script);
    match LeafTemplate::read_from(script) {
        Some(template) => signatures_of(creator, data, &template, leaf_hash),
        None => open_leaf_with_miniscript(creator, data, script, leaf_hash),
    }
}

/// What a leaf of keys alone takes, the last key's first: a signature of as many keys as it asks, and
/// an empty element for each of the others.
fn signatures_of(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    template: &LeafTemplate,
    leaf_hash: [u8; 32],
) -> Option<Vec<Vec<u8>>> {
    let mut missing = template.required;
    let mut elements = Vec::with_capacity(template.keys.len());
    for key in template.keys.iter().rev() {
        // Every key is asked, so that the next signer has every signature possible.
        let signature = leaf_signature(creator, data, key, leaf_hash);
        match signature {
            Some(signature) if missing > 0 => {
                missing -= 1;
                elements.push(signature);
            }
            Some(_) | None => elements.push(Vec::new()),
        }
    }
    (missing == 0).then_some(elements)
}

/// The signature of `key` in a leaf: known, or made and then known.
pub(super) fn leaf_signature(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    key: &[u8; 32],
    leaf_hash: [u8; 32],
) -> Option<Vec<u8>> {
    tell_origin(creator, data, key);
    if creator.keystore.origin_of_x_only(key).is_some()
        && let Some((leaf_hashes, _)) = data.taproot.key_paths.get_mut(key)
    {
        leaf_hashes.insert(leaf_hash);
    }
    let place = (*key, leaf_hash);
    if let Some(known) = data.taproot.script_signatures.get(&place) {
        return Some(known.clone());
    }
    if data.taproot.missing_script_signatures.contains(&place) {
        return None;
    }
    let signature = signature_by(creator, data, key, SignedPlace::Leaf { leaf_hash });
    if creator.keystore.key_of_x_only(key).is_none() {
        tell_participants_in_leaf(data, key, leaf_hash);
        if signature.is_none() {
            take_part_in(creator, data, key, SignedPlace::Leaf { leaf_hash });
        }
    }
    if let Some(signature) = &signature {
        let known = &mut data.taproot.script_signatures;
        known.insert(place, signature.clone());
    } else {
        data.taproot.missing_script_signatures.insert(place);
    }
    signature
}

/// A signature by `key`: made with its private key, or joined from the shares of those who hold it
/// together.
fn signature_by(
    creator: &Creator<'_>,
    data: &SignatureData,
    key: &[u8; 32],
    place: SignedPlace<'_>,
) -> Option<Vec<u8>> {
    new_signature(creator, key, place).or_else(|| shared_signature(creator, data, key, place))
}

/// The hash type of taproot signatures and the hash they sign.
fn digest_for(creator: &Creator<'_>, place: SignedPlace<'_>) -> Option<(u8, [u8; 32])> {
    let leaf = match place {
        SignedPlace::InternalKey { .. } | SignedPlace::OutputKey => None,
        SignedPlace::Leaf { leaf_hash } => Some(TapscriptLeaf {
            tapleaf_hash: leaf_hash,
            code_separator_position: NO_CODE_SEPARATOR,
        }),
    };
    let hash_type = u8::try_from(creator.hash_type).ok()?;
    let extension = TaprootExtension { annex: None, leaf };
    let digest = creator
        .digests
        .taproot(creator.input_index, hash_type, &extension)
        .ok()?;
    Some((hash_type, digest.digest))
}

/// `signature`, its hash type behind it unless it is the default one.
fn with_hash_type(signature: [u8; 64], hash_type: u8) -> Vec<u8> {
    let mut bytes = signature.to_vec();
    if hash_type != 0 {
        bytes.push(hash_type);
    }
    bytes
}

/// A Schnorr signature by the private key of `key`.
fn new_signature(creator: &Creator<'_>, key: &[u8; 32], place: SignedPlace<'_>) -> Option<Vec<u8>> {
    if creator.source == SignatureSource::Placeholders {
        return Some(schnorr_placeholder());
    }
    let TaprootSigning::Signed { auxiliary } = creator.taproot else {
        return None;
    };
    let signer = TaprootSigner {
        private_key: creator.keystore.key_of_x_only(key)?,
        x_only: key,
        tweak: match place {
            SignedPlace::InternalKey { merkle_root } => Some(tap_tweak(key, merkle_root)),
            SignedPlace::OutputKey | SignedPlace::Leaf { .. } => None,
        },
    };
    let (hash_type, digest) = digest_for(creator, place)?;
    let signature = signer.sign(&digest, &auxiliary)?;
    Some(with_hash_type(signature, hash_type))
}

/// What a signature that several make is for.
fn joined_place<'key>(key: &'key [u8; 32], place: SignedPlace<'_>) -> JoinedPlace<'key> {
    let (taproot_tweak, leaf_hash) = match place {
        SignedPlace::InternalKey { merkle_root } => (Some(tap_tweak(key, merkle_root)), NO_LEAF),
        SignedPlace::OutputKey => (None, NO_LEAF),
        SignedPlace::Leaf { leaf_hash } => (None, leaf_hash),
    };
    JoinedPlace {
        key,
        taproot_tweak,
        leaf_hash,
    }
}

/// The part of the keystore in a signature by `key` that several make together: its nonces, or its partial signatures.
fn take_part_in(
    creator: &Creator<'_>,
    data: &mut SignatureData,
    key: &[u8; 32],
    place: SignedPlace<'_>,
) {
    // A placeholder stands for any signature: there is nothing to share.
    let is_signing = creator.source == SignatureSource::PrivateKeys;
    if !matches!(creator.taproot, TaprootSigning::Signed { .. }) {
        return;
    }
    if let (true, Some((_hash_type, digest))) = (is_signing, digest_for(creator, place)) {
        let joined = joined_place(key, place);
        take_part(data, creator.keystore, joined, &digest);
    }
}

/// The signature that the holders of `key` made together, once all their shares are there.
fn shared_signature(
    creator: &Creator<'_>,
    data: &SignatureData,
    key: &[u8; 32],
    place: SignedPlace<'_>,
) -> Option<Vec<u8>> {
    // Without every coin there is no hash to sign: a share could not be checked.
    if !matches!(creator.taproot, TaprootSigning::Signed { .. }) {
        return None;
    }
    let (hash_type, digest) = digest_for(creator, place)?;
    let signature = joined_signature(data, joined_place(key, place), &digest)?;
    Some(with_hash_type(signature, hash_type))
}

/// The bytes of a witness on the network, the measure the smallest leaf is chosen by.
fn serialized_bytes(witness: &[Vec<u8>]) -> usize {
    let mut serialized = Vec::new();
    for element in witness {
        crate::wallet::serialize::write_var_bytes(&mut serialized, element);
    }
    serialized.len()
}
