//! A descriptor at one position of its range: its keys, its output scripts, and what a signer
//! needs.

use std::collections::BTreeMap;
use std::fmt;

use bitcoin2050_miniscript::ScriptContext;
use secp256k1::musig::KeyAggCache;

use super::miniscript::DescribedMiniscript;
use super::taproot::{TaprootError, TaprootOutput, build_output};
use super::{
    Derivation, Descriptor, DescriptorCache, KeyExpression, KeyOrigin, KeySource, MusigKey,
    ScriptExpression, SigningKeys,
};
use crate::wallet::descriptor::display::extended_private_of;
use crate::wallet::hashes::hash160;
use crate::wallet::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use crate::wallet::keys::path::{ChildNumber, KeyPath};
use crate::wallet::keys::{KeyId, PrivateKey, PublicKey};
use crate::wallet::script;

/// Why a descriptor did not expand at a position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpandError {
    /// A hardened step needs a private key that is not held, and the cache lacks the key.
    PrivateKeyNeeded,
    /// BIP32 refused a child (probability below 2^-127) or the position is not a valid index.
    DerivationFailed,
    /// The taproot output could not be built.
    Taproot(TaprootError),
}

impl fmt::Display for ExpandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExpandError::PrivateKeyNeeded => {
                formatter.write_str("a hardened step needs a private key the wallet does not hold")
            }
            ExpandError::DerivationFailed => {
                formatter.write_str("the key at this position cannot be derived")
            }
            ExpandError::Taproot(error) => {
                write!(formatter, "the taproot output: {error}")
            }
        }
    }
}

impl std::error::Error for ExpandError {}

/// What one position gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpandedOutput {
    /// The output scripts: one, or four for `combo()`.
    pub script_pubkeys: Vec<Vec<u8>>,
    /// Each key, with where it comes from (`origins`).
    pub keys: BTreeMap<KeyId, (PublicKey, KeyOrigin)>,
    /// The scripts behind P2SH and P2WSH outputs, by HASH160 (`scripts`).
    pub scripts: BTreeMap<[u8; 20], Vec<u8>>,
    /// The taproot outputs, with their trees.
    pub taproot_outputs: Vec<TaprootOutput>,
    /// The keys that several made together, each with theirs in the order in which they were put (BIP327).
    pub aggregate_keys: BTreeMap<PublicKey, Vec<PublicKey>>,
}

impl Descriptor {
    /// The descriptor at `position`, from its keys or from a cache alone, and the extended keys to
    /// cache.
    ///
    /// # Errors
    ///
    /// [`ExpandError`].
    pub fn expand(
        &self,
        position: u32,
        keys: Option<&SigningKeys>,
        read_cache: Option<&DescriptorCache>,
    ) -> Result<(ExpandedOutput, DescriptorCache), ExpandError> {
        let mut expander = Expander {
            position,
            keys,
            read_cache,
            written_cache: DescriptorCache::default(),
            output: ExpandedOutput::default(),
        };
        let script_pubkeys = expander.make_scripts(self.root(), ScriptPlace::Top)?;
        expander.output.script_pubkeys = script_pubkeys;
        Ok((expander.output, expander.written_cache))
    }
}

impl Descriptor {
    /// The private keys of the descriptor at `position`: each key expression's key derived from its
    /// private key in `keys`; a key whose private key `keys` lacks is left out. For many positions,
    /// [`Descriptor::private_parents`].
    ///
    /// # Errors
    ///
    /// [`ExpandError::DerivationFailed`] for a position or step BIP32 refuses.
    pub fn private_keys_at(
        &self,
        position: u32,
        keys: &SigningKeys,
    ) -> Result<SigningKeys, ExpandError> {
        self.private_parents(keys)?.keys_at(position)
    }

    /// The private keys of the descriptor before the step of its range, which is all that differs from one
    /// position to another; a key whose private key `keys` lacks is left out.
    ///
    /// # Errors
    ///
    /// [`ExpandError::DerivationFailed`] for a step BIP32 refuses.
    pub fn private_parents(&self, keys: &SigningKeys) -> Result<PrivateParents, ExpandError> {
        let mut parents = Vec::new();
        for signer in self.key_expressions().iter().flat_map(|key| key.signers()) {
            parents.extend(private_parent_of(signer, keys)?);
        }
        Ok(PrivateParents { parents })
    }
}

/// The private keys of a descriptor, each derived up to its range: wiped when dropped.
#[derive(Default)]
pub struct PrivateParents {
    parents: Vec<PrivateParent>,
}

/// One of them.
enum PrivateParent {
    /// The same at every position.
    Single(PrivateKey),
    /// The parent of the keys of the range, or the key itself without a range.
    Extended {
        key: ExtendedPrivateKey,
        derivation: Derivation,
    },
}

impl PrivateParents {
    /// The private keys at `position`.
    ///
    /// # Errors
    ///
    /// [`ExpandError::DerivationFailed`] for a position BIP32 refuses.
    pub fn keys_at(&self, position: u32) -> Result<SigningKeys, ExpandError> {
        let mut derived = SigningKeys::new();
        for parent in &self.parents {
            derived.insert(parent.key_at(position)?);
        }
        Ok(derived)
    }

    /// Whether there is no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parents.is_empty()
    }
}

impl PrivateParent {
    fn key_at(&self, position: u32) -> Result<PrivateKey, ExpandError> {
        let (key, derivation) = match self {
            PrivateParent::Single(key) => return Ok(key.clone()),
            PrivateParent::Extended { key, derivation } => (key, *derivation),
        };
        let Some(step) = final_step_of(derivation, position)? else {
            return Ok(key.private_key.clone());
        };
        let child = key
            .derive_child(step)
            .map_err(|_| ExpandError::DerivationFailed)?;
        Ok(child.private_key.clone())
    }
}

/// The private key `expression` names, up to its range, when `keys` holds its root.
fn private_parent_of(
    expression: &KeyExpression,
    keys: &SigningKeys,
) -> Result<Option<PrivateParent>, ExpandError> {
    match &expression.source {
        KeySource::Single { key, is_x_only } => {
            let private = keys.get_as_written(key, *is_x_only).cloned();
            Ok(private.map(PrivateParent::Single))
        }
        KeySource::Extended {
            root,
            path,
            derivation,
        } => {
            let Some(root_key) = extended_private_of(root, keys) else {
                return Ok(None);
            };
            let key = root_key
                .derive_path(path.steps())
                .map_err(|_| ExpandError::DerivationFailed)?;
            Ok(Some(PrivateParent::Extended {
                key,
                derivation: *derivation,
            }))
        }
        // It has none of its own: those who make it have theirs.
        KeySource::Musig(_) => Ok(None),
    }
}

impl KeyExpression {
    /// Its public key at `position`, when it can be derived with `keys`.
    pub(super) fn public_key_at(&self, position: u32, keys: &SigningKeys) -> Option<PublicKey> {
        let mut expander = Expander {
            position,
            keys: Some(keys),
            read_cache: None,
            written_cache: DescriptorCache::default(),
            output: ExpandedOutput::default(),
        };
        expander.derive(self).ok()
    }
}

/// Where a script is built: inside `tr()` keys are x-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptPlace {
    Top,
    TapLeaf,
}

struct Expander<'inputs> {
    position: u32,
    keys: Option<&'inputs SigningKeys>,
    read_cache: Option<&'inputs DescriptorCache>,
    written_cache: DescriptorCache,
    output: ExpandedOutput,
}

impl Expander<'_> {
    fn make_scripts(
        &mut self,
        expression: &ScriptExpression,
        place: ScriptPlace,
    ) -> Result<Vec<Vec<u8>>, ExpandError> {
        let scripts = match expression {
            ScriptExpression::PublicKey(key) => {
                let public = self.derive(key)?;
                vec![pay_to_key(&public, place)]
            }
            ScriptExpression::Pkh(key) => {
                let public = self.derive(key)?;
                vec![script::pay_to_public_key_hash(&public.key_id().0)]
            }
            ScriptExpression::Wpkh(key) => {
                let public = self.derive(key)?;
                let output = script::pay_to_witness_public_key_hash(&public.key_id().0);
                self.record_script(&output);
                vec![output]
            }
            ScriptExpression::Combo(key) => {
                let public = self.derive(key)?;
                self.combo_scripts(&public)
            }
            ScriptExpression::Multi {
                threshold,
                keys,
                is_sorted,
            } => vec![self.multisig_script(*threshold, keys, *is_sorted)?],
            ScriptExpression::MultiA {
                threshold,
                keys,
                is_sorted,
            } => vec![self.multi_a_script(*threshold, keys, *is_sorted)?],
            ScriptExpression::Miniscript(expression) => vec![self.miniscript_script(expression)?],
            ScriptExpression::ScriptHash(inner) => vec![self.wrapped(inner, Wrapper::ScriptHash)?],
            ScriptExpression::Wsh(inner) => vec![self.wrapped(inner, Wrapper::WitnessScriptHash)?],
            ScriptExpression::Taproot {
                internal_key,
                leaves,
            } => vec![self.taproot_script(internal_key, leaves)?],
            ScriptExpression::RawTr(key) => {
                let public = self.derive(key)?;
                vec![script::pay_to_taproot(&public.x_only())]
            }
            ScriptExpression::Unused(key) => {
                self.derive(key)?;
                Vec::new()
            }
            ScriptExpression::Addr(destination) => vec![destination.script_pubkey()],
            ScriptExpression::Raw(bytes) => vec![bytes.clone()],
        };
        Ok(scripts)
    }

    /// `combo()`: P2PK, P2PKH, and for a compressed key P2WPKH and P2SH-P2WPKH.
    fn combo_scripts(&mut self, public: &PublicKey) -> Vec<Vec<u8>> {
        let key_hash = public.key_id().0;
        let mut scripts = vec![
            script::pay_to_public_key(public),
            script::pay_to_public_key_hash(&key_hash),
        ];
        if public.is_compressed() {
            let witness = script::pay_to_witness_public_key_hash(&key_hash);
            self.record_script(&witness);
            scripts.push(script::pay_to_script_hash(&witness));
            scripts.insert(2, witness);
        }
        scripts
    }

    fn multisig_script(
        &mut self,
        threshold: u32,
        keys: &[KeyExpression],
        is_sorted: bool,
    ) -> Result<Vec<u8>, ExpandError> {
        let mut publics = Vec::with_capacity(keys.len());
        for key in keys {
            publics.push(self.derive(key)?);
        }
        if is_sorted {
            publics.sort_by_key(PublicKey::to_bytes);
        }
        Ok(script::multisig(threshold, &publics))
    }

    fn multi_a_script(
        &mut self,
        threshold: u32,
        keys: &[KeyExpression],
        is_sorted: bool,
    ) -> Result<Vec<u8>, ExpandError> {
        let mut x_only_keys = Vec::with_capacity(keys.len());
        for key in keys {
            x_only_keys.push(self.derive(key)?.x_only());
        }
        if is_sorted {
            x_only_keys.sort_unstable();
        }
        Ok(script::multi_a(threshold, &x_only_keys))
    }

    /// In a leaf, a key has 32 bytes, whose hash is another one: it is known by both.
    fn miniscript_script(
        &mut self,
        expression: &DescribedMiniscript,
    ) -> Result<Vec<u8>, ExpandError> {
        let is_leaf = expression.context() == ScriptContext::Tapscript;
        let with_keys = expression.try_map_keys(|key| {
            let public = self.derive(key)?;
            if !is_leaf {
                return Ok(public.to_bytes());
            }
            let x_only = public.x_only();
            if let Some(known) = self.output.keys.get(&public.key_id()).cloned() {
                self.output.keys.insert(KeyId(hash160(&x_only)), known);
            }
            Ok(x_only.to_vec())
        })?;
        // A key of `wsh()` is compressed, or was refused when the descriptor was read.
        let script = with_keys.to_script(hash160);
        script.map_err(|_| ExpandError::DerivationFailed)
    }

    /// `sh()` or `wsh()` around the one script of `inner`, which is recorded.
    fn wrapped(
        &mut self,
        inner: &ScriptExpression,
        wrapper: Wrapper,
    ) -> Result<Vec<u8>, ExpandError> {
        let inner_scripts = self.make_scripts(inner, ScriptPlace::Top)?;
        let Some(inner_script) = inner_scripts.into_iter().next() else {
            return Err(ExpandError::DerivationFailed);
        };
        self.record_script(&inner_script);
        let output = match wrapper {
            Wrapper::ScriptHash => script::pay_to_script_hash(&inner_script),
            Wrapper::WitnessScriptHash => script::pay_to_witness_script_hash(&inner_script),
        };
        Ok(output)
    }

    fn taproot_script(
        &mut self,
        internal_key: &KeyExpression,
        leaves: &[super::TapLeafExpression],
    ) -> Result<Vec<u8>, ExpandError> {
        let internal = self.derive(internal_key)?.x_only();
        let mut built_leaves = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            let leaf_scripts = self.make_scripts(&leaf.script, ScriptPlace::TapLeaf)?;
            let Some(leaf_script) = leaf_scripts.into_iter().next() else {
                return Err(ExpandError::DerivationFailed);
            };
            built_leaves.push((leaf.depth, leaf_script));
        }
        let output = build_output(&internal, &built_leaves).map_err(ExpandError::Taproot)?;
        let script_pubkey = script::pay_to_taproot(&output.output_key);
        self.output.taproot_outputs.push(output);
        Ok(script_pubkey)
    }

    fn record_script(&mut self, script_bytes: &[u8]) {
        self.output
            .scripts
            .insert(hash160(script_bytes), script_bytes.to_vec());
    }

    /// The key of `key` at the position, its origin recorded.
    fn derive(&mut self, key: &KeyExpression) -> Result<PublicKey, ExpandError> {
        let (public, mut origin) = match &key.source {
            KeySource::Single { key: public, .. } => {
                let origin = KeyOrigin {
                    fingerprint: public.key_id().fingerprint(),
                    path: KeyPath::empty(),
                };
                (*public, origin)
            }
            KeySource::Extended {
                root,
                path,
                derivation,
            } => self.derive_extended(key, root, path, *derivation)?,
            KeySource::Musig(musig) => return self.derive_musig(key, musig),
        };
        if let Some(explicit) = &key.origin {
            origin = KeyOrigin {
                fingerprint: explicit.fingerprint,
                path: explicit.path.joined(&origin.path),
            };
        }
        self.output.keys.insert(public.key_id(), (public, origin));
        Ok(public)
    }

    /// The key that the participants make at the position, then derived itself if it has a path (BIP328).
    fn derive_musig(
        &mut self,
        key: &KeyExpression,
        musig: &MusigKey,
    ) -> Result<PublicKey, ExpandError> {
        let mut participants = Vec::with_capacity(musig.participants.len());
        for participant in &musig.participants {
            participants.push(self.derive(participant)?);
        }
        participants.sort_by_key(PublicKey::to_bytes);
        let aggregate = if musig.participants.iter().any(KeyExpression::is_range) {
            aggregate_key_of(&participants)
        } else {
            let make = || aggregate_key_of(&participants);
            *musig.aggregate.0.get_or_init(make)
        };
        self.output.aggregate_keys.insert(aggregate, participants);
        let has_steps = !musig.path.steps().is_empty();
        let is_derived = has_steps || musig.derivation != Derivation::NonRanged;
        let source = if is_derived {
            KeySource::Extended {
                root: ExtendedPublicKey::of_aggregate(aggregate),
                path: musig.path.clone(),
                derivation: musig.derivation,
            }
        } else {
            KeySource::Single {
                key: aggregate,
                is_x_only: false,
            }
        };
        self.derive(&KeyExpression {
            expression_index: key.expression_index,
            origin: None,
            source,
            marker: key.marker,
        })
    }

    fn derive_extended(
        &mut self,
        key: &KeyExpression,
        root: &ExtendedPublicKey,
        path: &KeyPath,
        derivation: Derivation,
    ) -> Result<(PublicKey, KeyOrigin), ExpandError> {
        let final_step = final_step_of(derivation, self.position)?;
        let mut origin_path = path.clone();
        if let Some(step) = final_step {
            origin_path.push(step);
        }
        let origin = KeyOrigin {
            fingerprint: root.fingerprint(),
            path: origin_path,
        };
        let steps = ExtendedSteps {
            root,
            path,
            final_step,
        };
        let final_key = if let Some(cache) = self.read_cache {
            self.derive_from_cache(key, cache, final_step, derivation)?
        } else if key.needs_private_derivation() {
            let derived = self.derive_privately(&steps)?;
            self.write_cache(key, derivation, &derived)
        } else {
            let derived = derive_publicly(&steps)?;
            self.write_cache(key, derivation, &derived)
        };
        Ok((final_key.public_key, origin))
    }

    /// From the cache only.
    fn derive_from_cache(
        &self,
        key: &KeyExpression,
        cache: &DescriptorCache,
        final_step: Option<ChildNumber>,
        derivation: Derivation,
    ) -> Result<ExtendedPublicKey, ExpandError> {
        let index = key.expression_index;
        if let Some(derived) = cache.derived_keys.get(&(index, self.position)) {
            return Ok(derived.clone());
        }
        if derivation == Derivation::Hardened {
            return Err(ExpandError::PrivateKeyNeeded);
        }
        let parent = cache
            .parent_keys
            .get(&index)
            .ok_or(ExpandError::PrivateKeyNeeded)?;
        match final_step {
            Some(step) => parent
                .derive_child(step)
                .map_err(|_| ExpandError::DerivationFailed),
            None => Ok(parent.clone()),
        }
    }

    /// With the private key, for a path with hardened steps.
    fn derive_privately(&self, steps: &ExtendedSteps<'_>) -> Result<DerivedKeys, ExpandError> {
        let keys = self.keys.ok_or(ExpandError::PrivateKeyNeeded)?;
        let mut private =
            extended_private_of(steps.root, keys).ok_or(ExpandError::PrivateKeyNeeded)?;
        let mut last_hardened = None;
        for step in steps.path.steps() {
            private = private
                .derive_child(*step)
                .map_err(|_| ExpandError::DerivationFailed)?;
            if step.is_hardened() {
                last_hardened = Some(private.to_public());
            }
        }
        let parent = private.to_public();
        let final_key = match steps.final_step {
            Some(step) => private
                .derive_child(step)
                .map_err(|_| ExpandError::DerivationFailed)?
                .to_public(),
            None => parent.clone(),
        };
        Ok(DerivedKeys {
            parent,
            last_hardened,
            final_key,
        })
    }

    /// Records what the node caches, and returns the final key: the parent (and the last hardened
    /// key) unless the range is hardened, the derived key itself otherwise.
    fn write_cache(
        &mut self,
        key: &KeyExpression,
        derivation: Derivation,
        derived: &DerivedKeys,
    ) -> ExtendedPublicKey {
        let index = key.expression_index;
        if derivation == Derivation::Hardened {
            self.written_cache
                .derived_keys
                .insert((index, self.position), derived.final_key.clone());
            return derived.final_key.clone();
        }
        self.written_cache
            .parent_keys
            .insert(index, derived.parent.clone());
        if let Some(last_hardened) = &derived.last_hardened {
            self.written_cache
                .last_hardened_keys
                .insert(index, last_hardened.clone());
        }
        derived.final_key.clone()
    }
}

#[cfg(test)]
thread_local! {
    /// How many keys this thread made from those of their participants.
    pub(super) static AGGREGATE_KEYS_MADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The key that `participants`, one at least, make together in their order (BIP327).
fn aggregate_key_of(participants: &[PublicKey]) -> PublicKey {
    #[cfg(test)]
    AGGREGATE_KEYS_MADE.set(AGGREGATE_KEYS_MADE.get() + 1);
    let keys: Vec<&secp256k1::PublicKey> = participants.iter().map(PublicKey::inner).collect();
    PublicKey::compressed(KeyAggCache::new(&keys).agg_pk_full())
}

/// An extended key's derivation at one position.
struct ExtendedSteps<'key> {
    root: &'key ExtendedPublicKey,
    path: &'key KeyPath,
    final_step: Option<ChildNumber>,
}

/// The keys one derivation met: after the path, at its last hardened step, and at the position.
struct DerivedKeys {
    parent: ExtendedPublicKey,
    last_hardened: Option<ExtendedPublicKey>,
    final_key: ExtendedPublicKey,
}

/// From the extended public key, for a path without hardened steps.
fn derive_publicly(steps: &ExtendedSteps<'_>) -> Result<DerivedKeys, ExpandError> {
    let parent = steps
        .root
        .derive_path(steps.path.steps())
        .map_err(|_| ExpandError::DerivationFailed)?;
    let final_key = match steps.final_step {
        Some(step) => parent
            .derive_child(step)
            .map_err(|_| ExpandError::DerivationFailed)?,
        None => parent.clone(),
    };
    Ok(DerivedKeys {
        parent,
        last_hardened: None,
        final_key,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrapper {
    ScriptHash,
    WitnessScriptHash,
}

/// `pk()`'s script: x-only inside a taproot leaf.
fn pay_to_key(public: &PublicKey, place: ScriptPlace) -> Vec<u8> {
    match place {
        ScriptPlace::Top => script::pay_to_public_key(public),
        ScriptPlace::TapLeaf => {
            let mut leaf = Vec::with_capacity(34);
            script::push_data(&mut leaf, &public.x_only());
            leaf.push(script::OP_CHECKSIG);
            leaf
        }
    }
}

/// The last step for `position`, if the key is ranged; positions at or past 2^31 are not indices.
fn final_step_of(
    derivation: Derivation,
    position: u32,
) -> Result<Option<ChildNumber>, ExpandError> {
    if derivation == Derivation::NonRanged {
        return Ok(None);
    }
    if position >= crate::wallet::keys::path::HARDENED_FLAG {
        return Err(ExpandError::DerivationFailed);
    }
    let step = match derivation {
        Derivation::Hardened => ChildNumber::hardened(position),
        Derivation::Unhardened | Derivation::NonRanged => ChildNumber::normal(position),
    };
    Ok(Some(step))
}

#[cfg(test)]
#[path = "musig_tests.rs"]
mod musig_tests;
#[cfg(test)]
mod tests {
    use super::super::parse::{ChecksumRequirement, parse};
    use super::*;
    use crate::chain::ChainName;
    use crate::rpc::addresses::{decode_destination, encode_destination};
    use crate::rpc::script_display::extract_destination;
    use crate::wallet::keys::extended::ExtendedPrivateKey;

    fn parse_one(text: &str) -> (Descriptor, SigningKeys) {
        let parsed = parse(text, ChainName::Mainnet, ChecksumRequirement::Optional).unwrap();
        (parsed.descriptors[0].clone(), parsed.keys)
    }

    fn address_at(descriptor: &Descriptor, keys: Option<&SigningKeys>, position: u32) -> String {
        let (output, _) = descriptor.expand(position, keys, None).unwrap();
        let destination = extract_destination(&output.script_pubkeys[0]).unwrap();
        encode_destination(&destination, ChainName::Mainnet)
    }

    /// BIP86's test vector, from BIP84's mnemonic "abandon … about": the root `xprv`.
    const BIP86_ROOT: &str = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";

    #[test]
    fn passing_bip86_first_receive_and_change_addresses() {
        let (receive, keys) = parse_one(&format!("tr({BIP86_ROOT}/86h/0h/0h/0/*)"));
        assert_eq!(
            address_at(&receive, Some(&keys), 0),
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
        );
        let (change, change_keys) = parse_one(&format!("tr({BIP86_ROOT}/86h/0h/0h/1/*)"));
        assert_eq!(
            address_at(&change, Some(&change_keys), 0),
            "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"
        );
    }

    #[test]
    fn passing_bip84_first_receive_address_from_the_account_key() {
        // BIP84's account 0 public key, written as an xpub (same key, other version).
        let root = ExtendedPrivateKey::decode(BIP86_ROOT, ChainName::Mainnet).unwrap();
        let account = root
            .derive_path(&[
                ChildNumber::hardened(84),
                ChildNumber::hardened(0),
                ChildNumber::hardened(0),
            ])
            .unwrap()
            .to_public()
            .encode(ChainName::Mainnet);
        let (descriptor, _) = parse_one(&format!("wpkh({account}/0/*)"));
        assert_eq!(
            address_at(&descriptor, None, 0),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
    }

    #[test]
    fn breaking_a_hardened_path_without_its_private_key_does_not_expand() {
        let root = ExtendedPrivateKey::decode(BIP86_ROOT, ChainName::Mainnet).unwrap();
        let xpub = root.to_public().encode(ChainName::Mainnet);
        let (descriptor, _) = parse_one(&format!("wpkh({xpub}/84h/0h/0h/0/*)"));
        assert_eq!(
            descriptor.expand(0, None, None),
            Err(ExpandError::PrivateKeyNeeded)
        );
    }

    #[test]
    fn neutral_the_cache_written_with_the_key_expands_the_same_without_it() {
        let (descriptor, keys) = parse_one(&format!("wpkh({BIP86_ROOT}/84h/0h/0h/0/*)"));
        let (with_key, cache) = descriptor.expand(3, Some(&keys), None).unwrap();
        let (from_cache, _) = descriptor.expand(3, None, Some(&cache)).unwrap();
        assert_eq!(with_key.script_pubkeys, from_cache.script_pubkeys);
        let (later, _) = descriptor.expand(9, None, Some(&cache)).unwrap();
        let (later_with_key, _) = descriptor.expand(9, Some(&keys), None).unwrap();
        assert_eq!(later.script_pubkeys, later_with_key.script_pubkeys);
    }

    #[test]
    fn inverse_an_address_descriptor_gives_back_its_address() {
        let address = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let (descriptor, _) = parse_one(&format!("addr({address})"));
        let (output, _) = descriptor.expand(0, None, None).unwrap();
        let destination = decode_destination(address, ChainName::Mainnet).unwrap();
        assert_eq!(output.script_pubkeys, vec![destination.script_pubkey()]);
    }

    #[test]
    fn derived_origins_and_scripts_are_recorded() {
        let (descriptor, signing_keys) =
            parse_one(&format!("sh(wpkh({BIP86_ROOT}/49h/0h/0h/0/*))"));
        let (output, cache) = descriptor.expand(2, Some(&signing_keys), None).unwrap();
        let (_, origin) = output.keys.values().next().unwrap();
        assert_eq!(
            origin.path,
            KeyPath::from_steps(vec![
                ChildNumber::hardened(49),
                ChildNumber::hardened(0),
                ChildNumber::hardened(0),
                ChildNumber::normal(0),
                ChildNumber::normal(2),
            ])
        );
        assert_eq!(output.scripts.len(), 1);
        assert_eq!(cache.parent_keys.len(), 1);
        assert_eq!(cache.last_hardened_keys.len(), 1);
        let combo =
            parse_one("combo(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)")
                .0;
        assert_eq!(
            combo.expand(0, None, None).unwrap().0.script_pubkeys.len(),
            4
        );
    }
}
