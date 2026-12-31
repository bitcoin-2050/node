//! Output script descriptors (BIP380 to 386, BIP389 multipath). Written from the BIPs and the
//! behaviour; no code copied.

pub mod display;
pub mod expand;
pub mod infer;
pub mod miniscript;
pub mod parse;
pub mod taproot;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use super::keys::extended::ExtendedPublicKey;
use super::keys::path::{HardenedMarker, KeyPath};
use super::keys::{KeyId, PrivateKey, PublicKey};
use crate::rpc::addresses::Destination;

use miniscript::DescribedMiniscript;

pub use parse::{ChecksumRequirement, DescriptorError, ParsedDescriptors, parse};

/// Where a key's derivation starts from, as a key origin writes it: `[fingerprint/path]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOrigin {
    /// The master key's fingerprint.
    pub fingerprint: [u8; 4],
    /// The path from it.
    pub path: KeyPath,
}

/// How the last step of an extended key's path is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Derivation {
    /// No last step: one key.
    NonRanged,
    /// `/*`: the position, unhardened.
    Unhardened,
    /// `/*h` or `/*'`: the position, hardened.
    Hardened,
}

/// The key a key expression names, without its origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// A hex public key or a WIF private key; `is_x_only` when written as 32 bytes or used inside
    /// `tr()`.
    Single {
        key: PublicKey,
        /// Whether it is written and used as an x-only key.
        is_x_only: bool,
    },
    /// An `xpub` or `xprv` with its path (`BIP32PubkeyProvider`).
    Extended {
        /// The extended key as written (the public form of an `xprv`).
        root: ExtendedPublicKey,
        /// The steps after it.
        path: KeyPath,
        /// The last step.
        derivation: Derivation,
    },
    /// `musig(KEY,...)`: the key that several make together (BIP390).
    Musig(MusigKey),
}

/// `musig(KEY,...)`, then `/NUM/.../*` when the key they make is derived itself (BIP390).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MusigKey {
    /// The keys of those who sign together.
    pub participants: Vec<KeyExpression>,
    /// The steps after the key they make, none of them hardened: it has no private key.
    pub path: KeyPath,
    /// The last step.
    pub derivation: Derivation,
    /// The key they make, when it is the same at every position: a range of a thousand positions would otherwise make it a thousand times.
    pub(super) aggregate: Remembered<PublicKey>,
}

impl MusigKey {
    /// Whether two of those who sign together have the same key, wherever each says that it comes from: the keys of the first position are compared, and
    /// what is written of those that only a private key derives.
    fn has_repeated_participant(&self) -> bool {
        const FIRST_POSITION: u32 = 0;
        let no_private_key = SigningKeys::new();
        let keys: Vec<Option<PublicKey>> = self
            .participants
            .iter()
            .map(|participant| participant.public_key_at(FIRST_POSITION, &no_private_key))
            .collect();
        let signers: Vec<_> = self.participants.iter().zip(&keys).collect();
        let is_same =
            |(one, one_key): &(&KeyExpression, &Option<PublicKey>),
             (other, other_key): &(&KeyExpression, &Option<PublicKey>)| {
                if let (Some(one_key), Some(other_key)) = (one_key, other_key) {
                    return one_key.inner() == other_key.inner();
                }
                one.source == other.source
            };
        signers.iter().enumerate().any(|(place, one)| {
            let mut before = signers.iter().take(place);
            before.any(|other| is_same(one, other))
        })
    }
}

/// What is said of a key that the same signer makes twice. A PSBT has room for one nonce of each key (BIP373).
const REPEATED_PARTICIPANT: &str = "musig() names the same key twice: a PSBT has room for one signature of each key, so that no payment can spend what is sent to it by this key";

/// What was worked out once from what is beside it: it says nothing more, and two of them are never different.
#[derive(Debug, Clone)]
pub(super) struct Remembered<Value>(pub(super) OnceLock<Value>);

impl<Value> Default for Remembered<Value> {
    fn default() -> Remembered<Value> {
        Remembered(OnceLock::new())
    }
}

impl<Value> PartialEq for Remembered<Value> {
    fn eq(&self, _other: &Remembered<Value>) -> bool {
        true
    }
}

impl<Value> Eq for Remembered<Value> {}

/// A key expression: an optional origin, then a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyExpression {
    /// Its position among the descriptor's key expressions, which numbers its cache entries.
    pub expression_index: u32,
    /// Its origin, when written.
    pub origin: Option<KeyOrigin>,
    /// Its key.
    pub source: KeySource,
    /// The hardened marker the text used, kept for the public string.
    pub marker: HardenedMarker,
}

impl KeyExpression {
    /// The hash of the key as it is written, before any step; `None` for one that several make together.
    #[must_use]
    pub fn root_key_id(&self) -> Option<KeyId> {
        match &self.source {
            KeySource::Single { key, .. } => Some(key.key_id()),
            KeySource::Extended { root, .. } => Some(root.public_key.key_id()),
            KeySource::Musig(_) => None,
        }
    }

    /// The keys that have a private key: itself, or each of those that make it together.
    #[must_use]
    pub fn signers(&self) -> &[KeyExpression] {
        match &self.source {
            KeySource::Single { .. } | KeySource::Extended { .. } => std::slice::from_ref(self),
            KeySource::Musig(musig) => &musig.participants,
        }
    }

    /// Whether it names a key per position.
    #[must_use]
    pub fn is_range(&self) -> bool {
        match &self.source {
            KeySource::Single { .. } => false,
            KeySource::Extended { derivation, .. } => *derivation != Derivation::NonRanged,
            KeySource::Musig(musig) => {
                let has_range = musig.participants.iter().any(KeyExpression::is_range);
                has_range || musig.derivation != Derivation::NonRanged
            }
        }
    }

    /// Whether deriving it needs a private key.
    #[must_use]
    pub fn needs_private_derivation(&self) -> bool {
        match &self.source {
            KeySource::Single { .. } => false,
            KeySource::Extended {
                path, derivation, ..
            } => *derivation == Derivation::Hardened || path.has_hardened_step(),
            KeySource::Musig(musig) => {
                let mut participants = musig.participants.iter();
                participants.any(KeyExpression::needs_private_derivation)
            }
        }
    }
}

/// A leaf of a `tr()` tree: its depth and its script expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapLeafExpression {
    /// Its depth in the tree, 0 for a lone leaf.
    pub depth: u8,
    /// Its script: `pk()`, `multi_a()`, `sortedmulti_a()` or a Miniscript.
    pub script: ScriptExpression,
}

/// One function of a descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptExpression {
    /// `pk(KEY)`: x-only inside `tr()`.
    PublicKey(KeyExpression),
    /// `pkh(KEY)`.
    Pkh(KeyExpression),
    /// `wpkh(KEY)`.
    Wpkh(KeyExpression),
    /// `combo(KEY)`.
    Combo(KeyExpression),
    /// `multi(k,KEY,…)` or `sortedmulti(k,KEY,…)`.
    Multi {
        /// The signatures needed.
        threshold: u32,
        /// The keys, in the order written.
        keys: Vec<KeyExpression>,
        /// Whether the keys are sorted in the script.
        is_sorted: bool,
    },
    /// `multi_a(k,KEY,…)` or `sortedmulti_a(k,KEY,…)`, inside `tr()`.
    MultiA {
        /// The signatures needed.
        threshold: u32,
        /// The keys, in the order written.
        keys: Vec<KeyExpression>,
        /// Whether the keys are sorted in the script.
        is_sorted: bool,
    },
    /// Any other expression of Miniscript, inside `wsh()` or `tr()`.
    Miniscript(Box<DescribedMiniscript>),
    /// `sh(SCRIPT)`.
    ScriptHash(Box<ScriptExpression>),
    /// `wsh(SCRIPT)`.
    Wsh(Box<ScriptExpression>),
    /// `tr(KEY)` or `tr(KEY,TREE)`.
    Taproot {
        internal_key: KeyExpression,
        /// The leaves, left to right.
        leaves: Vec<TapLeafExpression>,
    },
    /// `rawtr(KEY)`: the output key itself.
    RawTr(KeyExpression),
    /// `unused(KEY)`: a key kept for later, that no script uses.
    Unused(KeyExpression),
    /// `addr(ADDRESS)`.
    Addr(Destination),
    /// `raw(HEX)`.
    Raw(Vec<u8>),
}

/// Which address type a descriptor gives, as the wallet's active descriptors are keyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OutputType {
    /// P2PKH (`legacy`).
    Legacy,
    /// P2SH-P2WPKH (`p2sh-segwit`).
    P2shSegwit,
    /// P2WPKH or P2WSH (`bech32`).
    Bech32,
    /// P2TR (`bech32m`).
    Bech32m,
}

impl OutputType {
    /// The name the node gives it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            OutputType::Legacy => "legacy",
            OutputType::P2shSegwit => "p2sh-segwit",
            OutputType::Bech32 => "bech32",
            OutputType::Bech32m => "bech32m",
        }
    }

    /// The type of a name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<OutputType> {
        match name {
            "legacy" => Some(OutputType::Legacy),
            "p2sh-segwit" => Some(OutputType::P2shSegwit),
            "bech32" => Some(OutputType::Bech32),
            "bech32m" => Some(OutputType::Bech32m),
            _ => None,
        }
    }

    /// Its number in `activeexternalspk` and `activeinternalspk` records.
    #[must_use]
    pub const fn record_number(self) -> u8 {
        match self {
            OutputType::Legacy => 0,
            OutputType::P2shSegwit => 1,
            OutputType::Bech32 => 2,
            OutputType::Bech32m => 3,
        }
    }

    /// The type of a record number.
    #[must_use]
    pub const fn from_record_number(number: u8) -> Option<OutputType> {
        match number {
            0 => Some(OutputType::Legacy),
            1 => Some(OutputType::P2shSegwit),
            2 => Some(OutputType::Bech32),
            3 => Some(OutputType::Bech32m),
            _ => None,
        }
    }

    /// Every type, from the oldest to taproot.
    pub const ALL: [OutputType; 4] = [
        OutputType::Legacy,
        OutputType::P2shSegwit,
        OutputType::Bech32,
        OutputType::Bech32m,
    ];
}

/// A parsed descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    root: ScriptExpression,
}

impl Descriptor {
    /// The descriptor of `root`.
    #[must_use]
    pub const fn new(root: ScriptExpression) -> Descriptor {
        Descriptor { root }
    }

    /// Its top-level function.
    #[must_use]
    pub const fn root(&self) -> &ScriptExpression {
        &self.root
    }

    /// Every key expression, depth first, in the order written.
    #[must_use]
    pub fn key_expressions(&self) -> Vec<&KeyExpression> {
        let mut found = Vec::new();
        collect_keys(&self.root, &mut found);
        found
    }

    /// What to say to who imports it: the locks that open before they seem to, and the coins that no payment can spend.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        collect_warnings(&self.root, &mut warnings);
        let has_repeated_signer = |key: &&KeyExpression| matches!(&key.source, KeySource::Musig(musig) if musig.has_repeated_participant());
        if self.key_expressions().iter().any(has_repeated_signer) {
            warnings.push(REPEATED_PARTICIPANT.to_owned());
        }
        warnings
    }

    /// Whether it gives scripts per position.
    #[must_use]
    pub fn is_range(&self) -> bool {
        self.key_expressions().iter().any(|key| key.is_range())
    }

    /// Whether it says how to spend its scripts: all but `addr()` and `raw()`, which hold no key.
    #[must_use]
    pub fn is_solvable(&self) -> bool {
        !matches!(
            self.root,
            ScriptExpression::Addr(_) | ScriptExpression::Raw(_)
        )
    }

    /// Whether it gives scripts: all but `unused()`.
    #[must_use]
    pub fn has_scripts(&self) -> bool {
        !matches!(self.root, ScriptExpression::Unused(_))
    }

    /// Whether it gives one script per position: all but `combo()`.
    #[must_use]
    pub fn is_single_type(&self) -> bool {
        !matches!(self.root, ScriptExpression::Combo(_))
    }

    /// Whether every key derives without a private key or cache.
    #[must_use]
    pub fn can_self_expand(&self) -> bool {
        self.key_expressions()
            .iter()
            .all(|key| !key.needs_private_derivation())
    }

    /// Its address type, if it has a single one.
    #[must_use]
    pub fn output_type(&self) -> Option<OutputType> {
        match &self.root {
            ScriptExpression::Pkh(_) => Some(OutputType::Legacy),
            ScriptExpression::Wpkh(_) | ScriptExpression::Wsh(_) => Some(OutputType::Bech32),
            ScriptExpression::ScriptHash(inner) => match inner.as_ref() {
                ScriptExpression::Wpkh(_) | ScriptExpression::Wsh(_) => {
                    Some(OutputType::P2shSegwit)
                }
                _ => Some(OutputType::Legacy),
            },
            ScriptExpression::Taproot { .. } | ScriptExpression::RawTr(_) => {
                Some(OutputType::Bech32m)
            }
            ScriptExpression::Addr(destination) => output_type_of_destination(destination),
            ScriptExpression::PublicKey(_)
            | ScriptExpression::Combo(_)
            | ScriptExpression::Multi { .. }
            | ScriptExpression::MultiA { .. }
            | ScriptExpression::Miniscript(_)
            | ScriptExpression::Unused(_)
            | ScriptExpression::Raw(_) => None,
        }
    }
}

/// The type of an address, for `addr()`: a P2SH address counts as legacy, and the anchor has no
/// type.
pub(crate) fn output_type_of_destination(destination: &Destination) -> Option<OutputType> {
    match destination {
        Destination::PublicKeyHash(_) | Destination::ScriptHash(_) => Some(OutputType::Legacy),
        Destination::WitnessV0KeyHash(_) | Destination::WitnessV0ScriptHash(_) => {
            Some(OutputType::Bech32)
        }
        Destination::WitnessV1Taproot(_) | Destination::WitnessUnknown { .. } => {
            Some(OutputType::Bech32m)
        }
        Destination::Anchor => None,
    }
}

fn collect_keys<'descriptor>(
    expression: &'descriptor ScriptExpression,
    found: &mut Vec<&'descriptor KeyExpression>,
) {
    match expression {
        ScriptExpression::PublicKey(key)
        | ScriptExpression::Pkh(key)
        | ScriptExpression::Wpkh(key)
        | ScriptExpression::Combo(key)
        | ScriptExpression::RawTr(key)
        | ScriptExpression::Unused(key) => found.push(key),
        ScriptExpression::Multi { keys, .. } | ScriptExpression::MultiA { keys, .. } => {
            found.extend(keys.iter());
        }
        ScriptExpression::Miniscript(expression) => found.extend(expression.keys()),
        ScriptExpression::ScriptHash(inner) | ScriptExpression::Wsh(inner) => {
            collect_keys(inner, found);
        }
        ScriptExpression::Taproot {
            internal_key,
            leaves,
        } => {
            found.push(internal_key);
            for leaf in leaves {
                collect_keys(&leaf.script, found);
            }
        }
        ScriptExpression::Addr(_) | ScriptExpression::Raw(_) => {}
    }
}

fn collect_warnings(expression: &ScriptExpression, warnings: &mut Vec<String>) {
    match expression {
        ScriptExpression::Miniscript(expression) => {
            warnings.extend(miniscript::warnings_of(expression));
        }
        ScriptExpression::ScriptHash(inner) | ScriptExpression::Wsh(inner) => {
            collect_warnings(inner, warnings);
        }
        ScriptExpression::Taproot { leaves, .. } => {
            for leaf in leaves {
                collect_warnings(&leaf.script, warnings);
            }
        }
        ScriptExpression::PublicKey(_)
        | ScriptExpression::Pkh(_)
        | ScriptExpression::Wpkh(_)
        | ScriptExpression::Combo(_)
        | ScriptExpression::Multi { .. }
        | ScriptExpression::MultiA { .. }
        | ScriptExpression::RawTr(_)
        | ScriptExpression::Unused(_)
        | ScriptExpression::Addr(_)
        | ScriptExpression::Raw(_) => {}
    }
}

/// The private keys a descriptor's text carried, or the wallet holds, by key ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigningKeys {
    keys: BTreeMap<KeyId, PrivateKey>,
}

impl SigningKeys {
    /// No key.
    #[must_use]
    pub fn new() -> SigningKeys {
        SigningKeys::default()
    }

    /// `key` and no other.
    #[must_use]
    pub fn of_one(key: PrivateKey) -> SigningKeys {
        let mut keys = SigningKeys::new();
        keys.insert(key);
        keys
    }

    /// Adds `key`, under its public key's ID.
    pub fn insert(&mut self, key: PrivateKey) {
        self.keys.insert(key.public_key().key_id(), key);
    }

    /// The key whose public key has `key_id`.
    #[must_use]
    pub fn get(&self, key_id: &KeyId) -> Option<&PrivateKey> {
        self.keys.get(key_id)
    }

    /// The key whose x-only public key is `x_only`: either parity.
    #[must_use]
    pub fn get_by_x_only(&self, x_only: &[u8; 32]) -> Option<&PrivateKey> {
        self.keys
            .values()
            .find(|key| key.public_key().x_only() == *x_only)
    }

    /// The private key of one key as a descriptor writes it: a key written without its parity is found by its x coordinate, since
    /// the parity assumed for it is right one time in two.
    #[must_use]
    pub fn get_as_written(&self, key: &PublicKey, is_x_only: bool) -> Option<&PrivateKey> {
        if is_x_only {
            return self.get_by_x_only(&key.x_only());
        }
        self.get(&key.key_id())
    }

    /// Whether there is no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// How many keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Every key.
    pub fn iter(&self) -> impl Iterator<Item = (&KeyId, &PrivateKey)> {
        self.keys.iter()
    }

    /// Adds every key of `other`.
    pub fn merge(&mut self, other: SigningKeys) {
        self.keys.extend(other.keys);
    }
}

/// The extended public keys the node caches per descriptor (`DescriptorCache`), so that a
/// descriptor with hardened steps expands without its private keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DescriptorCache {
    /// The key after a key expression's path, before the position.
    pub parent_keys: BTreeMap<u32, ExtendedPublicKey>,
    /// The key at a position, for hardened ranges.
    pub derived_keys: BTreeMap<(u32, u32), ExtendedPublicKey>,
    /// The key at the last hardened step.
    pub last_hardened_keys: BTreeMap<u32, ExtendedPublicKey>,
}

impl DescriptorCache {
    /// Adds what `other` has that this cache has not, and returns it.
    #[must_use]
    pub fn merge_new(&mut self, other: &DescriptorCache) -> DescriptorCache {
        let mut added = DescriptorCache::default();
        for (index, key) in &other.parent_keys {
            if !self.parent_keys.contains_key(index) {
                self.parent_keys.insert(*index, key.clone());
                added.parent_keys.insert(*index, key.clone());
            }
        }
        for (position, key) in &other.derived_keys {
            if !self.derived_keys.contains_key(position) {
                self.derived_keys.insert(*position, key.clone());
                added.derived_keys.insert(*position, key.clone());
            }
        }
        for (index, key) in &other.last_hardened_keys {
            if !self.last_hardened_keys.contains_key(index) {
                self.last_hardened_keys.insert(*index, key.clone());
                added.last_hardened_keys.insert(*index, key.clone());
            }
        }
        added
    }

    /// Whether it holds nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parent_keys.is_empty()
            && self.derived_keys.is_empty()
            && self.last_hardened_keys.is_empty()
    }
}
