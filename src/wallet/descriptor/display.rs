//! A descriptor back to text, followed by `#` and its checksum.

use std::fmt::Write as _;

use super::miniscript::DescribedMiniscript;
use super::{
    Derivation, Descriptor, DescriptorCache, KeyExpression, KeyOrigin, KeySource, MusigKey,
    ScriptExpression, SigningKeys, TapLeafExpression,
};
use crate::chain::ChainName;
use crate::rpc::addresses::encode_destination;
use crate::rpc::script_display::descriptor_checksum;
use crate::wallet::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use crate::wallet::keys::path::{HardenedMarker, KeyPath};
use crate::wallet::keys::secret_text::SecretText;

/// Which public string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringForm {
    /// The markers as written (`ToString`).
    Public,
    /// Always `h`.
    Canonical,
    /// Always `'`.
    Compatible,
}

/// How each key is written.
#[derive(Debug, Clone, Copy)]
enum Rendering<'keys> {
    Public(StringForm),
    Private(&'keys SigningKeys),
    Normalized {
        keys: Option<&'keys SigningKeys>,
        cache: Option<&'keys DescriptorCache>,
    },
}

/// On both sides of the number that stands for a private key while the text around it is written. No descriptor has this character.
const PRIVATE_KEY_MARK: char = '\u{1}';

/// One rendering of a descriptor: the chain its keys and addresses are written for, and how keys are written. The text is put together piece by piece,
/// each of which leaves a copy: a private key is not in it, only its number among those that were met.
struct Renderer<'keys> {
    chain: ChainName,
    rendering: Rendering<'keys>,
    private_keys: Vec<SecretText>,
}

/// The text and its checksum.
fn with_checksum(body: &str) -> String {
    format!("{body}#{}", descriptor_checksum(body))
}

/// `body` with each of `private_keys` in the place of its number, and the checksum of the whole.
fn with_keys_and_checksum(body: &str, private_keys: &[SecretText]) -> SecretText {
    let mut parts = Vec::new();
    for (position, piece) in body.split(PRIVATE_KEY_MARK).enumerate() {
        let is_number = position % 2 == 1;
        let number = piece.parse::<usize>().ok().filter(|_| is_number);
        let private_key = number.and_then(|number| private_keys.get(number));
        parts.push(private_key.map_or(piece, |private_key| &**private_key));
    }
    let whole = SecretText::of_parts(&parts);
    let checksum = descriptor_checksum(&whole);
    SecretText::of_parts(&[&whole, "#", &checksum])
}

/// The tree of a `tr()`, from the depth and the text of each leaf, left to right.
pub(super) fn tree_text(leaves: &[(usize, String)]) -> String {
    let mut text = String::new();
    // The path from the root: `false` on a left branch, `true` on a right one.
    let mut path: Vec<bool> = Vec::new();
    for (position, (depth, leaf)) in leaves.iter().enumerate() {
        if position > 0 {
            text.push(',');
        }
        while path.len() <= *depth {
            if !path.is_empty() {
                text.push('{');
            }
            path.push(false);
        }
        text.push_str(leaf);
        while path.last() == Some(&true) {
            if path.len() > 1 {
                text.push('}');
            }
            path.pop();
        }
        if let Some(last) = path.last_mut() {
            *last = true;
        }
    }
    text
}

impl Descriptor {
    /// The public string in `form`, with its checksum.
    #[must_use]
    pub fn to_string_form(&self, form: StringForm, chain: ChainName) -> String {
        let mut renderer = Renderer::new(chain, Rendering::Public(form));
        let body = renderer.expression(self.root()).unwrap_or_default();
        with_checksum(&body)
    }

    /// `ToString()`: the public string as written, with its checksum.
    #[must_use]
    pub fn to_string_public(&self, chain: ChainName) -> String {
        self.to_string_form(StringForm::Public, chain)
    }

    /// The text with the private key of each key that `keys` has; `None` when it has none of them.
    #[must_use]
    pub fn private_text(&self, keys: &SigningKeys, chain: ChainName) -> Option<SecretText> {
        let mut renderer = Renderer::new(chain, Rendering::Private(keys));
        let body = renderer.expression(self.root()).unwrap_or_default();
        let private_keys = renderer.private_keys;
        (!private_keys.is_empty()).then(|| with_keys_and_checksum(&body, &private_keys))
    }

    /// Each extended key replaced by the key at its last hardened step, read from `cache` or
    /// derived with `keys`; `None` when neither has it.
    #[must_use]
    pub fn to_normalized_string(
        &self,
        keys: Option<&SigningKeys>,
        cache: Option<&DescriptorCache>,
        chain: ChainName,
    ) -> Option<String> {
        let mut renderer = Renderer::new(chain, Rendering::Normalized { keys, cache });
        let body = renderer.expression(self.root())?;
        Some(with_checksum(&body))
    }
}

impl<'keys> Renderer<'keys> {
    fn new(chain: ChainName, rendering: Rendering<'keys>) -> Renderer<'keys> {
        Renderer {
            chain,
            rendering,
            private_keys: Vec::new(),
        }
    }

    fn expression(&mut self, expression: &ScriptExpression) -> Option<String> {
        let text = match expression {
            ScriptExpression::PublicKey(key) => format!("pk({})", self.key(key)?),
            ScriptExpression::Pkh(key) => format!("pkh({})", self.key(key)?),
            ScriptExpression::Wpkh(key) => format!("wpkh({})", self.key(key)?),
            ScriptExpression::Combo(key) => format!("combo({})", self.key(key)?),
            ScriptExpression::RawTr(key) => format!("rawtr({})", self.key(key)?),
            ScriptExpression::Unused(key) => format!("unused({})", self.key(key)?),
            ScriptExpression::Multi {
                threshold,
                keys,
                is_sorted,
            } => {
                let name = if *is_sorted { "sortedmulti" } else { "multi" };
                self.multisig(name, *threshold, keys)?
            }
            ScriptExpression::MultiA {
                threshold,
                keys,
                is_sorted,
            } => {
                let name = if *is_sorted {
                    "sortedmulti_a"
                } else {
                    "multi_a"
                };
                self.multisig(name, *threshold, keys)?
            }
            ScriptExpression::Miniscript(expression) => self.miniscript(expression)?,
            ScriptExpression::ScriptHash(inner) => format!("sh({})", self.expression(inner)?),
            ScriptExpression::Wsh(inner) => format!("wsh({})", self.expression(inner)?),
            ScriptExpression::Taproot {
                internal_key,
                leaves,
            } => self.taproot(internal_key, leaves)?,
            ScriptExpression::Addr(destination) => {
                format!("addr({})", encode_destination(destination, self.chain))
            }
            ScriptExpression::Raw(script) => format!("raw({})", hex_of(script)),
        };
        Some(text)
    }

    fn multisig(&mut self, name: &str, threshold: u32, keys: &[KeyExpression]) -> Option<String> {
        let mut text = format!("{name}({threshold}");
        for key in keys {
            text.push(',');
            text.push_str(&self.key(key)?);
        }
        text.push(')');
        Some(text)
    }

    fn miniscript(&mut self, expression: &DescribedMiniscript) -> Option<String> {
        // Wallets knew their descriptors by this text before it had another form: the keys of a Miniscript stay as they were written.
        let rendering = self.rendering;
        if let Rendering::Public(StringForm::Compatible) = rendering {
            self.rendering = Rendering::Public(StringForm::Public);
        }
        let written = expression.try_map_keys(|key| self.key(key).ok_or(()));
        self.rendering = rendering;
        written.ok().map(|written| written.to_string())
    }

    /// `tr(KEY)` or `tr(KEY,TREE)`, the tree written with braces.
    fn taproot(
        &mut self,
        internal_key: &KeyExpression,
        leaves: &[TapLeafExpression],
    ) -> Option<String> {
        let mut text = format!("tr({}", self.key(internal_key)?);
        if leaves.is_empty() {
            text.push(')');
            return Some(text);
        }
        let mut written = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            written.push((usize::from(leaf.depth), self.expression(&leaf.script)?));
        }
        text.push(',');
        text.push_str(&tree_text(&written));
        text.push(')');
        Some(text)
    }

    /// One key expression.
    fn key(&mut self, key: &KeyExpression) -> Option<String> {
        if let KeySource::Musig(musig) = &key.source {
            return musig_text(musig, |participant| self.key(participant));
        }
        match self.rendering {
            Rendering::Public(form) => {
                let marker = marker_for(form, key.marker);
                let inner = render_source_public(&key.source, self.chain, marker);
                Some(prefix_origin(key.origin.as_ref(), marker, &inner))
            }
            Rendering::Private(keys) => {
                let inner = self.source_private(key, keys);
                Some(prefix_origin(key.origin.as_ref(), key.marker, &inner))
            }
            Rendering::Normalized { keys, cache } => {
                render_key_normalized(key, keys, cache, self.chain)
            }
        }
    }

    /// What stands for `private_key` until the whole text is there.
    fn number_of(&mut self, private_key: SecretText) -> String {
        let number = self.private_keys.len();
        self.private_keys.push(private_key);
        format!("{PRIVATE_KEY_MARK}{number}{PRIVATE_KEY_MARK}")
    }

    /// The private form of a key's source, or its public form when the key is not held.
    fn source_private(&mut self, key: &KeyExpression, keys: &SigningKeys) -> String {
        match &key.source {
            KeySource::Single {
                key: public,
                is_x_only,
            } => {
                let Some(private) = keys.get_as_written(public, *is_x_only) else {
                    return render_source_public(&key.source, self.chain, key.marker);
                };
                self.number_of(private.to_wif(self.chain))
            }
            KeySource::Extended {
                root,
                path,
                derivation,
            } => {
                let Some(private) = extended_private_of(root, keys) else {
                    return render_source_public(&key.source, self.chain, key.marker);
                };
                format!(
                    "{}{}{}",
                    self.number_of(private.encode(self.chain)),
                    path.to_suffix(key.marker),
                    range_suffix(*derivation, key.marker)
                )
            }
            KeySource::Musig(_) => render_source_public(&key.source, self.chain, key.marker),
        }
    }
}

/// The public text of a key, as it was written.
pub(super) fn public_key_text(key: &KeyExpression, chain: ChainName) -> String {
    let rendering = Rendering::Public(StringForm::Public);
    let mut renderer = Renderer::new(chain, rendering);
    renderer.key(key).unwrap_or_default()
}

/// Whether hardened steps are written with an apostrophe.
fn marker_for(form: StringForm, written: HardenedMarker) -> HardenedMarker {
    match form {
        StringForm::Public => written,
        StringForm::Canonical => HardenedMarker::Letter,
        StringForm::Compatible => HardenedMarker::Apostrophe,
    }
}

fn prefix_origin(origin: Option<&KeyOrigin>, marker: HardenedMarker, inner: &str) -> String {
    match origin {
        Some(origin) => format!("[{}]{inner}", origin_text(origin, marker)),
        None => inner.to_owned(),
    }
}

/// `fingerprint/path` of an origin.
fn origin_text(origin: &KeyOrigin, marker: HardenedMarker) -> String {
    format!(
        "{}{}",
        hex_of(&origin.fingerprint),
        origin.path.to_suffix(marker)
    )
}

/// The range suffix of an extended key: `/*`, `/*h` or `/*'`.
fn range_suffix(derivation: Derivation, marker: HardenedMarker) -> String {
    match derivation {
        Derivation::NonRanged => String::new(),
        Derivation::Unhardened => "/*".to_owned(),
        Derivation::Hardened => format!("/*{}", marker.character()),
    }
}

fn render_source_public(source: &KeySource, chain: ChainName, marker: HardenedMarker) -> String {
    match source {
        KeySource::Single { key, is_x_only } => single_key_hex(&key.to_bytes(), *is_x_only),
        KeySource::Extended {
            root,
            path,
            derivation,
        } => format!(
            "{}{}{}",
            root.encode(chain),
            path.to_suffix(marker),
            range_suffix(*derivation, marker)
        ),
        KeySource::Musig(musig) => {
            let text_of = |participant: &KeyExpression| Some(public_key_text(participant, chain));
            musig_text(musig, text_of).unwrap_or_default()
        }
    }
}

/// `musig(KEY,...)/NUM/.../*`, each key as `text_of` writes it. No step after it is hardened.
fn musig_text(
    musig: &MusigKey,
    text_of: impl FnMut(&KeyExpression) -> Option<String>,
) -> Option<String> {
    let participants: Vec<String> = musig
        .participants
        .iter()
        .map(text_of)
        .collect::<Option<_>>()?;
    let marker = HardenedMarker::Letter;
    Some(format!(
        "musig({}){}{}",
        participants.join(","),
        musig.path.to_suffix(marker),
        range_suffix(musig.derivation, marker)
    ))
}

/// A single key in hex: x-only keys lose their first byte.
fn single_key_hex(bytes: &[u8], is_x_only: bool) -> String {
    let shown = if is_x_only {
        bytes.get(1..).unwrap_or_default()
    } else {
        bytes
    };
    hex_of(shown)
}

/// The extended private key of `root`, when its private key is held.
#[must_use]
pub fn extended_private_of(
    root: &ExtendedPublicKey,
    keys: &SigningKeys,
) -> Option<ExtendedPrivateKey> {
    let private_key = keys.get(&root.public_key.key_id())?.clone();
    Some(ExtendedPrivateKey {
        place: root.place,
        chain_code: root.chain_code.clone(),
        private_key,
    })
}

/// One key in its normalized form.
fn render_key_normalized(
    key: &KeyExpression,
    keys: Option<&SigningKeys>,
    cache: Option<&DescriptorCache>,
    chain: ChainName,
) -> Option<String> {
    let inner = render_source_normalized(key, keys, cache, chain)?;
    let Some(origin) = key.origin.as_ref() else {
        return Some(inner);
    };
    let origin_part = origin_text(origin, HardenedMarker::Letter);
    // The inner text may itself start with an origin `[xxxxxxxx…`: its fingerprint gives way to the
    // outer one, and its path follows the outer path.
    match inner.strip_prefix('[') {
        Some(inner_origin) => Some(format!("[{origin_part}{}", inner_origin.get(8..)?)),
        None => Some(format!("[{origin_part}]{inner}")),
    }
}

fn render_source_normalized(
    key: &KeyExpression,
    keys: Option<&SigningKeys>,
    cache: Option<&DescriptorCache>,
    chain: ChainName,
) -> Option<String> {
    let KeySource::Extended {
        root,
        path,
        derivation,
    } = &key.source
    else {
        return Some(render_source_public(&key.source, chain, key.marker));
    };
    if *derivation == Derivation::Hardened {
        return Some(render_source_public(
            &key.source,
            chain,
            HardenedMarker::Letter,
        ));
    }
    let Some(last_hardened) = path.last_hardened_position() else {
        return Some(render_source_public(&key.source, chain, key.marker));
    };
    let split_at = last_hardened.saturating_add(1);
    let (to_hardened, after) = path.steps().split_at_checked(split_at)?;
    let hardened_key = last_hardened_key(key, root, to_hardened, keys, cache)?;
    let origin_path = KeyPath::from_steps(to_hardened.to_vec());
    let rest_path = KeyPath::from_steps(after.to_vec());
    Some(format!(
        "[{}{}]{}{}{}",
        hex_of(&root.fingerprint()),
        origin_path.to_suffix(HardenedMarker::Letter),
        hardened_key.encode(chain),
        rest_path.to_suffix(HardenedMarker::Letter),
        range_suffix(*derivation, HardenedMarker::Letter)
    ))
}

/// The key at the last hardened step: from the cache, or derived from the private key.
fn last_hardened_key(
    key: &KeyExpression,
    root: &ExtendedPublicKey,
    to_hardened: &[crate::wallet::keys::path::ChildNumber],
    keys: Option<&SigningKeys>,
    cache: Option<&DescriptorCache>,
) -> Option<ExtendedPublicKey> {
    if let Some(cached) =
        cache.and_then(|cache| cache.last_hardened_keys.get(&key.expression_index))
    {
        return Some(cached.clone());
    }
    let private = extended_private_of(root, keys?)?;
    let derived = private.derive_path(to_hardened).ok()?;
    Some(derived.to_public())
}

/// Lower-case hex.
#[must_use]
pub fn hex_of(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // Writing to a String cannot fail.
        write!(text, "{byte:02x}").ok();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::super::parse::{ChecksumRequirement, parse};
    use super::*;

    fn master() -> ExtendedPrivateKey {
        let seed: Vec<u8> = (0_u8..16).collect();
        ExtendedPrivateKey::from_seed(&seed).unwrap()
    }

    fn parse_one(text: &str) -> (Descriptor, SigningKeys) {
        let parsed = parse(text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
        (parsed.descriptors[0].clone(), parsed.keys)
    }

    #[test]
    fn passing_the_public_string_is_the_text_with_its_checksum() {
        let tpub = master().to_public().encode(ChainName::Regtest);
        let text = format!("wpkh([d34db33f/84'/1'/0']{tpub}/0/*)");
        let (descriptor, _) = parse_one(&text);
        let written = descriptor.to_string_public(ChainName::Regtest);
        assert_eq!(written, format!("{text}#{}", descriptor_checksum(&text)));
    }

    #[test]
    fn breaking_a_hardened_path_without_key_or_cache_has_no_normalized_form() {
        let tpub = master().to_public().encode(ChainName::Regtest);
        let (descriptor, _) = parse_one(&format!("wpkh({tpub}/84h/1h/0h/0/*)"));
        assert_eq!(
            descriptor.to_normalized_string(None, None, ChainName::Regtest),
            None
        );
    }

    #[test]
    fn neutral_the_canonical_form_ignores_the_written_marker() {
        let tpub = master().to_public().encode(ChainName::Regtest);
        let (apostrophes, _) = parse_one(&format!("pkh({tpub}/44'/1'/0'/0/*)"));
        let (letters, _) = parse_one(&format!("pkh({tpub}/44h/1h/0h/0/*)"));
        assert_eq!(
            apostrophes.to_string_form(StringForm::Canonical, ChainName::Regtest),
            letters.to_string_form(StringForm::Canonical, ChainName::Regtest)
        );
        assert_ne!(
            apostrophes.to_string_public(ChainName::Regtest),
            letters.to_string_public(ChainName::Regtest)
        );
    }

    #[test]
    fn inverse_the_private_string_parses_back_to_the_same_descriptor_and_keys() {
        let tprv = master().encode(ChainName::Regtest).into_string();
        let (descriptor, keys) = parse_one(&format!("tr({tprv}/86h/1h/0h/0/*)"));
        let private_text = descriptor.private_text(&keys, ChainName::Regtest).unwrap();
        assert!(private_text.starts_with(&format!("tr({tprv}/86h/1h/0h/0/*)#")));
        let reparsed = parse(
            &private_text,
            ChainName::Regtest,
            ChecksumRequirement::Required,
        )
        .unwrap();
        assert_eq!(reparsed.descriptors[0], descriptor);
        assert_eq!(reparsed.keys, keys);
    }

    #[test]
    fn derived_the_normalized_form_starts_at_the_last_hardened_key() {
        let tprv = master().encode(ChainName::Regtest).into_string();
        let (descriptor, keys) = parse_one(&format!("wpkh({tprv}/84h/1h/0h/0/*)"));
        let account = master()
            .derive_path(&[
                crate::wallet::keys::path::ChildNumber::hardened(84),
                crate::wallet::keys::path::ChildNumber::hardened(1),
                crate::wallet::keys::path::ChildNumber::hardened(0),
            ])
            .unwrap()
            .to_public()
            .encode(ChainName::Regtest);
        let fingerprint = hex_of(&master().to_public().fingerprint());
        let body = format!("wpkh([{fingerprint}/84h/1h/0h]{account}/0/*)");
        assert_eq!(
            descriptor.to_normalized_string(Some(&keys), None, ChainName::Regtest),
            Some(format!("{body}#{}", descriptor_checksum(&body)))
        );
    }

    #[test]
    fn derived_a_tree_is_written_back_with_its_braces() {
        let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let x_only = &key[2..];
        let text = format!("tr({key},{{pk({x_only}),{{pk({x_only}),pk({x_only})}}}})");
        let (descriptor, _) = parse_one(&text);
        let written = descriptor.to_string_public(ChainName::Regtest);
        assert_eq!(written, format!("{text}#{}", descriptor_checksum(&text)));
    }
}
