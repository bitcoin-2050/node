//! A descriptor's text to descriptors.

use bitcoin2050_miniscript::{Miniscript, ScriptContext};
use zeroize::Zeroize;

use super::display::public_key_text;
use super::miniscript::{KeyIdentity, check_with};
use super::{
    Derivation, Descriptor, KeyExpression, KeyOrigin, KeySource, MusigKey, Remembered,
    ScriptExpression, SigningKeys, TapLeafExpression,
};
use crate::chain::ChainName;
use crate::rpc::addresses::decode_destination;
use crate::rpc::script_display::descriptor_checksum;
use crate::script_forms::MAX_SCRIPT_ELEMENT_BYTES;
use crate::wallet::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use crate::wallet::keys::path::{
    ChildNumber, HardenedMarker, KeyPath, KeyPathError, parse_key_path_element,
};
use crate::wallet::keys::{EVEN_Y_PREFIX, PrivateKey, PublicKey};

#[cfg(test)]
#[path = "many_paths_tests.rs"]
mod many_paths_tests;
#[cfg(test)]
#[path = "parse_error_tests.rs"]
mod parse_error_tests;

/// Characters of a descriptor checksum.
const CHECKSUM_CHARACTERS: usize = 8;
/// Keys of a `multi()`.
const MAX_PUBKEYS_PER_MULTISIG: usize = 20;
/// Keys of a `multi_a()`.
const MAX_PUBKEYS_PER_MULTI_A: usize = 999;
/// Keys of a bare `multi()` at the top level.
const MAX_BARE_MULTISIG_KEYS: usize = 3;
/// The deepest leaf of a taproot tree (BIP341).
const TAPROOT_MAX_DEPTH: usize = 128;
/// What all the descriptors of a multipath one may be long, written one by one: 4 MiB. A stranger's descriptor of a few kilobytes would otherwise
/// fill the memory, a thousand keys by thousands of paths.
const MOST_CHARACTERS_OF_ALL_PATHS: usize = 4 << 20;
/// The paths that a descriptor may have however long it is. Wallets use two: to be paid, and for the change.
const PATHS_ALWAYS_ALLOWED: usize = 10;
/// Bytes of a hex fingerprint in a key origin.
const FINGERPRINT_HEX_CHARACTERS: usize = 8;
/// Bytes of an x-only key written in hex.
const X_ONLY_KEY_BYTES: usize = 32;

/// Whether the text must end with its checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumRequirement {
    /// `#checksum` must be there (`importdescriptors`, stored descriptors).
    Required,
    /// It may be left out (`deriveaddresses` accepts both; `getdescriptorinfo`).
    Optional,
}

/// Why a descriptor was refused: the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorError {
    /// The text.
    pub message: String,
}

impl std::fmt::Display for DescriptorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for DescriptorError {}

/// What parsing gives: the descriptors (several for a multipath text), and the private keys written
/// in the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDescriptors {
    /// The descriptors, one per path of a multipath key.
    pub descriptors: Vec<Descriptor>,
    /// The keys written as WIF or `xprv`.
    pub keys: SigningKeys,
}

/// Where a script expression sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Context {
    Top,
    P2sh,
    P2wpkh,
    P2wsh,
    P2tr,
    /// Inside `musig()`.
    Musig,
}

/// Parses `text` for `chain` (`Parse`).
///
/// # Errors
///
/// [`DescriptorError`] with the message.
pub fn parse(
    text: &str,
    chain: ChainName,
    requirement: ChecksumRequirement,
) -> Result<ParsedDescriptors, DescriptorError> {
    let body = check_checksum(text, requirement).map_err(error_of)?;
    let mut parser = Parser {
        chain,
        most_paths: (MOST_CHARACTERS_OF_ALL_PATHS / body.len().max(1)).max(PATHS_ALWAYS_ALLOWED),
        next_expression_index: 0,
        keys: SigningKeys::new(),
    };
    let mut rest = body;
    let expressions = parser
        .parse_script(&mut rest, Context::Top)
        .map_err(error_of)?;
    if !rest.is_empty() || expressions.is_empty() {
        return Err(error_of(String::new()));
    }
    let descriptors = expressions.into_iter().map(Descriptor::new).collect();
    Ok(ParsedDescriptors {
        descriptors,
        keys: parser.keys,
    })
}

fn error_of(message: String) -> DescriptorError {
    DescriptorError { message }
}

/// The message made of `given`, which stands where a private key may, with `before` and `after` around it. It is put together at once: a text that grows
/// leaves a copy where it was.
fn message_with(before: &str, given: &str, after: &str) -> String {
    [before, given, after].concat()
}

/// `error`, said of `function`. The text that comes is wiped: it may repeat a private key.
fn said_of(function: &str, mut error: String) -> String {
    let message = [function, ": ", &error].concat();
    error.zeroize();
    message
}

/// The text without its checksum, checked.
fn check_checksum(text: &str, requirement: ChecksumRequirement) -> Result<&str, String> {
    let parts: Vec<&str> = text.split('#').collect();
    if parts.len() > 2 {
        return Err("Multiple '#' symbols".to_owned());
    }
    let body = parts.first().copied().unwrap_or("");
    let given = parts.get(1).copied();
    if given.is_none() && requirement == ChecksumRequirement::Required {
        return Err("Missing checksum".to_owned());
    }
    if let Some(given) = given
        && given.len() != CHECKSUM_CHARACTERS
    {
        return Err(format!(
            "Expected 8 character checksum, not {} characters",
            given.len()
        ));
    }
    let computed = descriptor_checksum(body);
    if computed.is_empty() {
        return Err("Invalid characters in payload".to_owned());
    }
    if let Some(given) = given
        && given != computed
    {
        return Err(format!(
            "Provided checksum '{given}' does not match computed checksum '{computed}'"
        ));
    }
    Ok(body)
}

/// `Expr`: the text up to the first `,`, `)` or `}` outside brackets; the rest stays.
fn take_expression<'text>(rest: &mut &'text str) -> &'text str {
    let mut level: usize = 0;
    let mut end = rest.len();
    for (position, character) in rest.char_indices() {
        match character {
            '(' | '{' => level = level.saturating_add(1),
            ')' | '}' if level > 0 => level -= 1,
            ')' | '}' | ',' if level == 0 => {
                end = position;
                break;
            }
            _ => {}
        }
    }
    let (taken, left) = rest.split_at(end);
    *rest = left;
    taken
}

/// `Func`: the inside of `name(…)` when `text` is exactly that.
fn function_body<'text>(name: &str, text: &'text str) -> Option<&'text str> {
    let inside = text.strip_prefix(name)?.strip_prefix('(')?;
    inside.strip_suffix(')')
}

/// `Const`: whether `rest` starts with `token`, which is then consumed.
fn consume(token: char, rest: &mut &str) -> bool {
    match rest.strip_prefix(token) {
        Some(left) => {
            *rest = left;
            true
        }
        None => false,
    }
}

/// Whether `text` is non-empty hex of whole bytes.
fn is_hex(text: &str) -> bool {
    !text.is_empty()
        && text.len().is_multiple_of(2)
        && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The bytes of hex text checked by [`is_hex`].
fn hex_bytes(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let (pairs, _odd_digit) = text.as_bytes().as_chunks::<2>();
    for [high, low] in pairs {
        bytes.push((hex_value(*high) << 4) | hex_value(*low));
    }
    bytes
}

fn hex_value(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        b'A'..=b'F' => digit - b'A' + 10,
        _ => 0,
    }
}

/// The parser's state: the chain (for addresses and key prefixes), the next key expression's index,
/// and the private keys met.
struct Parser {
    chain: ChainName,
    /// Each path of a multipath key makes a whole descriptor: how many of them this one may have.
    most_paths: usize,
    next_expression_index: u32,
    keys: SigningKeys,
}

/// One script function's descriptors, one per multipath branch.
type Expanded = Vec<ScriptExpression>;

impl Parser {
    /// The first expression of `rest` in `context`.
    fn parse_script(&mut self, rest: &mut &str, context: Context) -> Result<Expanded, String> {
        let expression = take_expression(rest);
        if let Some(found) = self.parse_key_functions(expression, context)? {
            return Ok(found);
        }
        if let Some(found) = self.parse_multisig(expression, context)? {
            return Ok(found);
        }
        if let Some(found) = self.parse_wrappers(expression, context)? {
            return Ok(found);
        }
        if let Some(found) = self.parse_taproot(expression, context)? {
            return Ok(found);
        }
        if let Some(found) = self.parse_unused(expression, context)? {
            return Ok(found);
        }
        if let Some(found) = self.parse_literals(expression, context)? {
            return Ok(found);
        }
        if let Some(found) = self.parse_miniscript(expression, context)? {
            return Ok(found);
        }
        match context {
            Context::P2sh => Err("A function is needed within P2SH".to_owned()),
            Context::P2wsh => Err("A function is needed within P2WSH".to_owned()),
            Context::Top | Context::P2wpkh | Context::P2tr | Context::Musig => Err(message_with(
                "'",
                expression,
                "' is not a valid descriptor function",
            )),
        }
    }

    /// `pk()`, `pkh()`, `combo()` and `wpkh()`.
    fn parse_key_functions(
        &mut self,
        expression: &str,
        context: Context,
    ) -> Result<Option<Expanded>, String> {
        if let Some(inside) = function_body("pk", expression) {
            let keys = self
                .parse_key(inside, context)
                .map_err(|error| said_of("pk()", error))?;
            return Ok(Some(
                keys.into_iter().map(ScriptExpression::PublicKey).collect(),
            ));
        }
        let is_pkh_context = matches!(context, Context::Top | Context::P2sh | Context::P2wsh);
        if let Some(inside) = function_body("pkh", expression)
            && is_pkh_context
        {
            let keys = self
                .parse_key(inside, context)
                .map_err(|error| said_of("pkh()", error))?;
            return Ok(Some(keys.into_iter().map(ScriptExpression::Pkh).collect()));
        }
        if let Some(inside) = function_body("combo", expression) {
            if context != Context::Top {
                return Err("Can only have combo() at top level".to_owned());
            }
            let keys = self
                .parse_key(inside, context)
                .map_err(|error| said_of("combo()", error))?;
            return Ok(Some(
                keys.into_iter().map(ScriptExpression::Combo).collect(),
            ));
        }
        if let Some(inside) = function_body("wpkh", expression) {
            if !matches!(context, Context::Top | Context::P2sh) {
                return Err("Can only have wpkh() at top level or inside sh()".to_owned());
            }
            let keys = self
                .parse_key(inside, Context::P2wpkh)
                .map_err(|error| said_of("wpkh()", error))?;
            return Ok(Some(keys.into_iter().map(ScriptExpression::Wpkh).collect()));
        }
        Ok(None)
    }

    /// `multi()`, `sortedmulti()`, `multi_a()`, `sortedmulti_a()`.
    fn parse_multisig(
        &mut self,
        expression: &str,
        context: Context,
    ) -> Result<Option<Expanded>, String> {
        let (inside, kind) = if let Some(inside) = function_body("multi", expression) {
            (inside, MultisigKind::Multi { is_sorted: false })
        } else if let Some(inside) = function_body("sortedmulti", expression) {
            (inside, MultisigKind::Multi { is_sorted: true })
        } else if let Some(inside) = function_body("multi_a", expression) {
            (inside, MultisigKind::MultiA { is_sorted: false })
        } else if let Some(inside) = function_body("sortedmulti_a", expression) {
            (inside, MultisigKind::MultiA { is_sorted: true })
        } else {
            return Ok(None);
        };
        let is_allowed = match kind {
            MultisigKind::Multi { .. } => {
                matches!(context, Context::Top | Context::P2sh | Context::P2wsh)
            }
            MultisigKind::MultiA { .. } => context == Context::P2tr,
        };
        if !is_allowed {
            let message = match kind {
                MultisigKind::Multi { .. } => {
                    "Can only have multi/sortedmulti at top level, in sh(), or in wsh()"
                }
                MultisigKind::MultiA { .. } => "Can only have multi_a/sortedmulti_a inside tr()",
            };
            return Err(message.to_owned());
        }
        self.parse_multisig_body(inside, kind, context).map(Some)
    }

    fn parse_multisig_body(
        &mut self,
        inside: &str,
        kind: MultisigKind,
        context: Context,
    ) -> Result<Expanded, String> {
        let mut rest = inside;
        let threshold_text = take_expression(&mut rest);
        let threshold = parse_threshold(threshold_text)?;
        let mut providers: Vec<Vec<KeyExpression>> = Vec::new();
        let mut script_bytes: usize = 0;
        while !rest.is_empty() {
            if !consume(',', &mut rest) {
                let found = rest.chars().next().unwrap_or(' ');
                return Err(format!("Multi: expected ',', got '{found}'"));
            }
            let argument = take_expression(&mut rest);
            let keys = self
                .parse_key(argument, context)
                .map_err(|error| said_of("Multi", error))?;
            let key_bytes = keys.first().map_or(0, key_size_bytes);
            script_bytes = script_bytes.saturating_add(key_bytes).saturating_add(1);
            providers.push(keys);
        }
        check_multisig_counts(kind, threshold, providers.len())?;
        check_multisig_context(context, providers.len(), script_bytes)?;
        let branches = align_branches(
            &providers,
            1,
            "multi(): Multipath derivation paths have mismatched lengths",
        )?;
        let mut expanded = Vec::with_capacity(branches.len());
        for keys in branches {
            let expression = match kind {
                MultisigKind::Multi { is_sorted } => ScriptExpression::Multi {
                    threshold,
                    keys,
                    is_sorted,
                },
                MultisigKind::MultiA { is_sorted } => ScriptExpression::MultiA {
                    threshold,
                    keys,
                    is_sorted,
                },
            };
            expanded.push(expression);
        }
        Ok(expanded)
    }

    /// `sh()` and `wsh()`.
    fn parse_wrappers(
        &mut self,
        expression: &str,
        context: Context,
    ) -> Result<Option<Expanded>, String> {
        if let Some(inside) = function_body("sh", expression) {
            if context != Context::Top {
                return Err("Can only have sh() at top level".to_owned());
            }
            let inner = self.parse_whole(inside, Context::P2sh)?;
            let wrapped = inner
                .into_iter()
                .map(|script| ScriptExpression::ScriptHash(Box::new(script)))
                .collect();
            return Ok(Some(wrapped));
        }
        if let Some(inside) = function_body("wsh", expression) {
            if !matches!(context, Context::Top | Context::P2sh) {
                return Err("Can only have wsh() at top level or inside sh()".to_owned());
            }
            let inner = self.parse_whole(inside, Context::P2wsh)?;
            let wrapped = inner
                .into_iter()
                .map(|script| ScriptExpression::Wsh(Box::new(script)))
                .collect();
            return Ok(Some(wrapped));
        }
        Ok(None)
    }

    /// A script expression that must take all of `inside`
    fn parse_whole(&mut self, inside: &str, context: Context) -> Result<Expanded, String> {
        let mut rest = inside;
        let inner = self.parse_script(&mut rest, context)?;
        if !rest.is_empty() || inner.is_empty() {
            return Err(String::new());
        }
        Ok(inner)
    }

    /// `tr()` and `rawtr()`.
    fn parse_taproot(
        &mut self,
        expression: &str,
        context: Context,
    ) -> Result<Option<Expanded>, String> {
        if let Some(inside) = function_body("tr", expression) {
            if context != Context::Top {
                return Err("Can only have tr at top level".to_owned());
            }
            return self.parse_tr_body(inside).map(Some);
        }
        if let Some(inside) = function_body("rawtr", expression) {
            if context != Context::Top {
                return Err("Can only have rawtr at top level".to_owned());
            }
            let mut rest = inside;
            let argument = take_expression(&mut rest);
            if !rest.is_empty() {
                return Err("rawtr(): only one key expected.".to_owned());
            }
            let keys = self
                .parse_key(argument, Context::P2tr)
                .map_err(|error| said_of("rawtr()", error))?;
            return Ok(Some(
                keys.into_iter().map(ScriptExpression::RawTr).collect(),
            ));
        }
        Ok(None)
    }

    fn parse_tr_body(&mut self, inside: &str) -> Result<Expanded, String> {
        let mut rest = inside;
        let argument = take_expression(&mut rest);
        let internal_keys = self
            .parse_key(argument, Context::P2tr)
            .map_err(|error| said_of("tr()", error))?;
        let mut leaves: Vec<(u8, Expanded)> = Vec::new();
        if !rest.is_empty() {
            if !consume(',', &mut rest) {
                let found = rest.chars().next().unwrap_or(' ');
                return Err(format!("tr: expected ',', got '{found}'"));
            }
            leaves = self.parse_tree(&mut rest)?;
        }
        combine_tr(&internal_keys, leaves)
    }

    /// The tree of a `tr()`: each leaf with its depth.
    fn parse_tree(&mut self, rest: &mut &str) -> Result<Vec<(u8, Expanded)>, String> {
        let mut leaves = Vec::new();
        // The path from the root: `false` on a left branch, `true` on a right one.
        let mut branches: Vec<bool> = Vec::new();
        loop {
            while consume('{', rest) {
                branches.push(false);
                if branches.len() > TAPROOT_MAX_DEPTH {
                    return Err(format!(
                        "tr() supports at most {TAPROOT_MAX_DEPTH} nesting levels"
                    ));
                }
            }
            let mut leaf_text = take_expression(rest);
            let scripts = self.parse_script(&mut leaf_text, Context::P2tr)?;
            // Within `TAPROOT_MAX_DEPTH` (128), checked above, the depth fits a byte.
            let depth = u8::try_from(branches.len())
                .map_err(|_| format!("tr() supports at most {TAPROOT_MAX_DEPTH} nesting levels"))?;
            leaves.push((depth, scripts));
            while branches.last() == Some(&true) {
                if !consume('}', rest) {
                    return Err("tr(): expected '}' after script expression".to_owned());
                }
                branches.pop();
            }
            if let Some(last) = branches.last_mut() {
                if !consume(',', rest) {
                    return Err("tr(): expected ',' after script expression".to_owned());
                }
                *last = true;
            }
            if branches.is_empty() {
                break;
            }
        }
        if !rest.is_empty() {
            return Err("tr(): expected ')' after script expression".to_owned());
        }
        Ok(leaves)
    }

    /// `unused()`.
    fn parse_unused(
        &mut self,
        expression: &str,
        context: Context,
    ) -> Result<Option<Expanded>, String> {
        let Some(inside) = function_body("unused", expression) else {
            return Ok(None);
        };
        if context != Context::Top {
            return Err("Can only have unused at top level".to_owned());
        }
        let mut rest = inside;
        let argument = take_expression(&mut rest);
        if !rest.is_empty() {
            return Err("unused(): only one key expected".to_owned());
        }
        let keys = self.parse_key(argument, context)?;
        if keys.iter().any(KeyExpression::is_range) {
            return Err("unused(): key cannot be ranged".to_owned());
        }
        Ok(Some(
            keys.into_iter().map(ScriptExpression::Unused).collect(),
        ))
    }

    /// `addr()` and `raw()`.
    fn parse_literals(
        &self,
        expression: &str,
        context: Context,
    ) -> Result<Option<Expanded>, String> {
        if let Some(inside) = function_body("addr", expression) {
            if context != Context::Top {
                return Err("Can only have addr() at top level".to_owned());
            }
            let destination = decode_destination(inside, self.chain)
                .map_err(|_| "Address is not valid".to_owned())?;
            return Ok(Some(vec![ScriptExpression::Addr(destination)]));
        }
        if let Some(inside) = function_body("raw", expression) {
            if context != Context::Top {
                return Err("Can only have raw() at top level".to_owned());
            }
            if !is_hex(inside) {
                return Err("Raw script is not hex".to_owned());
            }
            return Ok(Some(vec![ScriptExpression::Raw(hex_bytes(inside))]));
        }
        Ok(None)
    }

    /// An expression of Miniscript: `wsh()` and the leaves of `tr()` hold some. Elsewhere it is read as in a leaf, to tell what it is.
    fn parse_miniscript(
        &mut self,
        text: &str,
        context: Context,
    ) -> Result<Option<Expanded>, String> {
        let (script_context, key_context) = if context == Context::P2wsh {
            (ScriptContext::WitnessV0, Context::P2wsh)
        } else {
            (ScriptContext::Tapscript, Context::P2tr)
        };
        let mut keys: Vec<Vec<KeyExpression>> = Vec::new();
        let mut key_error = String::new();
        let read = Miniscript::parse_unchecked(text, script_context, |key| {
            match self.parse_key(key, key_context) {
                Ok(branches) => keys.push(branches),
                Err(error) => {
                    key_error = error;
                    return None;
                }
            }
            Some(keys.len() - 1)
        });
        if !key_error.is_empty() {
            return Err(key_error);
        }
        // What is no Miniscript either is told as a function that does not exist.
        let Ok(read) = read else {
            return Ok(None);
        };
        if !matches!(context, Context::P2wsh | Context::P2tr) {
            return Err("Miniscript expressions can only be used in wsh or tr.".to_owned());
        }
        self.check_miniscript(&read, &keys)?;
        let branches = align_branches(
            &keys,
            1,
            "Miniscript: Multipath derivation paths have mismatched lengths",
        )?;
        let mut expanded = Vec::with_capacity(branches.len());
        for branch in branches {
            let key_at = |place: &usize| branch.get(*place).cloned().ok_or_else(String::new);
            let expression = read.try_map_keys(key_at)?;
            expanded.push(ScriptExpression::Miniscript(Box::new(expression)));
        }
        Ok(Some(expanded))
    }

    /// Refuses an expression that no money should be sent to. `keys` are its keys, each with its branches: the first one is looked at.
    fn check_miniscript(
        &self,
        read: &Miniscript<usize>,
        keys: &[Vec<KeyExpression>],
    ) -> Result<(), String> {
        let first_branch = |place: &usize| keys.get(*place).and_then(|branches| branches.first());
        let text_of = |place: &usize| {
            let key = first_branch(place);
            key.map_or_else(String::new, |key| public_key_text(key, self.chain))
        };
        let identity_of = |place: &usize| {
            let derived = first_branch(place).and_then(|key| key.public_key_at(0, &self.keys));
            derived.map_or_else(
                || KeyIdentity::Underived(text_of(place)),
                |key| KeyIdentity::Derived(key.to_bytes()),
            )
        };
        check_with(read, identity_of, text_of)
    }

    /// An optional origin, then the key; one expression per multipath branch, all with the same
    /// expression index.
    fn parse_key(&mut self, text: &str, context: Context) -> Result<Vec<KeyExpression>, String> {
        if text.starts_with("musig(") {
            return self.parse_musig(text, context);
        }
        let origin_parts: Vec<&str> = text.split(']').collect();
        if origin_parts.len() > 2 {
            return Err("Multiple ']' characters found for a single pubkey".to_owned());
        }
        let mut marker = HardenedMarker::Letter;
        let (origin, key_text) = match origin_parts.as_slice() {
            [key_text] => (None, *key_text),
            [origin_text, key_text] => {
                let origin = parse_origin(origin_text, &mut marker)?;
                (Some(origin), *key_text)
            }
            _ => return Err(String::new()),
        };
        let parsed = self.parse_key_inner(key_text, context, &mut marker)?;
        let mut expressions = Vec::with_capacity(parsed.len());
        for (expression_index, source) in parsed {
            expressions.push(KeyExpression {
                expression_index,
                origin: origin.clone(),
                source,
                marker,
            });
        }
        Ok(expressions)
    }

    /// `musig(KEY,...)`, and the path of the key they make when they are all extended keys without a range (BIP390).
    fn parse_musig(&mut self, text: &str, context: Context) -> Result<Vec<KeyExpression>, String> {
        if context != Context::P2tr {
            return Err("musig() is only allowed in tr() and rawtr()".to_owned());
        }
        if text.matches(')').count() > 1 {
            return Err("Too many ')' in musig() expression".to_owned());
        }
        let end = text.find(')').map_or(text.len(), |position| position + 1);
        let (function, path_text) = text.split_at(end);
        let inside = function_body("musig", function);
        let inside = inside.ok_or("Invalid musig() expression")?;
        let participants = self.parse_participants(inside)?;
        let mut marker = HardenedMarker::Letter;
        let (paths, derivation) =
            parse_musig_path(path_text, &participants, &mut marker, self.most_paths)?;
        let most_branches = participants.iter().map(Vec::len).max().unwrap_or(1);
        if most_branches > 1 && paths.len() > 1 {
            return Err(
                "musig(): Cannot have multipath participant keys if musig() is also multipath"
                    .to_owned(),
            );
        }
        let branches = align_branches(
            &participants,
            paths.len(),
            "musig(): Multipath derivation paths have mismatched lengths",
        )?;
        let expression_index = self.take_expression_index();
        let mut expressions = Vec::with_capacity(branches.len());
        for (position, participants_of_branch) in branches.into_iter().enumerate() {
            let path = paths.get(position).or_else(|| paths.first());
            let source = KeySource::Musig(MusigKey {
                participants: participants_of_branch,
                path: path.cloned().unwrap_or_default(),
                derivation,
                aggregate: Remembered::default(),
            });
            expressions.push(KeyExpression {
                expression_index,
                origin: None,
                source,
                marker,
            });
        }
        Ok(expressions)
    }

    /// The keys inside `musig()`, each with its branches.
    fn parse_participants(&mut self, inside: &str) -> Result<Vec<Vec<KeyExpression>>, String> {
        let mut participants: Vec<Vec<KeyExpression>> = Vec::new();
        let mut rest = inside;
        while !rest.is_empty() {
            if !participants.is_empty() && !consume(',', &mut rest) {
                let found = rest.chars().next().unwrap_or(' ');
                return Err(format!("musig(): expected ',', got '{found}'"));
            }
            let argument = take_expression(&mut rest);
            let keys = self.parse_key(argument, Context::Musig);
            participants.push(keys.map_err(|error| said_of("musig()", error))?);
        }
        if participants.is_empty() {
            return Err("musig(): Must contain key expressions".to_owned());
        }
        Ok(participants)
    }

    /// A hex key, a WIF key, or an extended key with its path.
    fn parse_key_inner(
        &mut self,
        text: &str,
        context: Context,
        marker: &mut HardenedMarker,
    ) -> Result<Vec<(u32, KeySource)>, String> {
        let is_uncompressed_allowed = matches!(context, Context::Top | Context::P2sh);
        let mut elements: Vec<&str> = text.split('/').collect();
        let key_text = elements.first().copied().unwrap_or("");
        if key_text.is_empty() {
            return Err("No key provided".to_owned());
        }
        let starts_or_ends_with_space =
            key_text.starts_with(is_space) || key_text.ends_with(is_space);
        if starts_or_ends_with_space {
            return Err(message_with(
                "Key '",
                key_text,
                "' is invalid due to whitespace",
            ));
        }
        if elements.len() == 1 {
            if is_hex(key_text) {
                let source = parse_hex_key(key_text, context, is_uncompressed_allowed)?;
                return Ok(vec![(self.take_expression_index(), source)]);
            }
            if let Some(private_key) = PrivateKey::from_wif(key_text, self.chain) {
                if !is_uncompressed_allowed && !private_key.is_compressed() {
                    return Err("Uncompressed keys are not allowed".to_owned());
                }
                let source = KeySource::Single {
                    key: private_key.public_key(),
                    is_x_only: context == Context::P2tr,
                };
                self.keys.insert(private_key);
                return Ok(vec![(self.take_expression_index(), source)]);
            }
        }
        let root = self.decode_extended_key(key_text)?;
        let derivation = take_derivation(&mut elements, marker);
        let paths = parse_key_paths(
            elements.get(1..).unwrap_or_default(),
            marker,
            PathKind::MultipathAllowed {
                most_paths: self.most_paths,
            },
        )?;
        let expression_index = self.take_expression_index();
        let mut sources = Vec::with_capacity(paths.len());
        for path in paths {
            sources.push((
                expression_index,
                KeySource::Extended {
                    root: root.clone(),
                    path,
                    derivation,
                },
            ));
        }
        Ok(sources)
    }

    /// An `xprv` (its key kept) or an `xpub` of the parser's chain.
    fn decode_extended_key(&mut self, text: &str) -> Result<ExtendedPublicKey, String> {
        if let Some(private) = ExtendedPrivateKey::decode(text, self.chain) {
            let public = private.to_public();
            self.keys.insert(private.private_key.clone());
            return Ok(public);
        }
        ExtendedPublicKey::decode(text, self.chain)
            .ok_or_else(|| message_with("key '", text, "' is not valid"))
    }

    fn take_expression_index(&mut self) -> u32 {
        let index = self.next_expression_index;
        self.next_expression_index = self.next_expression_index.saturating_add(1);
        index
    }
}

/// The steps after `musig()`: `/NUM/.../*`, one path for each of its branches.
fn parse_musig_path(
    text: &str,
    participants: &[Vec<KeyExpression>],
    marker: &mut HardenedMarker,
    most_paths: usize,
) -> Result<(Vec<KeyPath>, Derivation), String> {
    if text.is_empty() {
        return Ok((vec![KeyPath::default()], Derivation::NonRanged));
    }
    if !text.starts_with('/') {
        // Another node leaves this out without a word, and gives other addresses than those that were meant.
        return Err(format!(
            "musig(): '/' is expected before a derivation, not '{text}'"
        ));
    }
    let first_branches = || participants.iter().filter_map(|branches| branches.first());
    let is_extended = |key: &KeyExpression| matches!(key.source, KeySource::Extended { .. });
    if !first_branches().all(is_extended) {
        return Err(
            "musig(): derivation requires all participants to be xpubs or xprvs".to_owned(),
        );
    }
    if first_branches().any(KeyExpression::is_range) {
        return Err(
            "musig(): Cannot have ranged participant keys if musig() also has derivation"
                .to_owned(),
        );
    }
    let mut elements: Vec<&str> = text.split('/').collect();
    let derivation = take_derivation(&mut elements, marker);
    if derivation == Derivation::Hardened {
        return Err("musig(): Cannot have hardened child derivation".to_owned());
    }
    let steps = elements.get(1..).unwrap_or_default();
    let paths = parse_key_paths(steps, marker, PathKind::MultipathAllowed { most_paths });
    let paths = paths.map_err(|error| said_of("musig()", error))?;
    if paths.iter().any(KeyPath::has_hardened_step) {
        return Err("musig(): cannot have hardened derivation steps".to_owned());
    }
    Ok((paths, derivation))
}

/// Which kind of multisig function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MultisigKind {
    Multi { is_sorted: bool },
    MultiA { is_sorted: bool },
}

/// Whether a path may hold a `<a;b>` element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    /// It may, with so many values at most.
    MultipathAllowed {
        most_paths: usize,
    },
    SinglePath,
}

/// The C locale's white space.
fn is_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

/// A multisig threshold.
fn parse_threshold(text: &str) -> Result<u32, String> {
    let is_digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let parsed = if is_digits {
        text.parse::<u32>().ok()
    } else {
        None
    };
    parsed.ok_or_else(|| format!("Multi threshold '{text}' is not valid"))
}

/// The size a key adds to a multisig script: 33 or 65 bytes.
fn key_size_bytes(key: &KeyExpression) -> usize {
    match &key.source {
        KeySource::Single { key, .. } => key.to_bytes().len(),
        KeySource::Extended { .. } | KeySource::Musig(_) => 33,
    }
}

fn check_multisig_counts(
    kind: MultisigKind,
    threshold: u32,
    key_count: usize,
) -> Result<(), String> {
    match kind {
        MultisigKind::Multi { .. } if key_count == 0 || key_count > MAX_PUBKEYS_PER_MULTISIG => {
            return Err(format!(
                "Cannot have {key_count} keys in multisig; must have between 1 and {MAX_PUBKEYS_PER_MULTISIG} keys, inclusive"
            ));
        }
        MultisigKind::MultiA { .. } if key_count == 0 || key_count > MAX_PUBKEYS_PER_MULTI_A => {
            return Err(format!(
                "Cannot have {key_count} keys in multi_a; must have between 1 and {MAX_PUBKEYS_PER_MULTI_A} keys, inclusive"
            ));
        }
        MultisigKind::Multi { .. } | MultisigKind::MultiA { .. } => {}
    }
    if threshold < 1 {
        return Err(format!(
            "Multisig threshold cannot be {threshold}, must be at least 1"
        ));
    }
    let key_count_u32 = u32::try_from(key_count).unwrap_or(u32::MAX);
    if threshold > key_count_u32 {
        return Err(format!(
            "Multisig threshold cannot be larger than the number of keys; threshold is {threshold} but only {key_count} keys specified"
        ));
    }
    Ok(())
}

fn check_multisig_context(
    context: Context,
    key_count: usize,
    script_bytes: usize,
) -> Result<(), String> {
    if context == Context::Top && key_count > MAX_BARE_MULTISIG_KEYS {
        return Err(format!(
            "Cannot have {key_count} pubkeys in bare multisig; only at most {MAX_BARE_MULTISIG_KEYS} pubkeys"
        ));
    }
    let redeem_bytes = script_bytes.saturating_add(3);
    if context == Context::P2sh && redeem_bytes > MAX_SCRIPT_ELEMENT_BYTES {
        return Err(format!(
            "P2SH script is too large, {redeem_bytes} bytes is larger than {MAX_SCRIPT_ELEMENT_BYTES} bytes"
        ));
    }
    Ok(())
}

/// Several argument lists, each one per multipath branch or a single one, turned into one list per
/// branch (a single argument repeated): as many branches as the longest list, and `fewest_branches` at least.
fn align_branches<T: Clone>(
    arguments: &[Vec<T>],
    fewest_branches: usize,
    mismatch: &str,
) -> Result<Vec<Vec<T>>, String> {
    let longest = arguments.iter().map(Vec::len).max().unwrap_or(1);
    let branch_count = longest.max(fewest_branches);
    let mut branches: Vec<Vec<T>> = (0..branch_count)
        .map(|_| Vec::with_capacity(arguments.len()))
        .collect();
    for argument in arguments {
        let is_repeated = argument.len() == 1;
        if !is_repeated && argument.len() != branch_count {
            return Err(mismatch.to_owned());
        }
        for (position, branch) in branches.iter_mut().enumerate() {
            let chosen = if is_repeated {
                argument.first()
            } else {
                argument.get(position)
            };
            let Some(chosen) = chosen else {
                return Err(mismatch.to_owned());
            };
            branch.push(chosen.clone());
        }
    }
    Ok(branches)
}

/// The descriptors of a `tr()`, one per multipath branch.
fn combine_tr(
    internal_keys: &[KeyExpression],
    leaves: Vec<(u8, Expanded)>,
) -> Result<Expanded, String> {
    let depths: Vec<u8> = leaves.iter().map(|(depth, _)| *depth).collect();
    let leaf_scripts: Vec<Expanded> = leaves.into_iter().map(|(_, scripts)| scripts).collect();
    // The internal key has branches too: a leaf that has others is not repeated to reach them.
    let script_branches = align_branches(
        &leaf_scripts,
        internal_keys.len(),
        "tr(): Multipath subscripts have mismatched lengths",
    )?;
    let branch_count = script_branches.len();
    if internal_keys.len() > 1 && internal_keys.len() != branch_count {
        return Err(
            "tr(): Multipath internal key mismatches multipath subscripts lengths".to_owned(),
        );
    }
    let mut descriptors = Vec::with_capacity(branch_count);
    for position in 0..branch_count {
        let internal_key = internal_keys
            .get(position)
            .or_else(|| internal_keys.first())
            .cloned()
            .ok_or_else(String::new)?;
        let scripts = script_branches.get(position).cloned().unwrap_or_default();
        let mut tree = Vec::with_capacity(scripts.len());
        for (depth, script) in depths.iter().zip(scripts) {
            tree.push(TapLeafExpression {
                depth: *depth,
                script,
            });
        }
        descriptors.push(ScriptExpression::Taproot {
            internal_key,
            leaves: tree,
        });
    }
    Ok(descriptors)
}

/// A key origin `[fingerprint/path` (the `]` already split off).
fn parse_origin(text: &str, marker: &mut HardenedMarker) -> Result<KeyOrigin, String> {
    let Some(inside) = text.strip_prefix('[') else {
        let found = text.chars().next().unwrap_or(']');
        return Err(format!(
            "Key origin start '[ character expected but not found, got '{found}' instead"
        ));
    };
    let elements: Vec<&str> = inside.split('/').collect();
    let fingerprint_text = elements.first().copied().unwrap_or("");
    if fingerprint_text.len() != FINGERPRINT_HEX_CHARACTERS {
        return Err(format!(
            "Fingerprint is not 4 bytes ({} characters instead of 8 characters)",
            fingerprint_text.len()
        ));
    }
    if !is_hex(fingerprint_text) {
        return Err(format!("Fingerprint '{fingerprint_text}' is not hex"));
    }
    let bytes = hex_bytes(fingerprint_text);
    let fingerprint: [u8; 4] = bytes.try_into().map_err(|_| String::new())?;
    let mut paths = parse_key_paths(
        elements.get(1..).unwrap_or_default(),
        marker,
        PathKind::SinglePath,
    )?;
    let path = paths.pop().unwrap_or_default();
    Ok(KeyOrigin { fingerprint, path })
}

/// A last element `*`, `*'` or `*h` is removed and named.
fn take_derivation(elements: &mut Vec<&str>, marker: &mut HardenedMarker) -> Derivation {
    if elements.len() < 2 {
        return Derivation::NonRanged;
    }
    match elements.last().copied() {
        Some("*") => {
            elements.pop();
            Derivation::Unhardened
        }
        Some("*'") => {
            elements.pop();
            *marker = HardenedMarker::Apostrophe;
            Derivation::Hardened
        }
        Some("*h") => {
            elements.pop();
            *marker = HardenedMarker::Letter;
            Derivation::Hardened
        }
        Some(_) | None => Derivation::NonRanged,
    }
}

/// The elements after the key, one path per multipath value.
fn parse_key_paths(
    elements: &[&str],
    marker: &mut HardenedMarker,
    kind: PathKind,
) -> Result<Vec<KeyPath>, String> {
    let mut steps: Vec<ChildNumber> = Vec::with_capacity(elements.len());
    let mut substitutes: Option<(usize, Vec<ChildNumber>)> = None;
    for element in elements {
        let is_multipath =
            element.starts_with('<') && element.ends_with('>') && !element.is_empty();
        if !is_multipath {
            steps.push(parse_step(element, marker)?);
            continue;
        }
        let PathKind::MultipathAllowed { most_paths } = kind else {
            return Err(format!(
                "Key path value '{element}' specifies multipath in a section where multipath is not allowed"
            ));
        };
        if substitutes.is_some() {
            return Err("Multiple multipath key path specifiers found".to_owned());
        }
        let values = parse_multipath_values(element, marker, most_paths)?;
        substitutes = Some((steps.len(), values));
        steps.push(ChildNumber::normal(0));
    }
    let Some((placeholder, values)) = substitutes else {
        return Ok(vec![KeyPath::from_steps(steps)]);
    };
    let mut paths = Vec::with_capacity(values.len());
    for value in values {
        let mut branch = steps.clone();
        if let Some(slot) = branch.get_mut(placeholder) {
            *slot = value;
        }
        paths.push(KeyPath::from_steps(branch));
    }
    Ok(paths)
}

/// The values of a `<a;b;…>` element, at least two, `most_paths` at most, and all different.
fn parse_multipath_values(
    element: &str,
    marker: &mut HardenedMarker,
    most_paths: usize,
) -> Result<Vec<ChildNumber>, String> {
    let inside = element
        .strip_prefix('<')
        .and_then(|rest| rest.strip_suffix('>'))
        .unwrap_or("");
    let texts: Vec<&str> = inside.split(';').collect();
    if texts.len() < 2 {
        return Err("Multipath key path specifiers must have at least two items".to_owned());
    }
    if texts.len() > most_paths {
        return Err(format!(
            "Multipath key path specifiers of {} items make too many descriptors for their length: {most_paths} at most",
            texts.len()
        ));
    }
    let mut values: Vec<ChildNumber> = Vec::with_capacity(texts.len());
    for text in texts {
        let value = parse_step(text, marker)?;
        if values.contains(&value) {
            return Err(format!(
                "Duplicated key path value {} in multipath specifier",
                value.encoded()
            ));
        }
        values.push(value);
    }
    Ok(values)
}

fn parse_step(element: &str, marker: &mut HardenedMarker) -> Result<ChildNumber, String> {
    let (step, found_marker) =
        parse_key_path_element(element).map_err(|KeyPathError { message }| message)?;
    if let Some(found_marker) = found_marker {
        *marker = found_marker;
    }
    Ok(step)
}

/// A hex public key: compressed, uncompressed where allowed, or x-only inside `tr()`.
fn parse_hex_key(
    text: &str,
    context: Context,
    is_uncompressed_allowed: bool,
) -> Result<KeySource, String> {
    let bytes = hex_bytes(text);
    // Refused for its form alone, wherever its point is.
    let is_hybrid = bytes.len() == 65 && matches!(bytes.first(), Some(0x06 | 0x07));
    if is_hybrid {
        return Err("Hybrid public keys are not allowed".to_owned());
    }
    if let Some(key) = PublicKey::from_slice(&bytes) {
        if is_uncompressed_allowed || key.is_compressed() {
            return Ok(KeySource::Single {
                key,
                is_x_only: false,
            });
        }
        return Err("Uncompressed keys are not allowed".to_owned());
    }
    if bytes.len() == X_ONLY_KEY_BYTES && context == Context::P2tr {
        let mut full = vec![EVEN_Y_PREFIX];
        full.extend_from_slice(&bytes);
        if let Some(key) = PublicKey::from_slice(&full) {
            return Ok(KeySource::Single {
                key,
                is_x_only: true,
            });
        }
    }
    Err(message_with("Pubkey '", text, "' is invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP32 test vector 1's master key, as a regtest `tprv` and its `tpub`.
    fn master_private() -> String {
        let seed: Vec<u8> = (0_u8..16).collect();
        ExtendedPrivateKey::from_seed(&seed)
            .unwrap()
            .encode(ChainName::Regtest)
            .into_string()
    }

    fn master_public() -> String {
        let seed: Vec<u8> = (0_u8..16).collect();
        ExtendedPrivateKey::from_seed(&seed)
            .unwrap()
            .to_public()
            .encode(ChainName::Regtest)
    }

    fn parse_optional(text: &str) -> Result<ParsedDescriptors, DescriptorError> {
        parse(text, ChainName::Regtest, ChecksumRequirement::Optional)
    }

    fn error_message(text: &str) -> String {
        parse_optional(text).unwrap_err().message
    }

    const GENERATOR: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    #[test]
    fn passing_each_function_parses() {
        let xpub = master_public();
        for text in [
            format!("pk({GENERATOR})"),
            format!("pkh({GENERATOR})"),
            format!("wpkh({xpub}/84h/1h/0h/0/*)"),
            format!("sh(wpkh({xpub}/49h/1h/0h/0/*))"),
            format!("combo({GENERATOR})"),
            format!("multi(1,{GENERATOR},{xpub}/0/*)"),
            format!("sh(sortedmulti(1,{GENERATOR},{xpub}/0/*))"),
            format!("wsh(multi(1,{GENERATOR}))"),
            format!("tr({xpub}/86h/1h/0h/0/*)"),
            format!("tr({GENERATOR},{{pk({xpub}/1/*),multi_a(1,{GENERATOR},{xpub}/2/*)}})"),
            format!("rawtr({})", &GENERATOR[2..]),
            "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)".to_owned(),
            "raw(deadbeef)".to_owned(),
        ] {
            let parsed = parse_optional(&text);
            assert!(parsed.is_ok(), "{text}: {parsed:?}");
        }
    }

    #[test]
    fn breaking_bad_checksums_get_the_messages() {
        assert_eq!(error_message("raw(deadbeef)#a#b"), "Multiple '#' symbols");
        assert_eq!(
            parse(
                "raw(deadbeef)",
                ChainName::Regtest,
                ChecksumRequirement::Required
            )
            .unwrap_err()
            .message,
            "Missing checksum"
        );
        assert_eq!(
            error_message("raw(deadbeef)#89f8spx"),
            "Expected 8 character checksum, not 7 characters"
        );
        assert_eq!(
            error_message("raw(deadbeef)#89f8spxn"),
            "Provided checksum '89f8spxn' does not match computed checksum '89f8spxm'"
        );
    }

    #[test]
    fn breaking_bad_functions_and_keys_get_the_messages() {
        let xpub = master_public();
        assert_eq!(
            error_message("wsh(wpkh(02aa))"),
            "Can only have wpkh() at top level or inside sh()"
        );
        assert_eq!(
            error_message("sh(sh(raw(00)))"),
            "Can only have sh() at top level"
        );
        assert_eq!(
            error_message("pkh(nokey)"),
            "pkh(): key 'nokey' is not valid"
        );
        assert_eq!(error_message("pk(02aa)"), "pk(): Pubkey '02aa' is invalid");
        assert_eq!(error_message("raw(xyz)"), "Raw script is not hex");
        assert_eq!(
            error_message("foo(1)"),
            "'foo(1)' is not a valid descriptor function"
        );
        assert_eq!(error_message("sh(foo)"), "A function is needed within P2SH");
        assert_eq!(
            error_message(&format!("multi(3,{GENERATOR},{GENERATOR})")),
            "Multisig threshold cannot be larger than the number of keys; threshold is 3 but only 2 keys specified"
        );
        assert_eq!(
            error_message(&format!("multi(0,{GENERATOR})")),
            "Multisig threshold cannot be 0, must be at least 1"
        );
        assert_eq!(
            error_message(&format!("wpkh([d34db33f/44h]{xpub}/<0;0>/*)")),
            "wpkh(): Duplicated key path value 0 in multipath specifier"
        );
        assert_eq!(
            error_message(&format!("wpkh([d34db33/44h]{xpub})")),
            "wpkh(): Fingerprint is not 4 bytes (7 characters instead of 8 characters)"
        );
        assert_eq!(error_message("addr(notanaddress)"), "Address is not valid");
    }

    #[test]
    fn neutral_a_public_descriptor_carries_no_private_key() {
        let parsed = parse_optional(&format!("wpkh({}/0/*)", master_public())).unwrap();
        assert!(parsed.keys.is_empty());
        assert_eq!(parsed.descriptors.len(), 1);
        assert!(parsed.descriptors[0].is_range());
    }

    #[test]
    fn inverse_a_private_descriptor_gives_the_key_of_its_public_form() {
        let private = parse_optional(&format!("wpkh({}/0/*)", master_private())).unwrap();
        let public = parse_optional(&format!("wpkh({}/0/*)", master_public())).unwrap();
        assert_eq!(private.descriptors, public.descriptors);
        assert_eq!(private.keys.len(), 1);
    }

    #[test]
    fn derived_multipath_gives_one_descriptor_per_branch_sharing_the_key_index() {
        let parsed = parse_optional(&format!("wpkh({}/<0;1>/*)", master_public())).unwrap();
        assert_eq!(parsed.descriptors.len(), 2);
        let first_keys = parsed.descriptors[0].key_expressions();
        let second_keys = parsed.descriptors[1].key_expressions();
        assert_eq!(
            first_keys[0].expression_index,
            second_keys[0].expression_index
        );
        assert_ne!(first_keys[0].source, second_keys[0].source);
    }

    /// A text that grows leaves what it held where it was: a message that repeats a key has all its room from the start.
    #[test]
    fn derived_a_message_that_repeats_a_key_never_moved() {
        let key = master_private();

        let message = message_with("key '", &key, "' is not valid");
        assert_eq!(message.capacity(), message.len());
        let said = said_of("wpkh()", message);

        assert_eq!(said, format!("wpkh(): key '{key}' is not valid"));
        assert_eq!(said.capacity(), said.len());
    }
}
