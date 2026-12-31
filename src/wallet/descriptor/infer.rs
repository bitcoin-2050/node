//! The descriptor of a script the wallet derived, written from the script itself: each key with
//! where it comes from, each script behind a hash opened.

use bitcoin2050_miniscript::{Allowed, Flaw, ScriptContext};

use super::KeyOrigin;
use super::display::tree_text;
use super::expand::ExpandedOutput;
use super::miniscript::read_known_script;
use super::taproot::{TapLeaf, TaprootOutput};
use crate::rpc::json::hex_string;
use crate::rpc::script_display::{OutputType, descriptor_checksum, solve};
use crate::wallet::hashes::ripemd160;
use crate::wallet::keys::path::HardenedMarker;
use crate::wallet::keys::{KeyId, PublicKey};

const X_ONLY_KEY_BYTES: u8 = 32;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGADD: u8 = 0xba;

/// The descriptor of `script`, with its checksum; `None` when `expanded` lacks one of its keys or
/// scripts.
#[must_use]
pub fn infer_descriptor(script: &[u8], expanded: &ExpandedOutput) -> Option<String> {
    let body = script_text(script, expanded)?;
    Some(format!("{body}#{}", descriptor_checksum(&body)))
}

/// The key of `expanded` whose x coordinate is `x_only`, and where it comes from.
#[must_use]
pub fn key_of_x_only<'output>(
    expanded: &'output ExpandedOutput,
    x_only: &[u8; 32],
) -> Option<(&'output PublicKey, &'output KeyOrigin)> {
    expanded
        .keys
        .values()
        .find(|(key, _)| key.x_only() == *x_only)
        .map(|(key, origin)| (key, origin))
}

/// The script behind a P2WSH `program`.
#[must_use]
pub fn witness_script_of<'output>(
    expanded: &'output ExpandedOutput,
    program: &[u8; 32],
) -> Option<&'output Vec<u8>> {
    expanded.scripts.get(&ripemd160(program))
}

fn script_text(script: &[u8], expanded: &ExpandedOutput) -> Option<String> {
    let text = match solve(script) {
        // A descriptor writes no hybrid key: such a script is described by its bytes.
        OutputType::PublicKey(key) => {
            PublicKey::from_slice(&key)?;
            format!("pk({})", key_text(&key, expanded))
        }
        OutputType::PublicKeyHash(hash) => format!("pkh({})", hashed_key_text(hash, expanded)?),
        OutputType::WitnessV0KeyHash(hash) => {
            let (key, _) = expanded.keys.get(&KeyId(hash))?;
            if !key.is_compressed() {
                return None;
            }
            format!("wpkh({})", hashed_key_text(hash, expanded)?)
        }
        OutputType::Multisig { required, keys } => {
            let keys: Vec<String> = keys.iter().map(|key| key_text(key, expanded)).collect();
            format!("multi({required},{})", keys.join(","))
        }
        OutputType::ScriptHash(hash) => {
            let redeem_script = expanded.scripts.get(&hash)?;
            format!("sh({})", script_text(redeem_script, expanded)?)
        }
        OutputType::WitnessV0ScriptHash(program) => {
            let witness_script = witness_script_of(expanded, &program)?;
            format!("wsh({})", witness_script_text(witness_script, expanded)?)
        }
        OutputType::WitnessV1Taproot(output_key) => taproot_text(&output_key, expanded),
        OutputType::NonStandard
        | OutputType::Anchor
        | OutputType::NullData
        | OutputType::WitnessUnknown { .. } => return None,
    };
    Some(text)
}

/// The script behind a P2WSH output: one of the simple ones, whose keys are compressed there, or a Miniscript.
fn witness_script_text(script: &[u8], expanded: &ExpandedOutput) -> Option<String> {
    let is_compressed =
        |key: &Vec<u8>| PublicKey::from_slice(key).is_some_and(|key| key.is_compressed());
    let is_simple = match solve(script) {
        OutputType::PublicKey(key) => is_compressed(&key),
        OutputType::PublicKeyHash(hash) => {
            let known = expanded.keys.get(&KeyId(hash));
            known.is_some_and(|(key, _)| key.is_compressed())
        }
        OutputType::Multisig { keys, .. } => keys.iter().all(is_compressed),
        OutputType::WitnessV0KeyHash(_)
        | OutputType::ScriptHash(_)
        | OutputType::WitnessV0ScriptHash(_)
        | OutputType::WitnessV1Taproot(_)
        | OutputType::NonStandard
        | OutputType::Anchor
        | OutputType::NullData
        | OutputType::WitnessUnknown { .. } => false,
    };
    if is_simple {
        return script_text(script, expanded);
    }
    miniscript_text(script, ScriptContext::WitnessV0, expanded)
}

/// `script` as Miniscript, its keys with where they come from; `None` when it is none, or none that a wallet should be paid by. One
/// that nobody can spend is written all the same, as every node writes it.
#[must_use]
pub fn miniscript_text(
    script: &[u8],
    context: ScriptContext,
    expanded: &ExpandedOutput,
) -> Option<String> {
    let expression = read_known_script(script, context, expanded)?;
    let as_written = Allowed::NOTHING.and(Flaw::Unspendable);
    expression.check_allowing(as_written).ok()?;
    let written = expression.map_keys(|key| match key.as_slice().try_into() {
        Ok(x_only) => x_only_text(&x_only, expanded),
        Err(_) => key_text(key, expanded),
    });
    Some(written.to_string())
}

/// `[fingerprint/path]key`, the key alone when `expanded` does not know it.
fn key_text(key: &[u8], expanded: &ExpandedOutput) -> String {
    let known = PublicKey::from_slice(key).and_then(|public| expanded.keys.get(&public.key_id()));
    match known {
        Some((_, origin)) => with_origin(&hex_string(key), origin),
        None => hex_string(key),
    }
}

fn hashed_key_text(key_hash: [u8; 20], expanded: &ExpandedOutput) -> Option<String> {
    let (key, origin) = expanded.keys.get(&KeyId(key_hash))?;
    Some(with_origin(&hex_string(&key.to_bytes()), origin))
}

fn x_only_text(x_only: &[u8; 32], expanded: &ExpandedOutput) -> String {
    match key_of_x_only(expanded, x_only) {
        Some((_, origin)) => with_origin(&hex_string(x_only), origin),
        None => hex_string(x_only),
    }
}

/// A key without a derivation has its own fingerprint and an empty path.
fn with_origin(key_hex: &str, origin: &KeyOrigin) -> String {
    let fingerprint = hex_string(&origin.fingerprint);
    let path = origin.path.to_suffix(HardenedMarker::Letter);
    format!("[{fingerprint}{path}]{key_hex}")
}

/// `tr()` with its tree when both are known, `rawtr()` of the output key otherwise.
fn taproot_text(output_key: &[u8; 32], expanded: &ExpandedOutput) -> String {
    let known = expanded
        .taproot_outputs
        .iter()
        .find(|output| output.output_key == *output_key);
    known
        .and_then(|output| known_taproot_text(output, expanded))
        .unwrap_or_else(|| format!("rawtr({})", x_only_text(output_key, expanded)))
}

/// A part of a tree, whole: how deep it hangs, and its leaves from left to right.
struct Branch<'tree> {
    depth: usize,
    leaves: Vec<&'tree TapLeaf>,
    first: LeafRank<'tree>,
}

/// What a leaf is ranked by: its script, then the path to it, the shorter first.
type LeafRank<'tree> = (&'tree [u8], usize, &'tree [[u8; 32]]);

/// The leaves of a tree, which come from left to right, with each branch turned so that the lowest script is on its left. An output does not
/// say which side is which: whoever finds the tree again from the scripts and the paths to them writes it in this order.
fn in_the_order_of_scripts(leaves: &[TapLeaf]) -> Vec<&TapLeaf> {
    let mut branches: Vec<Branch<'_>> = Vec::new();
    for leaf in leaves {
        let path = leaf.merkle_branch.as_slice();
        let mut joined = Branch {
            depth: path.len(),
            leaves: vec![leaf],
            first: (&leaf.script, path.len(), path),
        };
        while let Some(left) = branches.pop_if(|left| left.depth == joined.depth) {
            joined = join_branches(left, joined);
        }
        branches.push(joined);
    }
    let in_order = branches.into_iter().flat_map(|branch| branch.leaves);
    in_order.collect()
}

fn join_branches<'tree>(one: Branch<'tree>, other: Branch<'tree>) -> Branch<'tree> {
    let (mut left, right) = if other.first < one.first {
        (other, one)
    } else {
        (one, other)
    };
    left.leaves.extend(right.leaves);
    left.depth = left.depth.saturating_sub(1);
    left
}

/// `None` when a leaf is none of the scripts a descriptor writes.
fn known_taproot_text(output: &TaprootOutput, expanded: &ExpandedOutput) -> Option<String> {
    let internal_key = x_only_text(&output.internal_key, expanded);
    if output.leaves.is_empty() {
        return Some(format!("tr({internal_key})"));
    }
    let mut leaves = Vec::with_capacity(output.leaves.len());
    for leaf in in_the_order_of_scripts(&output.leaves) {
        leaves.push((leaf.merkle_branch.len(), leaf_text(&leaf.script, expanded)?));
    }
    Some(format!("tr({internal_key},{})", tree_text(&leaves)))
}

/// `pk()`, `multi_a()`, or any other Miniscript.
fn leaf_text(script: &[u8], expanded: &ExpandedOutput) -> Option<String> {
    let by_keys_alone = leaf_of_keys_text(script, expanded);
    by_keys_alone.or_else(|| miniscript_text(script, ScriptContext::Tapscript, expanded))
}

/// `<key> CHECKSIG`, then `<key> CHECKSIGADD` for each other key and `<threshold> NUMEQUAL`.
fn leaf_of_keys_text(script: &[u8], expanded: &ExpandedOutput) -> Option<String> {
    let (first_key, mut rest) = take_x_only_check(script, OP_CHECKSIG)?;
    if rest.is_empty() {
        return Some(format!("pk({})", x_only_text(&first_key, expanded)));
    }
    let mut keys = vec![x_only_text(&first_key, expanded)];
    while let Some((key, after)) = take_x_only_check(rest, OP_CHECKSIGADD) {
        keys.push(x_only_text(&key, expanded));
        rest = after;
    }
    let threshold = threshold_of(rest)?;
    Some(format!("multi_a({threshold},{})", keys.join(",")))
}

/// The key pushed at the start of `script`, when `opcode` checks it, and what follows.
fn take_x_only_check(script: &[u8], opcode: u8) -> Option<([u8; 32], &[u8])> {
    let after_length = script.strip_prefix(&[X_ONLY_KEY_BYTES])?;
    let (key, rest) = after_length.split_first_chunk::<32>()?;
    Some((*key, rest.strip_prefix(&[opcode])?))
}

/// The number before the last `OP_NUMEQUAL`: `OP_1` to `OP_16`, or pushed on one or two bytes.
fn threshold_of(script: &[u8]) -> Option<u16> {
    match script.strip_suffix(&[OP_NUMEQUAL])? {
        [opcode @ OP_1..=OP_16] => Some(u16::from(opcode - OP_1) + 1),
        [1, value] => Some(u16::from(*value)),
        [2, low, high] => Some(u16::from_le_bytes([*low, *high])),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainName;
    use crate::wallet::descriptor::Descriptor;
    use crate::wallet::descriptor::parse::{ChecksumRequirement, ParsedDescriptors, parse};
    use crate::wallet::keys::extended::ExtendedPrivateKey;

    /// The generator of secp256k1, whose HASH160 starts with `751e76e8`, and twice it, with
    /// `06afd46b`: two keys without a derivation.
    const FIRST_KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const SECOND_KEY: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    fn parsed(text: &str) -> ParsedDescriptors {
        parse(text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap()
    }

    fn expanded_at(descriptor: &Descriptor, position: u32) -> ExpandedOutput {
        descriptor.expand(position, None, None).unwrap().0
    }

    /// The descriptor found again for the first script of `text`, without its checksum.
    fn inferred(text: &str) -> Option<String> {
        let expanded = expanded_at(&parsed(text).descriptors[0], 0);
        let found = infer_descriptor(&expanded.script_pubkeys[0], &expanded)?;
        let (body, checksum) = found.split_once('#').unwrap();
        assert_eq!(checksum, descriptor_checksum(body));
        Some(body.to_owned())
    }

    /// The descriptors of the wallet, single keys and several, whatever hides the script.
    fn every_kind_of_descriptor() -> Vec<String> {
        let seed: Vec<u8> = (0_u8..16).collect();
        let extended = ExtendedPrivateKey::from_seed(&seed)
            .unwrap()
            .to_public()
            .encode(ChainName::Regtest);
        let several = format!("(2,{FIRST_KEY},{extended}/3/*,{SECOND_KEY})");
        let many = vec![format!("{extended}/7/*"); 17].join(",");
        vec![
            format!("pk({extended}/0/*)"),
            format!("pkh({extended}/0/*)"),
            format!("wpkh({extended}/0/*)"),
            format!("sh(wpkh({extended}/0/*))"),
            format!("multi{several}"),
            format!("sh(multi{several})"),
            format!("wsh(sortedmulti{several})"),
            format!("sh(wsh(multi{several}))"),
            format!("wsh(pkh({extended}/0/*))"),
            format!("tr({extended}/0/*)"),
            format!("tr({FIRST_KEY},{{pk({extended}/1/*),{{pk({SECOND_KEY}),multi_a{several}}}}})"),
            format!("tr({FIRST_KEY},multi_a(17,{many}))"),
            format!(
                "tr({FIRST_KEY},multi_a(1,{}))",
                vec![FIRST_KEY; 300].join(",")
            ),
            format!("rawtr({extended}/0/*)"),
        ]
    }

    /// Each key is written with where it comes from, inside whatever hides it.
    #[test]
    fn passing_each_key_is_written_with_its_origin() {
        let first = format!("[751e76e8]{FIRST_KEY}");
        let second = format!("[06afd46b]{SECOND_KEY}");
        let multisig = format!("multi(1,{FIRST_KEY},{SECOND_KEY})");
        let known_multisig = format!("multi(1,{first},{second})");

        assert_eq!(
            inferred(&format!("pkh({FIRST_KEY})")),
            Some(format!("pkh({first})"))
        );
        assert_eq!(
            inferred(&format!("sh(wpkh({FIRST_KEY}))")),
            Some(format!("sh(wpkh({first}))"))
        );
        for (opening, closing) in [("", ""), ("sh(", ")"), ("wsh(", ")"), ("sh(wsh(", "))")] {
            assert_eq!(
                inferred(&format!("{opening}{multisig}{closing}")),
                Some(format!("{opening}{known_multisig}{closing}"))
            );
        }
        assert_eq!(
            inferred(&format!("wpkh([d34db33f/44h/0]{FIRST_KEY})")),
            Some(format!("wpkh([d34db33f/44h/0]{FIRST_KEY})"))
        );
    }

    /// The script of a taproot output says nothing of its tree: it is known, or it is not. No side of a branch is the left one by itself: the
    /// lowest script is written first, as other nodes write it.
    #[test]
    fn passing_a_taproot_tree_is_written_in_the_order_of_its_scripts() {
        let (first, second) = (&FIRST_KEY[2..], &SECOND_KEY[2..]);
        let given = format!("{{pk({second}),{{pk({first}),multi_a(2,{first},{second})}}}}");
        let written = format!("{{{{pk({first}),multi_a(2,{first},{second})}},pk({second})}}");

        let found = inferred(&format!("tr({first},{given})")).unwrap();

        let without_origins = found.replace("[751e76e8]", "").replace("[06afd46b]", "");
        assert_eq!(without_origins, format!("tr({first},{written})"));
        assert_eq!(found.matches("[751e76e8]").count(), 3);
    }

    /// A script whose keys or whose hidden script are not known has no descriptor.
    #[test]
    fn breaking_a_script_that_is_not_known_has_no_descriptor() {
        let known = expanded_at(&parsed(&format!("sh(pk({FIRST_KEY}))")).descriptors[0], 0);
        let unknown = ExpandedOutput::default();
        let hidden = &known.script_pubkeys[0];

        assert!(infer_descriptor(hidden, &known).is_some());
        assert_eq!(infer_descriptor(hidden, &unknown), None);
        for text in ["raw(6a)", "raw(51)", "raw(51024e73)", "raw(5202abcd)"] {
            assert_eq!(inferred(text), None, "{text}");
        }
        for hash_type in [format!("pkh({FIRST_KEY})"), format!("wsh(pk({FIRST_KEY}))")] {
            let expanded = expanded_at(&parsed(&hash_type).descriptors[0], 0);
            assert_eq!(
                infer_descriptor(&expanded.script_pubkeys[0], &unknown),
                None
            );
        }
    }

    /// A taproot output whose tree is not known is described by its output key alone.
    #[test]
    fn neutral_a_taproot_output_of_an_unknown_tree_is_described_by_its_key() {
        let expanded = expanded_at(&parsed(&format!("tr({FIRST_KEY})")).descriptors[0], 0);
        let output_key = hex_string(&expanded.taproot_outputs[0].output_key);

        let text = infer_descriptor(&expanded.script_pubkeys[0], &ExpandedOutput::default());

        assert!(text.unwrap().starts_with(&format!("rawtr({output_key})#")));
    }

    /// Read again, the descriptor found gives the same script, for every kind and at several
    /// positions.
    #[test]
    fn inverse_the_descriptor_found_gives_the_same_script() {
        for text in every_kind_of_descriptor() {
            let descriptor = parsed(&text).descriptors.remove(0);
            for position in [0, 1, 7] {
                let expanded = expanded_at(&descriptor, position);
                let script = &expanded.script_pubkeys[0];

                let found = infer_descriptor(script, &expanded).unwrap();
                let read_again = expanded_at(&parsed(&found).descriptors[0], 0);

                assert_eq!(&read_again.script_pubkeys[0], script, "{found}");
                assert_eq!(infer_descriptor(script, &read_again), Some(found), "{text}");
            }
        }
    }

    /// A leaf that is no checked key is none of the scripts a descriptor writes.
    #[test]
    fn derived_only_the_leaves_of_a_descriptor_are_written() {
        let key = [&[0x20][..], &[7; 32]].concat();
        let written = |tail: &[u8]| {
            let leaf = [key.as_slice(), tail].concat();
            leaf_text(&leaf, &ExpandedOutput::default())
        };
        let key_hex = "07".repeat(32);

        assert_eq!(written(&[0xac]), Some(format!("pk({key_hex})")));
        assert_eq!(
            written(&[0xac, 0x51, 0x9c]),
            Some(format!("multi_a(1,{key_hex})"))
        );
        for other in [
            &[0xad][..],
            &[],
            &[0xac, 0x9c],
            &[0xac, 0x51],
            &[0xac, 0x76, 0x9c],
        ] {
            assert_eq!(written(other), None);
        }
        assert_eq!(leaf_text(&[0x51], &ExpandedOutput::default()), None);
    }
}
