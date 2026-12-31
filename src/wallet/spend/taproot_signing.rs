//! The witness that spends a taproot output: by its internal key tweaked, else by its output key
//! itself (`rawtr`), else by the leaf that makes the smallest witness.

use bitcoin2050_script::sighash::{TaprootExtension, TapscriptLeaf, TransactionDigests};

use crate::random::NodeRandom;
use crate::script_signing::signing_pair::TaprootSigner;
use crate::wallet::descriptor::SigningKeys;
use crate::wallet::descriptor::taproot::{
    TAPSCRIPT_LEAF_VERSION, TapLeaf, TaprootOutput, tap_tweak,
};
use crate::wallet::script::{OP_1, OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL};

/// `SIGHASH_DEFAULT`: a signature without a hash type byte (BIP341).
const SIGHASH_DEFAULT: u8 = 0x00;
/// The position of the last `OP_CODESEPARATOR` executed when there is none (BIP342).
pub(crate) const NO_CODE_SEPARATOR: u32 = u32::MAX;
/// The opcode that pushes an x-only key: its length.
const PUSH_KEY: u8 = 32;
/// `OP_16`, the last opcode that pushes a small number.
const OP_16: u8 = 0x60;

/// One taproot input to sign.
pub(super) struct TaprootInput<'sign> {
    pub(super) digests: &'sign TransactionDigests<'sign>,
    pub(super) input_index: usize,
    pub(super) private_keys: &'sign SigningKeys,
}

/// A key's part in a signature: tweaked by the tree for the internal key, as it is for an output
/// key or a leaf's.
#[derive(Clone, Copy)]
enum KeyTweak<'tree> {
    None,
    Tree(&'tree TaprootOutput),
}

impl TaprootInput<'_> {
    /// The witness that spends `output_key`, whose tree is `tree` unless the descriptor gives the
    /// output key itself; `None` without the keys for it.
    pub(super) fn witness(
        &self,
        output_key: &[u8; 32],
        tree: Option<&TaprootOutput>,
        random: &mut NodeRandom,
    ) -> Option<Vec<Vec<u8>>> {
        if let Some(tree) = tree
            && let Some(signature) =
                self.signature(&tree.internal_key, KeyTweak::Tree(tree), None, random)
        {
            return Some(vec![signature]);
        }
        if let Some(signature) = self.signature(output_key, KeyTweak::None, None, random) {
            return Some(vec![signature]);
        }
        self.smallest_leaf_witness(tree?, random)
    }

    fn smallest_leaf_witness(
        &self,
        tree: &TaprootOutput,
        random: &mut NodeRandom,
    ) -> Option<Vec<Vec<u8>>> {
        let mut smallest: Option<Vec<Vec<u8>>> = None;
        for leaf in &tree.leaves {
            let Some(mut witness) = self.leaf_signatures(leaf, random) else {
                continue;
            };
            witness.push(leaf.script.clone());
            witness.push(control_block(tree, leaf));
            let is_smaller = smallest
                .as_ref()
                .is_none_or(|kept| witness_bytes(&witness) < witness_bytes(kept));
            if is_smaller {
                smallest = Some(witness);
            }
        }
        smallest
    }

    /// The elements `leaf` takes, first pushed first: its last key's signature comes first, and an
    /// empty element stands for each key that does not sign.
    fn leaf_signatures(&self, leaf: &TapLeaf, random: &mut NodeRandom) -> Option<Vec<Vec<u8>>> {
        let template = LeafTemplate::read_from(&leaf.script)?;
        let executed = TapscriptLeaf {
            tapleaf_hash: leaf.leaf_hash,
            code_separator_position: NO_CODE_SEPARATOR,
        };
        let mut missing = template.required;
        let mut elements = Vec::with_capacity(template.keys.len());
        for key in &template.keys {
            let signature = if missing > 0 {
                self.signature(key, KeyTweak::None, Some(executed), random)
            } else {
                None
            };
            if signature.is_some() {
                missing -= 1;
            }
            elements.push(signature.unwrap_or_default());
        }
        elements.reverse();
        (missing == 0).then_some(elements)
    }

    /// The Schnorr signature by the private key of `public_key`, `None` when the wallet does not
    /// hold it.
    fn signature(
        &self,
        public_key: &[u8; 32],
        tweak: KeyTweak<'_>,
        leaf: Option<TapscriptLeaf>,
        random: &mut NodeRandom,
    ) -> Option<Vec<u8>> {
        let signer = TaprootSigner {
            private_key: self.private_keys.get_by_x_only(public_key)?,
            x_only: public_key,
            tweak: match tweak {
                KeyTweak::None => None,
                KeyTweak::Tree(tree) => {
                    Some(tap_tweak(&tree.internal_key, tree.merkle_root.as_ref()))
                }
            },
        };
        let extension = TaprootExtension { annex: None, leaf };
        let digest = self
            .digests
            .taproot(self.input_index, SIGHASH_DEFAULT, &extension)
            .ok()?;
        let auxiliary = random.next_32_bytes();
        let signature = signer.sign(&digest.digest, &auxiliary)?;
        Some(signature.to_vec())
    }
}

/// A leaf the wallet's descriptors write: its keys in the script's order, and how many must sign.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LeafTemplate {
    pub(crate) keys: Vec<[u8; 32]>,
    pub(crate) required: usize,
}

impl LeafTemplate {
    /// `<key> OP_CHECKSIG`, or `<key> OP_CHECKSIG (<key> OP_CHECKSIGADD)* <k> OP_NUMEQUAL`; `None`
    /// for any other script.
    pub(crate) fn read_from(script: &[u8]) -> Option<LeafTemplate> {
        let mut keys = Vec::new();
        let mut rest = script;
        while let Some((&PUSH_KEY, after_push)) = rest.split_first() {
            let (key, after_key) = after_push.split_first_chunk::<32>()?;
            let (&check, after_check) = after_key.split_first()?;
            let wanted_check = if keys.is_empty() {
                OP_CHECKSIG
            } else {
                OP_CHECKSIGADD
            };
            if check != wanted_check {
                return None;
            }
            keys.push(*key);
            rest = after_check;
        }
        let required = match rest {
            [] => 1,
            [number @ .., OP_NUMEQUAL] => required_count(number)?,
            _ => return None,
        };
        let is_single = rest.is_empty() && keys.len() == 1;
        let is_multiple = !rest.is_empty() && (1..=keys.len()).contains(&required);
        (is_single || is_multiple).then_some(LeafTemplate { keys, required })
    }
}

/// The number a script pushes for the signatures `multi_a` takes, at most 999 (BIP387): one opcode
/// up to 16, one or two little-endian bytes above.
fn required_count(number: &[u8]) -> Option<usize> {
    match number {
        [opcode @ OP_1..=OP_16] => Some(usize::from(opcode - OP_1) + 1),
        [1, low] => Some(usize::from(*low)),
        [2, low, high] => Some(usize::from(u16::from_le_bytes([*low, *high]))),
        _ => None,
    }
}

/// The control block of `leaf` (BIP341): the leaf version with the output key's parity, the
/// internal key, the path to the root.
pub(crate) fn control_block(tree: &TaprootOutput, leaf: &TapLeaf) -> Vec<u8> {
    let mut block = vec![TAPSCRIPT_LEAF_VERSION | u8::from(tree.output_key_is_odd)];
    block.extend_from_slice(&tree.internal_key);
    for sibling in &leaf.merkle_branch {
        block.extend_from_slice(sibling);
    }
    block
}

/// The bytes of a witness's elements, the measure the smallest leaf is chosen by.
fn witness_bytes(witness: &[Vec<u8>]) -> usize {
    witness.iter().map(Vec::len).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::script::multi_a;

    const FIRST_KEY: [u8; 32] = [0x11; 32];
    const SECOND_KEY: [u8; 32] = [0x22; 32];

    #[test]
    fn passing_a_single_key_leaf_takes_one_signature() {
        let mut script = vec![PUSH_KEY];
        script.extend_from_slice(&FIRST_KEY);
        script.push(OP_CHECKSIG);

        assert_eq!(
            LeafTemplate::read_from(&script),
            Some(LeafTemplate {
                keys: vec![FIRST_KEY],
                required: 1
            })
        );
    }

    #[test]
    fn breaking_a_leaf_of_another_script_has_no_template() {
        let mut unfinished = vec![PUSH_KEY];
        unfinished.extend_from_slice(&FIRST_KEY);
        let mut two_checks = unfinished.clone();
        two_checks.push(OP_CHECKSIG);
        two_checks.extend_from_slice(&unfinished);
        two_checks.push(OP_CHECKSIG);

        for script in [Vec::new(), vec![OP_1], unfinished, two_checks] {
            assert_eq!(LeafTemplate::read_from(&script), None, "{script:?}");
        }
    }

    /// BIP387's threshold is written in one opcode, one byte or two.
    #[test]
    fn inverse_the_threshold_written_is_the_one_read() {
        let keys: Vec<[u8; 32]> = (0..600)
            .map(|index: u16| {
                let mut key = [0x33; 32];
                key[..2].copy_from_slice(&index.to_le_bytes());
                key
            })
            .collect();
        for threshold in [1, 16, 17, 127, 128, 255, 256, 600] {
            let template = LeafTemplate::read_from(&multi_a(threshold, &keys)).unwrap();

            assert_eq!(template.required, usize::try_from(threshold).unwrap());
            assert_eq!(template.keys, keys);
        }
    }

    #[test]
    fn neutral_the_keys_keep_the_scripts_order() {
        let template = LeafTemplate::read_from(&multi_a(2, &[SECOND_KEY, FIRST_KEY])).unwrap();

        assert_eq!(template.keys, vec![SECOND_KEY, FIRST_KEY]);
    }

    #[test]
    fn derived_a_control_block_is_33_bytes_and_32_per_level() {
        let leaf = TapLeaf {
            script: vec![OP_1],
            leaf_hash: [0; 32],
            merkle_branch: vec![[1; 32], [2; 32]],
        };
        let tree = TaprootOutput {
            internal_key: FIRST_KEY,
            merkle_root: None,
            output_key: SECOND_KEY,
            output_key_is_odd: true,
            leaves: Vec::new(),
        };

        let block = control_block(&tree, &leaf);

        assert_eq!(block.len(), 33 + 2 * 32);
        assert_eq!(block.first(), Some(&(TAPSCRIPT_LEAF_VERSION | 1)));
    }
}
