//! A taproot output from its internal key and its leaves (BIP341): the leaves given depth first,
//! left to right, each with its depth.

use std::fmt;

use secp256k1::{Parity, Scalar, XOnlyPublicKey};

use crate::wallet::hashes::tagged_hash;

/// The leaf version of BIP342 tapscript (`TAPROOT_LEAF_TAPSCRIPT`).
pub const TAPSCRIPT_LEAF_VERSION: u8 = 0xc0;

/// A leaf of the tree, with what a script-path spend needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapLeaf {
    pub script: Vec<u8>,
    pub leaf_hash: [u8; 32],
    /// The sibling hashes from it to the root: its control block's path.
    pub merkle_branch: Vec<[u8; 32]>,
}

/// A finished taproot output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaprootOutput {
    pub internal_key: [u8; 32],
    /// The root of the leaves, if any.
    pub merkle_root: Option<[u8; 32]>,
    /// The output key, the program of the P2TR output.
    pub output_key: [u8; 32],
    /// Whether the output key's Y is odd: the control block's first bit.
    pub output_key_is_odd: bool,
    /// The leaves, left to right.
    pub leaves: Vec<TapLeaf>,
}

/// Why a taproot output could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaprootError {
    /// The depths do not make a complete binary tree.
    IncompleteTree,
    /// The internal key is not on the curve.
    InvalidInternalKey,
    /// The tweaked key is infinity (probability 2^-128).
    InvalidTweak,
}

impl fmt::Display for TaprootError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TaprootError::IncompleteTree => {
                formatter.write_str("the depths do not make a whole tree")
            }
            TaprootError::InvalidInternalKey => {
                formatter.write_str("the internal key is not on the curve")
            }
            TaprootError::InvalidTweak => formatter.write_str("the tweaked key is not a key"),
        }
    }
}

impl std::error::Error for TaprootError {}

/// The hash of a script in a taproot tree (BIP341).
#[must_use]
pub fn leaf_hash(leaf_version: u8, script: &[u8]) -> [u8; 32] {
    let mut serialized = vec![leaf_version];
    crate::wallet::serialize::write_compact_size(&mut serialized, script.len());
    serialized.extend_from_slice(script);
    tagged_hash("TapLeaf", &[&serialized])
}

/// The two children, smaller first.
#[must_use]
pub fn branch_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    if left <= right {
        tagged_hash("TapBranch", &[left, right])
    } else {
        tagged_hash("TapBranch", &[right, left])
    }
}

/// A node while the tree is built: its hash, its depth, and the leaves under it.
struct PendingNode {
    hash: [u8; 32],
    depth: u8,
    leaf_positions: Vec<usize>,
}

/// The root of `leaves`, each `(depth, script)`, with every leaf's branch.
///
/// # Errors
///
/// [`TaprootError::IncompleteTree`].
fn build_tree(leaves: &[(u8, Vec<u8>)]) -> Result<(Option<[u8; 32]>, Vec<TapLeaf>), TaprootError> {
    let mut built: Vec<TapLeaf> = Vec::with_capacity(leaves.len());
    let mut stack: Vec<PendingNode> = Vec::new();
    for (position, (depth, script)) in leaves.iter().enumerate() {
        let hash = leaf_hash(TAPSCRIPT_LEAF_VERSION, script);
        built.push(TapLeaf {
            script: script.clone(),
            leaf_hash: hash,
            merkle_branch: Vec::new(),
        });
        stack.push(PendingNode {
            hash,
            depth: *depth,
            leaf_positions: vec![position],
        });
        join_siblings(&mut stack, &mut built)?;
    }
    match stack.as_slice() {
        [] => Ok((None, built)),
        [root] if root.depth == 0 => Ok((Some(root.hash), built)),
        _ => Err(TaprootError::IncompleteTree),
    }
}

/// Joins the two nodes on top of the stack while they are siblings (same depth).
fn join_siblings(stack: &mut Vec<PendingNode>, built: &mut [TapLeaf]) -> Result<(), TaprootError> {
    loop {
        let is_pair = match stack.as_slice() {
            [.., left, right] => left.depth == right.depth,
            _ => false,
        };
        if !is_pair {
            return Ok(());
        }
        let (Some(right), Some(left)) = (stack.pop(), stack.pop()) else {
            return Err(TaprootError::IncompleteTree);
        };
        if left.depth == 0 {
            return Err(TaprootError::IncompleteTree);
        }
        for position in &left.leaf_positions {
            if let Some(leaf) = built.get_mut(*position) {
                leaf.merkle_branch.push(right.hash);
            }
        }
        for position in &right.leaf_positions {
            if let Some(leaf) = built.get_mut(*position) {
                leaf.merkle_branch.push(left.hash);
            }
        }
        let mut leaf_positions = left.leaf_positions;
        leaf_positions.extend(right.leaf_positions);
        stack.push(PendingNode {
            hash: branch_hash(&left.hash, &right.hash),
            depth: left.depth - 1,
            leaf_positions,
        });
    }
}

/// The tweak of `internal_key` for `merkle_root` (BIP341).
#[must_use]
pub fn tap_tweak(internal_key: &[u8; 32], merkle_root: Option<&[u8; 32]>) -> [u8; 32] {
    match merkle_root {
        Some(root) => tagged_hash("TapTweak", &[internal_key, root]),
        None => tagged_hash("TapTweak", &[internal_key]),
    }
}

/// The output of `internal_key` and `leaves` (`TaprootBuilder::Finalize`).
///
/// # Errors
///
/// [`TaprootError`].
pub fn build_output(
    internal_key: &[u8; 32],
    leaves: &[(u8, Vec<u8>)],
) -> Result<TaprootOutput, TaprootError> {
    let (merkle_root, built) = build_tree(leaves)?;
    let key = XOnlyPublicKey::from_byte_array(*internal_key)
        .map_err(|_| TaprootError::InvalidInternalKey)?;
    let tweak_bytes = tap_tweak(internal_key, merkle_root.as_ref());
    let tweak = Scalar::from_be_bytes(tweak_bytes).map_err(|_| TaprootError::InvalidTweak)?;
    let (output, parity) = key
        .add_tweak(&tweak)
        .map_err(|_| TaprootError::InvalidTweak)?;
    Ok(TaprootOutput {
        internal_key: *internal_key,
        merkle_root,
        output_key: output.to_byte_array(),
        output_key_is_odd: parity == Parity::Odd,
        leaves: built,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|position| u8::from_str_radix(&text[position..position + 2], 16).unwrap())
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        crate::wallet::descriptor::display::hex_of(bytes)
    }

    fn key_of(text: &str) -> [u8; 32] {
        decode_hex(text).try_into().unwrap()
    }

    #[test]
    fn passing_bip341_wallet_vector_without_scripts() {
        // BIP341 wallet test vectors, scriptPubKey case 0: no script tree.
        let output = build_output(
            &key_of("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d"),
            &[],
        )
        .unwrap();
        assert_eq!(
            hex(&output.output_key),
            "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"
        );
    }

    #[test]
    fn passing_bip341_wallet_vector_with_one_leaf() {
        // BIP341 wallet test vectors, scriptPubKey case 1: one leaf at depth 0.
        let script =
            decode_hex("20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac");
        let output = build_output(
            &key_of("187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27"),
            &[(0, script)],
        )
        .unwrap();
        assert_eq!(
            hex(&output.output_key),
            "147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"
        );
        assert_eq!(
            hex(&output.leaves[0].leaf_hash),
            "5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21"
        );
    }

    #[test]
    fn breaking_an_incomplete_tree_or_a_point_off_the_curve_is_refused() {
        let internal = key_of("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d");
        assert_eq!(
            build_output(&internal, &[(1, vec![0x51])]),
            Err(TaprootError::IncompleteTree)
        );
        assert_eq!(
            build_output(&[0xff; 32], &[]),
            Err(TaprootError::InvalidInternalKey)
        );
    }

    #[test]
    fn neutral_the_branch_hash_does_not_depend_on_the_children_order() {
        assert_eq!(
            branch_hash(&[1; 32], &[2; 32]),
            branch_hash(&[2; 32], &[1; 32])
        );
    }

    #[test]
    fn inverse_each_leaf_branch_leads_back_to_the_root() {
        let internal = key_of("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d");
        let leaves = vec![(1, vec![0x51]), (2, vec![0x52]), (2, vec![0x53])];
        let output = build_output(&internal, &leaves).unwrap();
        assert_eq!(output.leaves.len(), leaves.len());
        for leaf in &output.leaves {
            let mut node = leaf.leaf_hash;
            for sibling in &leaf.merkle_branch {
                node = branch_hash(&node, sibling);
            }
            assert_eq!(Some(node), output.merkle_root);
        }
    }

    #[test]
    fn derived_the_tweak_without_scripts_commits_to_the_key_alone() {
        let internal = [7_u8; 32];
        assert_eq!(
            tap_tweak(&internal, None),
            tagged_hash("TapTweak", &[&internal])
        );
        assert_ne!(
            tap_tweak(&internal, None),
            tap_tweak(&internal, Some(&[0; 32]))
        );
    }
}
