//! Headers found in any order, each put after its parent.

use std::collections::{HashMap, VecDeque};

use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_primitives::BlockHash;

/// A header, and what is held of its block.
#[derive(Debug, Clone, Copy)]
pub(super) struct TreeNode<Held> {
    pub(super) hashed: HashedHeader,
    pub(super) held: Held,
}

/// The headers found, and the children of each block.
#[derive(Debug)]
pub(super) struct HeaderTree<Held> {
    nodes: HashMap<BlockHash, TreeNode<Held>>,
    children: HashMap<BlockHash, Vec<BlockHash>>,
}

impl<Held> HeaderTree<Held> {
    pub(super) fn new() -> HeaderTree<Held> {
        HeaderTree {
            nodes: HashMap::new(),
            children: HashMap::new(),
        }
    }

    /// Of a header found twice, the first one is kept.
    pub(super) fn add(&mut self, hashed: HashedHeader, held: Held) {
        let block_hash = hashed.block_hash();
        if self.nodes.contains_key(&block_hash) {
            return;
        }
        let parent = hashed.header().previous_block_hash;
        self.nodes.insert(block_hash, TreeNode { hashed, held });
        self.children.entry(parent).or_default().push(block_hash);
    }

    /// The blocks that some header here comes after.
    pub(super) fn parents(&self) -> impl Iterator<Item = &BlockHash> {
        self.children.keys()
    }

    /// Takes the headers that lead to one of `known`, blocks whose heights are given, from the lowest: each comes after its parent, with its height.
    pub(super) fn take_those_after(
        &mut self,
        known: Vec<(u32, BlockHash)>,
    ) -> Vec<(u32, TreeNode<Held>)> {
        let mut ordered = Vec::with_capacity(self.nodes.len());
        let mut next_ones = VecDeque::from(known);
        while let Some((height, block_hash)) = next_ones.pop_front() {
            if let Some(node) = self.nodes.remove(&block_hash) {
                ordered.push((height, node));
            }
            let children = self.children.remove(&block_hash).unwrap_or_default();
            let child_height = height.saturating_add(1);
            next_ones.extend(children.into_iter().map(|child| (child_height, child)));
        }
        ordered
    }

    /// The headers that nothing leads to.
    pub(super) fn left(&self) -> impl Iterator<Item = &TreeNode<Held>> {
        self.nodes.values()
    }
}
