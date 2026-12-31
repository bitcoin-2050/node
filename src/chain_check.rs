//! The chain and its branches compared with themselves (`-checkblockindex`): the blocks follow one another from the first, each with the work
//! of all before it; each header off the chain follows one that is held, and leads nowhere when that one does; and the disk knows the
//! blocks of the chain.

use std::fmt;

use bitcoin2050_primitives::BlockHash;

use crate::active_chain::{ActiveBlock, ActiveChain};
use crate::chain_work::ChainWork;
use crate::header_tree::HeaderTree;
use crate::storage::block_index::{BlockIndex, BlockValidity};

/// How many of the last blocks are looked for by their hash, in the chain and on the disk: a block deeper than these does not leave the
/// chain, and to hash every header each time would cost far more than all the rest.
const LAST_BLOCKS_LOOKED_FOR: u32 = 288;

/// The first thing found that does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokenChain {
    /// The chain does not start with the first block of the network.
    OtherGenesis,
    /// The block at this height does not follow the one below.
    NotLinked { height: u32 },
    /// The work up to this height is not that of the blocks.
    WrongWork { height: u32 },
    /// The block at this height is not found by its hash, or at another height.
    NotFoundByHash { height: u32 },
    /// The disk does not know the block of the chain at this height, or knows it as invalid.
    NotOnTheDisk { height: u32 },
    /// A header off the chain is under a name that is not its own.
    Misnamed(BlockHash),
    /// A block is both on the chain and off it.
    OnBothSides(BlockHash),
    /// A header off the chain follows none that is held.
    Orphan(BlockHash),
    /// Its height is not one more than that of the header it follows.
    WrongHeight(BlockHash),
    /// Its work is not that of its branch.
    WrongBranchWork(BlockHash),
    /// It may lead to a better chain, and the header it follows is invalid.
    ValidAfterInvalid(BlockHash),
    /// One of the lists by which the headers off the chain are looked for holds more or fewer than there are, or others.
    ListsOfTheTree,
    /// A block held off the chain, whose header is not.
    BlockWithoutHeader(BlockHash),
}

impl fmt::Display for BrokenChain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BrokenChain::OtherGenesis => {
                formatter.write_str("the chain starts with another block than its network")
            }
            BrokenChain::NotLinked { height } => {
                write!(
                    formatter,
                    "the block {height} does not follow the one below"
                )
            }
            BrokenChain::WrongWork { height } => {
                write!(
                    formatter,
                    "the work up to the block {height} is not its own"
                )
            }
            BrokenChain::NotFoundByHash { height } => {
                write!(formatter, "the block {height} is not found by its hash")
            }
            BrokenChain::NotOnTheDisk { height } => {
                write!(formatter, "the disk does not know the block {height}")
            }
            BrokenChain::Misnamed(block) => {
                write!(formatter, "the header {block} is under another name")
            }
            BrokenChain::OnBothSides(block) => {
                write!(formatter, "the block {block} is on the chain and off it")
            }
            BrokenChain::Orphan(block) => {
                write!(formatter, "the header {block} follows none that is held")
            }
            BrokenChain::WrongHeight(block) => {
                write!(formatter, "the header {block} is not at its height")
            }
            BrokenChain::WrongBranchWork(block) => {
                write!(formatter, "the work of the header {block} is not its own")
            }
            BrokenChain::ValidAfterInvalid(block) => {
                write!(formatter, "the header {block} follows an invalid one")
            }
            BrokenChain::ListsOfTheTree => {
                formatter.write_str("the lists of the headers off the chain are not those headers")
            }
            BrokenChain::BlockWithoutHeader(block) => {
                write!(formatter, "the block {block} is held without its header")
            }
        }
    }
}

impl std::error::Error for BrokenChain {}

/// Compares the chain with itself, from the block `genesis` of its network to its tip.
///
/// # Errors
///
/// The first thing that does not hold.
pub fn check_chain(active: &ActiveChain, genesis: &BlockHash) -> Result<(), BrokenChain> {
    let Some(mut below) = active.block_at(0) else {
        return Ok(());
    };
    if below.block_hash != *genesis {
        return Err(BrokenChain::OtherGenesis);
    }
    let first_looked_for = active.tip_height().saturating_sub(LAST_BLOCKS_LOOKED_FOR);
    for height in 1..=active.tip_height() {
        let block = active
            .block_at(height)
            .ok_or(BrokenChain::NotLinked { height })?;
        check_link(&below, &block, height)?;
        if height >= first_looked_for {
            check_is_found(active, &block, height)?;
        }
        below = block;
    }
    Ok(())
}

fn check_link(below: &ActiveBlock, block: &ActiveBlock, height: u32) -> Result<(), BrokenChain> {
    if block.header.previous_block_hash != below.block_hash {
        return Err(BrokenChain::NotLinked { height });
    }
    if block.chain_work != with_work_of(below.chain_work, block.header.bits) {
        return Err(BrokenChain::WrongWork { height });
    }
    Ok(())
}

fn check_is_found(
    active: &ActiveChain,
    block: &ActiveBlock,
    height: u32,
) -> Result<(), BrokenChain> {
    let is_its_own_hash = block.header.block_hash() == block.block_hash;
    if is_its_own_hash && active.height_of(&block.block_hash) == Some(height) {
        return Ok(());
    }
    Err(BrokenChain::NotFoundByHash { height })
}

/// Compares the headers off the chain with one another and with the chain they leave.
///
/// # Errors
///
/// The first thing that does not hold.
pub fn check_branches(tree: &HeaderTree, active: &ActiveChain) -> Result<(), BrokenChain> {
    if !tree.has_whole_lists() {
        return Err(BrokenChain::ListsOfTheTree);
    }
    for (block_hash, held) in tree.entries() {
        if held.header.block_hash() != *block_hash {
            return Err(BrokenChain::Misnamed(*block_hash));
        }
        if active.height_of(block_hash).is_some() {
            return Err(BrokenChain::OnBothSides(*block_hash));
        }
        let parent_hash = held.header.previous_block_hash;
        let parent =
            parent_of(&parent_hash, tree, active).ok_or(BrokenChain::Orphan(*block_hash))?;
        if held.height != parent.height.saturating_add(1) {
            return Err(BrokenChain::WrongHeight(*block_hash));
        }
        if held.chain_work != with_work_of(parent.chain_work, held.header.bits) {
            return Err(BrokenChain::WrongBranchWork(*block_hash));
        }
        if !parent.is_valid && held.is_valid() {
            return Err(BrokenChain::ValidAfterInvalid(*block_hash));
        }
    }
    Ok(())
}

/// What a header needs to know of the one it follows.
struct Parent {
    height: u32,
    chain_work: ChainWork,
    is_valid: bool,
}

fn parent_of(block_hash: &BlockHash, tree: &HeaderTree, active: &ActiveChain) -> Option<Parent> {
    if let Some(held) = tree.get(block_hash) {
        return Some(Parent {
            height: held.height,
            chain_work: held.chain_work,
            is_valid: held.is_valid(),
        });
    }
    let height = active.height_of(block_hash)?;
    Some(Parent {
        height,
        chain_work: active.block_at(height)?.chain_work,
        is_valid: true,
    })
}

/// Whether the disk knows the last blocks of the chain, at their height, and holds none of them for invalid.
///
/// # Errors
///
/// The first that it does not know so.
pub fn check_disk(active: &ActiveChain, index: &BlockIndex) -> Result<(), BrokenChain> {
    let first_looked_for = active.tip_height().saturating_sub(LAST_BLOCKS_LOOKED_FOR);
    for height in first_looked_for..=active.tip_height() {
        let entry = active.hash_at(height).and_then(|hash| index.entry(&hash));
        let is_known = entry
            .is_some_and(|entry| entry.height == height && entry.validity != BlockValidity::Failed);
        if !is_known {
            return Err(BrokenChain::NotOnTheDisk { height });
        }
    }
    Ok(())
}

fn with_work_of(chain_work: ChainWork, bits: u32) -> ChainWork {
    chain_work.saturating_add(ChainWork::of_bits(bits))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHeader, Hash256, MerkleRoot};

    use super::*;
    use crate::header_tree::{TreeHeader, TreeStatus};

    /// The least work a block of regtest has.
    const EASIEST_BITS: u32 = 0x207f_ffff;

    fn header_on(parent: BlockHash, nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: parent,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_296_688_602,
            bits: EASIEST_BITS,
            nonce,
        }
    }

    /// A chain of three blocks, and a branch of two headers that leaves it at the first.
    struct Fork {
        active: ActiveChain,
        tree: HeaderTree,
        genesis: BlockHash,
        branch: [TreeHeader; 2],
    }

    fn fork() -> Fork {
        let first_block = header_on(BlockHash::from_hash(Hash256::ZERO), 0);
        let genesis = first_block.block_hash();
        let mut active = ActiveChain::default();
        active.push(first_block);
        let second_block = header_on(genesis, 1);
        active.push(second_block);
        active.push(header_on(second_block.block_hash(), 2));
        let one_block = ChainWork::of_bits(EASIEST_BITS);
        let work_of = |count: u128| ChainWork::from_u128(one_block.as_u128() * count);
        let first = tree_header(header_on(genesis, 3), 1, work_of(2));
        let second = tree_header(header_on(first.header.block_hash(), 4), 2, work_of(3));
        let mut tree = HeaderTree::new();
        for entry in [first, second] {
            tree.insert(entry).unwrap();
        }
        Fork {
            active,
            tree,
            genesis,
            branch: [first, second],
        }
    }

    fn tree_header(header: BlockHeader, height: u32, chain_work: ChainWork) -> TreeHeader {
        TreeHeader {
            header,
            height,
            chain_work,
            status: TreeStatus::Valid,
            announced_by: None,
        }
    }

    /// What is found of the branch when `entry` is held in the place of the header of the same hash.
    fn found_with(entry: TreeHeader) -> BrokenChain {
        let mut fork = fork();
        fork.tree.remove(&entry.header.block_hash());
        fork.tree.insert(entry).unwrap();
        check_branches(&fork.tree, &fork.active).unwrap_err()
    }

    #[test]
    fn passing_a_chain_and_its_branch_hold_together() {
        let fork = fork();
        assert_eq!(check_chain(&fork.active, &fork.genesis), Ok(()));
        assert_eq!(check_branches(&fork.tree, &fork.active), Ok(()));
    }

    #[test]
    fn breaking_a_chain_that_does_not_hold_is_named() {
        let mut fork = fork();
        let stranger = BlockHash::from_hash(Hash256::from_bytes([7; 32]));
        assert_eq!(
            check_chain(&fork.active, &stranger),
            Err(BrokenChain::OtherGenesis)
        );
        // The parent it names is not the tip.
        fork.active.push(header_on(stranger, 9));
        assert!(check_chain(&fork.active, &fork.genesis).is_err());
    }

    #[test]
    fn breaking_a_header_that_does_not_hold_is_named() {
        let [first, second] = fork().branch;
        let hash_of = |entry: &TreeHeader| entry.header.block_hash();
        let higher = TreeHeader {
            height: 3,
            ..second
        };
        let wrong_height = BrokenChain::WrongHeight(hash_of(&second));
        assert_eq!(found_with(higher), wrong_height);
        let heavier = TreeHeader {
            chain_work: ChainWork::from_u128(1_000),
            ..second
        };
        let wrong_work = BrokenChain::WrongBranchWork(hash_of(&second));
        assert_eq!(found_with(heavier), wrong_work);
        let refused = TreeHeader {
            status: TreeStatus::Invalid,
            ..first
        };
        let after_invalid = BrokenChain::ValidAfterInvalid(hash_of(&second));
        assert_eq!(found_with(refused), after_invalid);
    }

    #[test]
    fn breaking_a_header_without_its_place_is_named() {
        let [first, second] = fork().branch;

        let mut without_the_first = fork();
        without_the_first.tree.remove(&first.header.block_hash());
        let orphan = check_branches(&without_the_first.tree, &without_the_first.active);
        let second_hash = second.header.block_hash();
        assert_eq!(orphan, Err(BrokenChain::Orphan(second_hash)));

        let mut on_both_sides = fork();
        let tip = on_both_sides.active.tip().unwrap();
        let entry = tree_header(tip.header, 2, tip.chain_work);
        on_both_sides.tree.insert(entry).unwrap();
        let twice = check_branches(&on_both_sides.tree, &on_both_sides.active);
        assert_eq!(twice, Err(BrokenChain::OnBothSides(tip.block_hash)));
    }

    /// A block marked invalid takes its descendants with it, and what is left holds together.
    #[test]
    fn neutral_a_branch_found_invalid_holds_together() {
        let mut fork = fork();
        let first_hash = fork.branch[0].header.block_hash();
        fork.tree.mark_invalid_with_descendants(&first_hash);
        assert_eq!(check_branches(&fork.tree, &fork.active), Ok(()));
    }

    /// The node goes over to the branch: each block changes sides, one at a time.
    #[test]
    fn inverse_a_branch_that_joins_the_chain_leaves_both_whole() {
        let mut fork = fork();
        while let Some((height, block)) = fork.active.pop_tip() {
            let entry = tree_header(block.header, height, block.chain_work);
            fork.tree.insert(entry).unwrap();
        }
        for entry in fork.branch {
            fork.tree.remove(&entry.header.block_hash());
            fork.active.push(entry.header);
        }
        assert_eq!(check_chain(&fork.active, &fork.genesis), Ok(()));
        assert_eq!(check_branches(&fork.tree, &fork.active), Ok(()));
    }

    /// The disk that does not know the last blocks, or knows them elsewhere.
    #[test]
    fn derived_the_disk_knows_each_of_the_last_blocks() {
        let fork = fork();
        let mut index = BlockIndex::default();
        for height in 0..=1 {
            index.add_header(height, *fork.active.header_at(height).unwrap());
        }
        let found = check_disk(&fork.active, &index);
        assert_eq!(found, Err(BrokenChain::NotOnTheDisk { height: 2 }));
        index.add_header(2, *fork.active.header_at(2).unwrap());
        assert_eq!(check_disk(&fork.active, &index), Ok(()));
    }
}
