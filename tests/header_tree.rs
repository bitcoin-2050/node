//! The bounded tree of side headers under a peer that fills it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::header_tree::{HeaderTree, MAX_TREE_HEADERS, TreeFull, TreeHeader, TreeStatus};
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

const REGTEST_BITS: u32 = 0x207f_ffff;
/// The work of the block every branch leaves from.
const FORK_WORK: u128 = 1_000;
/// A random run's messages: long ones until the tree is nearly full, then short ones, each header
/// of which may cost a search of the whole tree.
const MESSAGES_PER_RUN: u32 = 160;
const LONGEST_MESSAGE_TO_FILL: u64 = 300;
const LONGEST_MESSAGE_ONCE_FULL: u64 = 6;
/// One message out of this many is found invalid.
const MESSAGES_PER_INVALID_BLOCK: u64 = 30;
/// The whole tree is looked at after one message out of this many: at each, the look would cost
/// more than what it looks at.
const MESSAGES_PER_LOOK: u32 = 8;

/// The block of the active chain every branch leaves from.
fn fork() -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([7; 32]))
}

/// `xorshift64`: the same run for the same seed.
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// A header on `parent`, of `own_work` more than it, unlike any other of its `number`.
fn header_on(parent: BlockHash, parent_work: u128, own_work: u128, number: u32) -> TreeHeader {
    let header = BlockHeader {
        version: 0x2000_0000,
        previous_block_hash: parent,
        merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
        time: 1_296_688_602,
        bits: REGTEST_BITS,
        nonce: number,
    };
    TreeHeader {
        header,
        height: 1,
        chain_work: ChainWork::from_u128(parent_work + own_work),
        status: TreeStatus::Valid,
        announced_by: None,
    }
}

/// One branch of `length` headers on the fork.
fn branch_of(length: usize) -> Vec<TreeHeader> {
    let mut parent = (fork(), FORK_WORK);
    let mut branch = Vec::with_capacity(length);
    for number in 0..u32::try_from(length).unwrap() {
        let entry = header_on(parent.0, parent.1, 1, number);
        parent = (entry.header.block_hash(), entry.chain_work.as_u128());
        branch.push(entry);
    }
    branch
}

fn tree_of(entries: &[TreeHeader]) -> HeaderTree {
    let mut tree = HeaderTree::new();
    for entry in entries {
        tree.insert(*entry).unwrap();
    }
    tree
}

/// The most work a valid header of the tree has, as its headers say and as its index finds.
fn best_work(tree: &HeaderTree, seed: u64) -> u128 {
    let is_valid = |entry: &&TreeHeader| entry.status == TreeStatus::Valid;
    let valid_headers = tree.entries().map(|(_, entry)| entry).filter(is_valid);
    let read = valid_headers.map(|entry| entry.chain_work).max();
    let indexed = tree.most_work_where(|_, _| true);
    let indexed_work = indexed.map(|block_hash| tree.get(&block_hash).unwrap().chain_work);
    assert_eq!(indexed_work, read, "seed {seed}: the index by work");
    read.map_or(0, ChainWork::as_u128)
}

/// Every header held has its parent, in the tree or on the active chain.
fn assert_no_orphan(tree: &HeaderTree, seed: u64) {
    for (block_hash, entry) in tree.entries() {
        let parent_hash = entry.header.previous_block_hash;
        let has_parent = parent_hash == fork() || tree.get(&parent_hash).is_some();
        assert!(has_parent, "seed {seed}: {block_hash} lost its parent");
    }
}

/// A `headers` message as the follower takes it: header by header, for the work of its last one,
/// left at the first the tree has no room for.
fn take_message(tree: &mut HeaderTree, message: &[TreeHeader]) -> Result<(), TreeFull> {
    let promised_work = message.last().unwrap().chain_work;
    for entry in message {
        tree.insert_on_the_way_to(*entry, promised_work)?;
    }
    Ok(())
}

/// A random message on the fork or on a header given before, forgotten since or not.
fn random_message(
    draw: &mut Draw,
    given: &HashMap<u64, (BlockHash, u128)>,
    longest: u64,
    next_number: &mut u32,
) -> Vec<TreeHeader> {
    let mut parent = (fork(), FORK_WORK);
    if draw.below(3) == 0 && !given.is_empty() {
        let position = draw.below(u64::try_from(given.len()).unwrap());
        parent = *given.get(&position).unwrap();
    }
    let own_work = u128::from([1_u8, 3, 100][usize::try_from(draw.below(3)).unwrap()]);
    let mut message = Vec::new();
    for _ in 0..=draw.below(longest) {
        let entry = header_on(parent.0, parent.1, own_work, *next_number);
        *next_number += 1;
        parent = (entry.header.block_hash(), entry.chain_work.as_u128());
        message.push(entry);
    }
    message
}

/// One random run; how many headers the tree took in it.
fn run_random_messages(tree: &mut HeaderTree, seed: u64) -> usize {
    let mut draw = Draw(seed);
    let mut given = HashMap::new();
    let mut next_number = 0;
    let mut taken_count = 0;
    for turn in 0..MESSAGES_PER_RUN {
        let room = u64::try_from(MAX_TREE_HEADERS - tree.len()).unwrap();
        let longest = room.clamp(LONGEST_MESSAGE_ONCE_FULL, LONGEST_MESSAGE_TO_FILL);
        let message = random_message(&mut draw, &given, longest, &mut next_number);
        let first_parent = message[0].header.previous_block_hash;
        if first_parent != fork() && tree.get(&first_parent).is_none() {
            continue;
        }
        let is_looked_at = turn % MESSAGES_PER_LOOK == 0;
        let best_before = if is_looked_at {
            best_work(tree, seed)
        } else {
            0
        };

        if take_message(tree, &message).is_ok() {
            taken_count += message.len();
        }

        assert!(tree.len() <= MAX_TREE_HEADERS, "seed {seed}");
        if is_looked_at {
            assert_no_orphan(tree, seed);
            assert!(best_work(tree, seed) >= best_before, "seed {seed}");
        }
        let end = message.last().unwrap();
        let position = u64::try_from(given.len()).unwrap();
        let known_end = (end.header.block_hash(), end.chain_work.as_u128());
        given.insert(position, known_end);
        if draw.below(MESSAGES_PER_INVALID_BLOCK) == 0 {
            tree.mark_invalid_with_descendants(&message[0].header.block_hash());
        }
    }
    taken_count
}

/// Random branches past the bound, some found invalid: no header without its parent, never more
/// than the bound, and the best valid work never lost but by an invalid block.
#[test]
fn derived_a_tree_that_forgets_keeps_its_parents_its_bound_and_its_best_branch() {
    for seed in 1..=3 {
        let mut tree = HeaderTree::new();

        let taken_count = run_random_messages(&mut tree, seed);

        assert!(taken_count > tree.len(), "seed {seed}: nothing forgotten");
    }
}

/// A tree of one branch of `length` headers, the branch, and the time it took to build.
fn timed_tree_of_one_branch(length: usize) -> (HeaderTree, Vec<TreeHeader>, Duration) {
    let branch = branch_of(length);
    let started = Instant::now();
    let tree = tree_of(&branch);
    (tree, branch, started.elapsed())
}

/// A peer whose branch begins with an invalid block chooses its length.
#[test]
fn breaking_a_long_branch_is_marked_invalid_for_less_than_it_took_to_build() {
    let (mut tree, branch, building) = timed_tree_of_one_branch(4_000);
    let started = Instant::now();

    tree.mark_invalid_with_descendants(&branch[0].header.block_hash());

    let marking = started.elapsed();
    let is_invalid = |entry: &TreeHeader| entry.status == TreeStatus::Invalid;
    assert!(tree.entries().all(|(_, entry)| is_invalid(entry)));
    assert!(
        marking < building,
        "built in {building:?}, marked in {marking:?}"
    );
}

/// The refusals that a peer can ask for with one small message each.
const REFUSALS: u32 = 1_000;

/// A thousand refusals of one header by a full tree cost less than filling it did: each is a look,
/// not a search of the whole tree.
fn assert_refusals_cost_less_than_filling(
    tree: &mut HeaderTree,
    refused: TreeHeader,
    filling: Duration,
) {
    let started = Instant::now();
    for _ in 0..REFUSALS {
        assert_eq!(tree.insert(refused), Err(TreeFull));
    }
    let refusals = started.elapsed();
    assert!(
        refusals < filling,
        "filled in {filling:?}, {REFUSALS} refusals in {refusals:?}"
    );
}

/// A full tree that is one branch, and the header after its end: nothing may be forgotten for it
/// (all lead to it), so it is refused, as often as a peer sends it.
#[test]
fn breaking_the_header_after_a_branch_that_fills_the_tree_is_refused_by_a_look() {
    let (mut tree, branch, filling) = timed_tree_of_one_branch(MAX_TREE_HEADERS);
    let end = branch.last().unwrap();
    let end_work = end.chain_work.as_u128();
    let after = header_on(end.header.block_hash(), end_work, 1, u32::MAX);

    assert_refusals_cost_less_than_filling(&mut tree, after, filling);
}

/// The same of a header of no more work than the least held.
#[test]
fn neutral_a_header_of_no_more_work_is_refused_by_a_look() {
    let siblings: Vec<TreeHeader> = (0..u32::try_from(MAX_TREE_HEADERS).unwrap())
        .map(|number| header_on(fork(), FORK_WORK, 1, number))
        .collect();
    let started = Instant::now();
    let mut tree = tree_of(&siblings);
    let filling = started.elapsed();
    let one_more = header_on(fork(), FORK_WORK, 1, u32::MAX);

    assert_refusals_cost_less_than_filling(&mut tree, one_more, filling);
}
