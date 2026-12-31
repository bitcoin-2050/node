//! Which blocks the follower connects without running their scripts: those that the operator, or the release, vouches
//! for (`-assumevalid`). Every other rule is checked on them as on the others.
//!
//! A block is spared when it is an ancestor of the block assumed valid, on the way to the header of most work, which has
//! the work the network is known to have and lies more than two weeks of work above it: who wants a false block spared
//! would have to make that work first.

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_script::ScriptFlags;

use super::passed_scripts::PassedScripts;
use crate::active_chain::ActiveChain;
use crate::assume_valid::{SharedAssumedHeight, TWO_WEEKS_SECONDS, tell_of_the_scripts, why_run};
use crate::branch_ancestry::BranchAncestry;
use crate::chain_work::ChainWork;
use crate::header_tree::HeaderTree;
use crate::mempool::script_cache::BlockScripts;

/// A block about to be connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NextBlock {
    pub(super) hash: BlockHash,
    pub(super) height: u32,
}

/// The chains the follower knows, and what it asks of them.
#[derive(Clone, Copy)]
pub(super) struct KnownChains<'follower> {
    pub(super) active: &'follower ActiveChain,
    pub(super) tree: &'follower HeaderTree,
    pub(super) minimum_chain_work: ChainWork,
    /// Seconds between two blocks.
    pub(super) spacing_seconds: u32,
}

impl KnownChains<'_> {
    fn height_and_work_of(&self, block_hash: &BlockHash) -> Option<(u32, ChainWork)> {
        if let Some(height) = self.active.height_of(block_hash) {
            let block = self.active.block_at(height)?;
            return Some((height, block.chain_work));
        }
        let entry = self.tree.get(block_hash)?;
        Some((entry.height, entry.chain_work))
    }

    /// The header of most work.
    fn best_header(&self) -> Option<BlockHash> {
        let tip = self.active.tip().map(|tip| tip.block_hash);
        self.tree.most_work_above(self.active.tip_work()).or(tip)
    }

    /// Whether `best`, of `best_work`, lies more than two weeks of its own work above a chain of `work`.
    fn buries(&self, best: &BlockHash, best_work: ChainWork, work: ChainWork) -> bool {
        let of_the_active_chain = || self.active.header_at(self.active.height_of(best)?).copied();
        let of_the_tree = || self.tree.get(best).map(|entry| entry.header);
        let Some(header) = of_the_active_chain().or_else(of_the_tree) else {
            return false;
        };
        let gap = best_work.as_u128().saturating_sub(work.as_u128());
        let gap_times_spacing = gap.saturating_mul(u128::from(self.spacing_seconds));
        let needed = TWO_WEEKS_SECONDS
            .saturating_add(1)
            .saturating_mul(ChainWork::of_bits(header.bits).as_u128());
        gap_times_spacing >= needed
    }
}

/// The blocks from a known one down to the active chain, kept from one block connected to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BranchPath {
    last: BlockHash,
    first_height: u32,
    hashes: Vec<BlockHash>,
}

impl BranchPath {
    /// The path to `last` above `height`, which the active chain holds already.
    fn above(height: u32, last: BlockHash, chains: &KnownChains<'_>) -> Option<BranchPath> {
        let ancestry = BranchAncestry::ending_at(last, chains.active, chains.tree)?;
        let first_height = height.saturating_add(1);
        let mut hashes = Vec::new();
        for ancestor_height in first_height..=ancestry.last_height() {
            hashes.push(ancestry.header_at_height(ancestor_height)?.block_hash());
        }
        Some(BranchPath {
            last,
            first_height,
            hashes,
        })
    }

    fn holds(&self, block: NextBlock) -> bool {
        let place = block.height.checked_sub(self.first_height);
        let place = place.and_then(|place| usize::try_from(place).ok());
        place.and_then(|place| self.hashes.get(place)) == Some(&block.hash)
    }

    fn starts_at_or_below(&self, height: u32) -> bool {
        self.first_height <= height
    }
}

/// Whether the scripts of each block are run, as last decided.
#[derive(Debug)]
pub(super) struct ScriptRuns {
    /// The block assumed valid; `None` to run every script.
    assumed: Option<BlockHash>,
    to_assumed: Option<BranchPath>,
    to_best: Option<BranchPath>,
    /// What the verifier of the blocks reads.
    decision: SharedAssumedHeight,
    /// What was decided of the last block; `None` before the first one.
    last_decision: Option<Result<(), &'static str>>,
    passed: PassedScripts,
}

impl ScriptRuns {
    pub(super) fn new(assumed: Option<BlockHash>, decision: SharedAssumedHeight) -> ScriptRuns {
        ScriptRuns {
            assumed,
            to_assumed: None,
            to_best: None,
            decision,
            last_decision: None,
            passed: PassedScripts::default(),
        }
    }

    /// Decides for `block`, and says so in the log when the reason is not the one of the block before.
    pub(super) fn decide(&mut self, block: NextBlock, chains: &KnownChains<'_>) {
        let decided = self.spare(block, chains);
        self.decision.note(decided.is_ok().then_some(block.height));
        if self.last_decision == Some(decided) {
            return;
        }
        self.last_decision = Some(decided);
        tell_of_the_scripts(block.height, &block.hash, decided);
    }

    /// The block `block_hash`, the last one decided on, was found valid: its scripts passed under `rules`, unless they were
    /// spared.
    pub(super) fn note_valid(&mut self, block_hash: BlockHash, rules: ScriptFlags) {
        if matches!(self.last_decision, Some(Err(_))) {
            self.passed.note(block_hash, rules);
        }
    }

    /// The block `block_hash` leaves the chain: what is known of its scripts.
    pub(super) fn passed_scripts_of(&mut self, block_hash: &BlockHash) -> BlockScripts {
        self.passed.take(block_hash)
    }

    /// Spares the scripts of `block`, or says why they are run: whatever is not known has them run.
    fn spare(&mut self, block: NextBlock, chains: &KnownChains<'_>) -> Result<(), &'static str> {
        let assumed = self.assumed.ok_or(why_run::BY_REQUEST)?;
        let (assumed_height, _) = chains
            .height_and_work_of(&assumed)
            .ok_or(why_run::NOT_IN_THE_HEADERS)?;
        if block.height > assumed_height {
            return Err(why_run::ABOVE_THE_ASSUMED);
        }
        if !leads_through(&mut self.to_assumed, assumed, block, chains) {
            return Err(why_run::OFF_THE_ASSUMED_CHAIN);
        }
        let best = chains.best_header().ok_or(why_run::OFF_THE_BEST_CHAIN)?;
        if !leads_through(&mut self.to_best, best, block, chains) {
            return Err(why_run::OFF_THE_BEST_CHAIN);
        }
        let (_, best_work) = chains
            .height_and_work_of(&best)
            .ok_or(why_run::OFF_THE_BEST_CHAIN)?;
        if best_work < chains.minimum_chain_work {
            return Err(why_run::TOO_LITTLE_WORK);
        }
        let (_, work) = chains
            .height_and_work_of(&block.hash)
            .ok_or(why_run::OFF_THE_BEST_CHAIN)?;
        if !chains.buries(&best, best_work, work) {
            return Err(why_run::TOO_RECENT);
        }
        Ok(())
    }
}

/// Whether `block`, the next of the active chain, is on the way to `last`; the path is read once for each `last`.
fn leads_through(
    path: &mut Option<BranchPath>,
    last: BlockHash,
    block: NextBlock,
    chains: &KnownChains<'_>,
) -> bool {
    let is_read = path
        .as_ref()
        .is_some_and(|path| path.last == last && path.starts_at_or_below(block.height));
    if !is_read {
        *path = BranchPath::above(block.height.saturating_sub(1), last, chains);
    }
    path.as_ref().is_some_and(|path| path.holds(block))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHeader, Hash256, MerkleRoot};

    use super::*;
    use crate::header_tree::{TreeHeader, TreeStatus};

    const REGTEST_BITS: u32 = 0x207f_ffff;
    const SPACING_SECONDS: u32 = 600;
    /// The blocks that two weeks make at ten minutes each.
    const TWO_WEEKS_OF_BLOCKS: u32 = 2_016;

    /// The genesis block alone, and the headers of a longer chain.
    struct Scene {
        active: ActiveChain,
        tree: HeaderTree,
        minimum_chain_work: ChainWork,
    }

    fn header_on(parent: BlockHash, nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: parent,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_296_688_602,
            bits: REGTEST_BITS,
            nonce,
        }
    }

    impl Scene {
        fn new() -> Scene {
            let mut active = ActiveChain::default();
            active.push(header_on(BlockHash::from_hash(Hash256::ZERO), 0));
            Scene {
                active,
                tree: HeaderTree::new(),
                minimum_chain_work: ChainWork::ZERO,
            }
        }

        /// The headers of `block_count` blocks after the genesis block; `nonce` tells one branch from another.
        fn add_branch(&mut self, block_count: u32, nonce: u32) -> Vec<NextBlock> {
            let genesis = self.active.block_at(0).unwrap();
            let mut parent = genesis.block_hash;
            let mut chain_work = genesis.chain_work;
            let mut blocks = Vec::new();
            for height in 1..=block_count {
                let header = header_on(parent, nonce);
                parent = header.block_hash();
                chain_work = chain_work.saturating_add(ChainWork::of_bits(REGTEST_BITS));
                let entry = TreeHeader {
                    header,
                    height,
                    chain_work,
                    status: TreeStatus::Valid,
                    announced_by: None,
                };
                self.tree.insert(entry).unwrap();
                blocks.push(NextBlock {
                    hash: parent,
                    height,
                });
            }
            blocks
        }

        fn known(&self) -> KnownChains<'_> {
            KnownChains {
                active: &self.active,
                tree: &self.tree,
                minimum_chain_work: self.minimum_chain_work,
                spacing_seconds: SPACING_SECONDS,
            }
        }

        /// What is decided of `block` when `assumed` is the block assumed valid.
        fn decide(&self, assumed: Option<BlockHash>, block: NextBlock) -> Result<(), &'static str> {
            let mut runs = ScriptRuns::new(assumed, SharedAssumedHeight::default());
            runs.spare(block, &self.known())
        }
    }

    fn unknown_block() -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([9; 32]))
    }

    #[test]
    fn passing_the_blocks_up_to_the_one_assumed_valid_are_spared() {
        let mut scene = Scene::new();
        let chain = scene.add_branch(TWO_WEEKS_OF_BLOCKS + 100, 1);
        let assumed = chain[9];
        assert_eq!(scene.decide(Some(assumed.hash), chain[0]), Ok(()));
        assert_eq!(scene.decide(Some(assumed.hash), assumed), Ok(()));
    }

    /// One reason for each condition, and none is enough by itself.
    #[test]
    fn breaking_a_block_that_misses_one_condition_has_its_scripts_run() {
        let mut scene = Scene::new();
        let chain = scene.add_branch(TWO_WEEKS_OF_BLOCKS + 100, 1);
        let aside = scene.add_branch(20, 2);
        let assumed = Some(chain[9].hash);
        let refusals = [
            (None, chain[0], "assumevalid=0 (always verify)"),
            (
                Some(unknown_block()),
                chain[0],
                "assumevalid hash not in headers",
            ),
            (assumed, chain[10], "block height above assumevalid height"),
            (assumed, aside[0], "block not in assumevalid chain"),
            (
                Some(aside[9].hash),
                aside[0],
                "block not in best header chain",
            ),
        ];
        for (named, block, reason) in refusals {
            assert_eq!(scene.decide(named, block), Err(reason));
        }
        scene.minimum_chain_work = ChainWork::from_u128(u128::MAX);
        let reason = "best header chainwork below minimumchainwork";
        assert_eq!(scene.decide(assumed, chain[0]), Err(reason));
    }

    /// Two weeks of blocks above it are not enough: one more is needed.
    #[test]
    fn breaking_a_block_buried_by_two_weeks_and_no_more_has_its_scripts_run() {
        let mut scene = Scene::new();
        let chain = scene.add_branch(TWO_WEEKS_OF_BLOCKS + 2, 1);
        let assumed = Some(chain[9].hash);
        assert_eq!(scene.decide(assumed, chain[0]), Ok(()));
        let reason = "block too recent relative to best header";
        assert_eq!(scene.decide(assumed, chain[1]), Err(reason));
    }

    #[test]
    fn neutral_what_was_decided_of_a_block_says_nothing_of_the_next() {
        let mut scene = Scene::new();
        let chain = scene.add_branch(TWO_WEEKS_OF_BLOCKS + 100, 1);
        let decision = SharedAssumedHeight::default();
        let mut runs = ScriptRuns::new(Some(chain[9].hash), decision.clone());
        runs.decide(chain[9], &scene.known());
        assert_eq!(decision.height(), Some(10));
        runs.decide(chain[10], &scene.known());
        assert_eq!(decision.height(), None);
    }

    /// Of a block spared, nothing is said when it leaves the chain: the scripts of the block that takes its place are run.
    #[test]
    fn derived_only_the_blocks_whose_scripts_were_run_are_said_to_have_passed() {
        let mut scene = Scene::new();
        let chain = scene.add_branch(TWO_WEEKS_OF_BLOCKS + 100, 1);
        let rules = ScriptFlags::POST_TAPROOT;
        let mut runs = ScriptRuns::new(Some(chain[9].hash), SharedAssumedHeight::default());
        runs.note_valid(chain[8].hash, rules);
        for block in [chain[9], chain[10]] {
            runs.decide(block, &scene.known());
            runs.note_valid(block.hash, rules);
        }

        assert_eq!(
            runs.passed_scripts_of(&chain[8].hash),
            BlockScripts::Unknown
        );
        assert_eq!(
            runs.passed_scripts_of(&chain[9].hash),
            BlockScripts::Unknown
        );
        let run = runs.passed_scripts_of(&chain[10].hash);
        assert_eq!(run, BlockScripts::PassedUnder(rules));
    }

    /// The path kept from the block before leads to the same decision as one read again.
    #[test]
    fn inverse_a_decision_made_along_the_way_is_the_one_made_afresh() {
        let mut scene = Scene::new();
        let chain = scene.add_branch(TWO_WEEKS_OF_BLOCKS + 100, 1);
        let assumed = Some(chain[199].hash);
        let mut along_the_way = ScriptRuns::new(assumed, SharedAssumedHeight::default());
        for block in chain.iter().take(210) {
            let kept = along_the_way.spare(*block, &scene.known());
            assert_eq!(
                kept,
                scene.decide(assumed, *block),
                "height {}",
                block.height
            );
        }
    }

    /// Another branch overtakes the one of the block assumed valid: its blocks are not spared any more.
    #[test]
    fn derived_a_chain_of_more_work_elsewhere_ends_it() {
        let mut scene = Scene::new();
        let chain = scene.add_branch(TWO_WEEKS_OF_BLOCKS + 100, 1);
        let mut runs = ScriptRuns::new(Some(chain[9].hash), SharedAssumedHeight::default());
        assert_eq!(runs.spare(chain[0], &scene.known()), Ok(()));
        scene.add_branch(TWO_WEEKS_OF_BLOCKS + 200, 2);
        let reason = "block not in best header chain";
        assert_eq!(runs.spare(chain[1], &scene.known()), Err(reason));
    }
}
