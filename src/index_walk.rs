//! The blocks that an index beside the chain reads next, and where it goes back to when they left the chain. One rule for every index: a block is read after
//! its parent.
//!
//! The chain changes while an index follows it, between any two of its questions. The block at the next height may then stand on another branch than the last
//! one read: taken all the same, it would hide the blocks under it, and what is computed from one block to the next would be wrong from there on.

use std::fmt;

use bitcoin2050_primitives::{Block, BlockHash};
use bitcoin2050_utxo_store::Coin;

use crate::index_end::{IndexFault, UnreadBlock};
use crate::services::chain_view::{ChainEntry, PublishedChain, ReadFailure};
use crate::settings::data_directory::STATE_FILE_NAME;
use crate::starting_over::WHERE_THE_FOLDERS_OF_BLOCKS_ARE;
use crate::sync::{CHAINSTATE_DIRECTORY_NAME, STORAGE_DIRECTORY_NAME};

/// A block that an index has, and its height.
pub(crate) type BlockRead = (BlockHash, u32);

/// Whether a block whose parent is `parent` comes after `last`, the last block that an index has. Without one, the first block of the chain comes.
pub(crate) fn comes_after(last: Option<BlockHash>, parent: BlockHash) -> bool {
    last.is_none_or(|last| last == parent)
}

/// The blocks after `last` on the chain that ends at `tip`, each one the child of the one before. They stop short when the chain changes meanwhile: the
/// index goes back to it then, and asks again.
pub(crate) fn blocks_after<'chain>(
    chain: &'chain PublishedChain,
    tip: &ChainEntry,
    last: Option<BlockRead>,
) -> BlocksAfter<'chain> {
    BlocksAfter {
        chain,
        tip: *tip,
        last,
    }
}

/// See [`blocks_after`].
pub(crate) struct BlocksAfter<'chain> {
    chain: &'chain PublishedChain,
    tip: ChainEntry,
    last: Option<BlockRead>,
}

impl Iterator for BlocksAfter<'_> {
    type Item = ChainEntry;

    fn next(&mut self) -> Option<ChainEntry> {
        let height = self.last.map_or(0, |(_, height)| height.saturating_add(1));
        if height > self.tip.height {
            return None;
        }
        let entry = self.chain.ancestor_at(&self.tip, height)?;
        let last_hash = self.last.map(|(block_hash, _)| block_hash);
        if !comes_after(last_hash, entry.header.previous_block_hash) {
            return None;
        }
        self.last = Some((entry.block_hash, height));
        Some(entry)
    }
}

/// The last block that the chain of `block_hash` shares with the active chain, `block_hash` itself when it is active. The way down goes from each block to
/// its parent, and never by heights: the chain may change on the way. `None` when the node does not know these blocks.
pub(crate) fn last_shared_block(
    chain: &PublishedChain,
    block_hash: &BlockHash,
) -> Option<ChainEntry> {
    let mut current = known_block(chain, block_hash)?;
    while !is_active(chain, &current) {
        current = known_block(chain, &current.header.previous_block_hash)?;
    }
    Some(current)
}

fn is_active(chain: &PublishedChain, block: &ChainEntry) -> bool {
    let at_this_height = chain.active_at(block.height);
    at_this_height.is_some_and(|active| active.block_hash == block.block_hash)
}

/// A node may start under the last block of its indexes: the disk of its coins is not there, or it is asked for another form of them. It connects its blocks
/// again then. An index that went back with it would read them all once more, and a node that prunes no longer has them: the index waits for the chain to come
/// back to its last block. Once it did, a chain that goes down leaves blocks for good, and the index follows it.
#[derive(Debug, Default)]
pub(crate) struct ComingBack {
    has_come_back: bool,
    /// Where the chain was when the last block was found to come: the way to it is long, and is walked once for each tip.
    awaited_from: Option<Standpoint>,
}

/// A chain, for what it says of a block that is to come: its tip, and what the node knows of its branches by now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Standpoint {
    tip_hash: BlockHash,
    are_branches_known: bool,
    /// Those that the indexes stopped on before this start are told first.
    are_branches_left_told: bool,
}

impl ComingBack {
    /// Whether the chain that ends at `tip` is still to come back to `last`, the last block of the index.
    pub(crate) fn is_awaited(
        &mut self,
        chain: &PublishedChain,
        tip: &ChainEntry,
        last: Option<BlockRead>,
    ) -> bool {
        if self.has_come_back {
            return false;
        }
        let standpoint = Standpoint {
            tip_hash: tip.block_hash,
            are_branches_known: chain.are_branches_known(),
            are_branches_left_told: chain.branches_left().are_told(),
        };
        if self.awaited_from == Some(standpoint) {
            return true;
        }
        let is_to_come = last.is_some_and(|(block_hash, _)| {
            // The peers have still to tell the headers that the node lacks: that of a block of the index may be one of them. One that the
            // node knows on a branch that it left is not.
            let may_be_told =
                !standpoint.are_branches_known && known_block(chain, &block_hash).is_none();
            may_be_told || chain.block_to_come(&block_hash).is_some()
        });
        self.has_come_back = !is_to_come;
        self.awaited_from = is_to_come.then_some(standpoint);
        is_to_come
    }
}

/// What the node tells of the last block that an index has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LastBlock {
    Known(ChainEntry),
    /// The node does not know yet the chain it starts on: to be asked again.
    NotToldYet,
    Unknown,
}

pub(crate) fn look_for(chain: &PublishedChain, block_hash: &BlockHash) -> LastBlock {
    // Asked first: a branch told between the two questions is found, never given up.
    let is_its_branch_told = chain.are_branches_known() || chain.branches_left().are_told();
    match known_block(chain, block_hash) {
        Some(entry) => LastBlock::Known(entry),
        None if is_its_branch_told => LastBlock::Unknown,
        None => LastBlock::NotToldYet,
    }
}

/// The block `block_hash`, on the chain, off it, or on a branch that an index stopped on before this start.
pub(crate) fn known_block(chain: &PublishedChain, block_hash: &BlockHash) -> Option<ChainEntry> {
    let published = chain.entry_of(block_hash);
    published.or_else(|| chain.branches_left().entry_of(block_hash))
}

/// Why an index does not get the block that comes next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlockNotRead {
    /// The node does not have it: it may still come, unless the node prunes.
    NotThere,
    /// It is there at a later pass: the node prunes, and has still to validate this block of the history under its snapshot, which the index reads before it
    /// is deleted; or a snapshot takes the place of the chain, and the files of the blocks change place.
    StillToCome,
    /// The node has it, and cannot read it.
    Unreadable(UnreadBlock),
}

impl From<ReadFailure> for BlockNotRead {
    fn from(failure: ReadFailure) -> BlockNotRead {
        match failure {
            ReadFailure::NoStorage | ReadFailure::NotHeld => BlockNotRead::NotThere,
            ReadFailure::Files(reason) => BlockNotRead::Unreadable(UnreadBlock::damaged(reason)),
            ReadFailure::RefusedBySystem(reason) => BlockNotRead::Unreadable(UnreadBlock {
                fault: IndexFault::RefusedBySystem,
                reason,
            }),
        }
    }
}

/// The block of `entry`, with the coins that it spent: of `chain`, or of the history under its snapshot, which a node that prunes deletes as it goes.
pub(crate) fn read_with_spent_coins(
    chain: &PublishedChain,
    entry: &ChainEntry,
) -> Result<(Block, Vec<Coin>), BlockNotRead> {
    let Some(history) = history_deleted_as_it_goes(chain, entry.height) else {
        return read_on(chain, entry);
    };
    // Asked before the block is looked for: one validated meanwhile is found at the next pass.
    let is_to_come = history.tip().is_none_or(|tip| entry.height > tip.height);
    if is_to_come {
        return Err(BlockNotRead::StillToCome);
    }
    let there = history
        .entry_of(&entry.block_hash)
        .ok_or(BlockNotRead::NotThere)?;
    read_on(&history, &there)
}

/// The history under the snapshot of `chain`, when the block at `height` is a part of it and the node prunes: no other place has that block. A node that
/// keeps its history gives it whole once it is validated.
pub(crate) fn history_deleted_as_it_goes(
    chain: &PublishedChain,
    height: u32,
) -> Option<PublishedChain> {
    chain.prune_mode()?;
    let chainstates = chain.chainstates()?;
    let snapshot = chainstates.snapshot()?;
    (height <= snapshot.base.height).then(|| snapshot.background_chain.clone())
}

fn read_on(chain: &PublishedChain, entry: &ChainEntry) -> Result<(Block, Vec<Coin>), BlockNotRead> {
    read_where_it_was(chain, entry).map_err(|not_read| match not_read {
        // Asked after the reading failed: files that change place meanwhile are seen.
        BlockNotRead::Unreadable(_) if chain.may_have_moved(entry) => BlockNotRead::StillToCome,
        other => other,
    })
}

fn read_where_it_was(
    chain: &PublishedChain,
    entry: &ChainEntry,
) -> Result<(Block, Vec<Coin>), BlockNotRead> {
    let block_bytes = chain.read_block(entry)?;
    let block = Block::decode_exact(&block_bytes).map_err(|error| {
        let reason = format!("it is no block: {error}");
        BlockNotRead::Unreadable(UnreadBlock::damaged(reason))
    })?;
    let spent_coins = if entry.height == 0 {
        Vec::new()
    } else {
        chain.read_undo(entry)?.spent_coins
    };
    Ok((block, spent_coins))
}

/// What the owner of a node does of an old block that its files do not give back, and that an index needs.
pub(crate) struct WaysToHaveTheBlockAgain;

impl fmt::Display for WaysToHaveTheBlockAgain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "If the system refuses this file to the node, see who owns it, and the disk it is on. If the files are a copy made while their node ran, stop that node and copy its directory again. Otherwise the node goes on as it is without this index; to have the block again, stop it, remove the folders {STORAGE_DIRECTORY_NAME} and {CHAINSTATE_DIRECTORY_NAME} (or {STATE_FILE_NAME}), leave the wallets, and start again: the node downloads and validates the chain anew. {WHERE_THE_FOLDERS_OF_BLOCKS_ARE}"
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use bitcoin2050_validation::chain::ChainTip;

    use super::*;
    use crate::block_filter_index::RunningIndex;
    use crate::rpc::context::RpcContext;
    use crate::services::chain_view::{ChainPlace, OffChainStatus, PruneMode};
    use crate::test_branches::{Branch, ForkedChain};

    const LONGEST_WAIT: Duration = Duration::from_secs(60);

    /// A node that prunes, on a snapshot whose base is the last block of `forked`: its own chain has the headers alone, and its history shows the first
    /// `validated_count` blocks.
    fn node_on_a_snapshot(forked: &ForkedChain, validated_count: usize) -> PublishedChain {
        let blocks = forked.blocks_up_to(Branch::First);
        let mut without_data = blocks.clone();
        for entry in &mut without_data {
            entry.block_position = None;
            entry.undo_position = None;
        }
        let base = blocks.last().unwrap();
        let (context, _publication) = RpcContext::for_tests_on_snapshot_of(
            ChainTip {
                height: base.height,
                block_hash: base.block_hash,
            },
            forked.published.clone(),
        );
        forked
            .published
            .publish_all(&blocks[..validated_count], Vec::new());
        let chain = context.chain.clone();
        chain.publish_all(&without_data, Vec::new());
        chain.publish_prune_mode(Some(PruneMode::Manual));
        chain
    }

    #[test]
    fn passing_a_history_deleted_as_it_goes_is_read_behind_its_validation() {
        let forked = ForkedChain::new("walk-history", 3, 2);
        let blocks = forked.blocks_up_to(Branch::First);
        let chain = node_on_a_snapshot(&forked, 4);

        let read: Vec<_> = blocks
            .iter()
            .map(|entry| read_with_spent_coins(&chain, entry))
            .map(|read| read.map(|(block, _spent)| block.header.block_hash()))
            .collect();

        let mut expected: Vec<_> = hashes_of(&blocks[..4]).into_iter().map(Ok).collect();
        expected.resize(blocks.len(), Err(BlockNotRead::StillToCome));
        assert_eq!(read, expected);
    }

    /// An index asked for once the node deleted the first blocks: they do not come back.
    #[test]
    fn breaking_a_block_of_the_history_already_deleted_is_not_waited_for() {
        let forked = ForkedChain::new("walk-history-gone", 3, 2);
        let blocks = forked.blocks_up_to(Branch::First);
        let chain = node_on_a_snapshot(&forked, blocks.len());
        let file_number = blocks[1].block_position.unwrap().file_number;

        forked.published.forget_blocks_in_files(&[file_number]);

        let read = read_with_spent_coins(&chain, &blocks[1]);
        assert_eq!(read.unwrap_err(), BlockNotRead::NotThere);
    }

    /// The node keeps its history: an index has it once it is validated, as before.
    #[test]
    fn neutral_a_node_that_does_not_prune_gives_its_history_once_it_is_validated() {
        let forked = ForkedChain::new("walk-history-kept", 3, 2);
        let blocks = forked.blocks_up_to(Branch::First);
        let chain = node_on_a_snapshot(&forked, blocks.len());

        chain.publish_prune_mode(None);

        let read = read_with_spent_coins(&chain, &blocks[1]);
        assert_eq!(read.unwrap_err(), BlockNotRead::NotThere);
    }

    /// The node would wait for ever for an index that cannot read a block of its history, and keep that history whole meanwhile.
    #[test]
    fn derived_an_index_stuck_in_a_history_keeps_nothing_from_the_pruning() {
        let forked = ForkedChain::new("walk-history-stuck", 3, 2);
        let mut blocks = forked.blocks_up_to(Branch::First);
        let chain = node_on_a_snapshot(&forked, blocks.len());
        // Its place holds another block.
        blocks[2].block_position = blocks[1].block_position;
        forked.published.publish_all(&blocks, Vec::new());

        let running = RunningIndex::start(&forked.directory().join("filters"), chain.clone());

        let deadline = Instant::now() + LONGEST_WAIT;
        while chain.prune_lock().is_some() {
            assert!(Instant::now() < deadline, "the index holds the history");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(chain.why_the_node_stops(), None);
        assert!(running.unwrap().stop().is_err());
    }

    /// While a snapshot takes the place of the coins, the files of the blocks change place: what is not found there is not lost, and the log must not have
    /// the owner of the node remove his blocks. Before and after, it is a block that cannot be read.
    #[test]
    fn neutral_a_block_looked_for_while_the_files_change_place_is_not_said_to_be_lost() {
        let forked = ForkedChain::new("walk-files-moving", 3, 2);

        let [before, meanwhile, after] = forked.read_around_a_snapshot(|chain, unreadable| {
            read_with_spent_coins(chain, unreadable).unwrap_err()
        });

        assert_eq!(meanwhile, BlockNotRead::StillToCome);
        assert!(matches!(before, BlockNotRead::Unreadable(_)), "{before:?}");
        assert_eq!(after, before);
    }

    /// The change ended between the moment when the block was named and the one when it was read: its place is another one now.
    #[test]
    fn derived_a_block_that_changed_place_since_it_was_named_is_looked_for_again() {
        let forked = ForkedChain::new("walk-block-moved", 3, 2);
        let named_before = forked.publish_an_unreadable_block(&forked.published);

        forked
            .published
            .publish_all(&forked.blocks_up_to(Branch::First), Vec::new());

        let read = read_with_spent_coins(&forked.published, &named_before);
        assert_eq!(read.unwrap_err(), BlockNotRead::StillToCome);
    }

    fn hashes_of(blocks: &[ChainEntry]) -> Vec<BlockHash> {
        blocks.iter().map(|block| block.block_hash).collect()
    }

    fn read(block: &ChainEntry) -> BlockRead {
        (block.block_hash, block.height)
    }

    #[test]
    fn passing_the_blocks_come_one_after_the_other_up_to_the_tip() {
        let forked = ForkedChain::new("walk-whole", 3, 2);
        let chain = &forked.published;
        let blocks = forked.blocks_up_to(Branch::First);

        let from_the_start: Vec<ChainEntry> =
            blocks_after(chain, forked.tip_of(Branch::First), None).collect();
        let from_the_third: Vec<ChainEntry> =
            blocks_after(chain, forked.tip_of(Branch::First), Some(read(&blocks[2]))).collect();

        assert_eq!(hashes_of(&from_the_start), hashes_of(&blocks));
        assert_eq!(hashes_of(&from_the_third), hashes_of(&blocks[3..]));
    }

    /// The first `active_count` blocks of the first branch on the chain, and the others above it, as a node has them that starts under where it was.
    fn chain_cut_at(forked: &ForkedChain, active_count: usize) -> ChainEntry {
        let blocks = forked.blocks_up_to(Branch::First);
        let (active, above) = blocks.split_at(active_count);
        let mut above = above.to_vec();
        for entry in &mut above {
            entry.place = ChainPlace::OffChain(OffChainStatus::ValidHeaders);
        }
        forked.published.publish_all(active, above);
        *active.last().unwrap()
    }

    #[test]
    fn passing_an_index_waits_for_a_chain_that_starts_under_it() {
        let forked = ForkedChain::new("walk-behind", 3, 2);
        let last = Some(read(forked.tip_of(Branch::First)));
        let mut coming_back = ComingBack::default();

        let awaited: Vec<bool> = (1..=forked.blocks_up_to(Branch::First).len())
            .map(|active_count| {
                let tip = chain_cut_at(&forked, active_count);
                coming_back.is_awaited(&forked.published, &tip, last)
            })
            .collect();

        assert_eq!(awaited, [true, true, true, true, true, false]);
    }

    /// The operator takes the last blocks off the chain while the node runs: they do not come back by themselves.
    #[test]
    fn inverse_a_chain_that_goes_down_afterwards_is_followed() {
        let forked = ForkedChain::new("walk-popped", 3, 2);
        let last = Some(read(forked.tip_of(Branch::First)));
        let mut coming_back = ComingBack::default();
        let whole = chain_cut_at(&forked, forked.blocks_up_to(Branch::First).len());
        assert!(!coming_back.is_awaited(&forked.published, &whole, last));

        let lower_tip = chain_cut_at(&forked, 3);

        assert!(!coming_back.is_awaited(&forked.published, &lower_tip, last));
    }

    /// The blocks were removed with the coins, and the indexes stayed: the node knows no header at first, then those that its peers give. A block that nobody
    /// knows in the end is not to come.
    #[test]
    fn derived_a_block_whose_header_is_still_to_be_told_is_waited_for() {
        let forked = ForkedChain::new("walk-untold", 1, 2);
        let blocks = forked.blocks_up_to(Branch::First);
        let last = Some(read(forked.tip_of(Branch::First)));
        for is_told in [true, false] {
            let chain = PublishedChain::new(forked.published.chain(), None);
            chain.publish_branches_to_come();
            chain.publish_all(&blocks[..1], Vec::new());
            let mut coming_back = ComingBack::default();
            assert!(coming_back.is_awaited(&chain, &blocks[0], last));

            if is_told {
                let mut above = blocks[1..].to_vec();
                for entry in &mut above {
                    entry.place = ChainPlace::OffChain(OffChainStatus::HeadersOnly);
                }
                chain.publish_all(&blocks[..1], above);
            }
            chain.publish_branches_known();

            assert_eq!(coming_back.is_awaited(&chain, &blocks[0], last), is_told);
        }
    }

    /// The chain takes another branch on its way back: nothing is to be waited for, and the index leaves the first one.
    #[test]
    fn breaking_a_chain_that_comes_back_by_another_branch_is_not_waited_for() {
        let forked = ForkedChain::new("walk-elsewhere", 1, 3);
        let last = Some(read(forked.tip_of(Branch::First)));
        let mut coming_back = ComingBack::default();
        let fork = chain_cut_at(&forked, 2);
        assert!(coming_back.is_awaited(&forked.published, &fork, last));

        forked.turn_to(Branch::Second);

        let tip = forked.tip_of(Branch::Second);
        assert!(!coming_back.is_awaited(&forked.published, tip, last));
    }

    /// The node says as it starts that the index stopped on a branch that it left. The headers that its peers have still to tell do not matter then: the chain will not
    /// come back there, and the index leaves that branch at once.
    #[test]
    fn breaking_an_index_that_stopped_on_a_branch_left_waits_for_no_header() {
        let forked = ForkedChain::new("walk-left-and-told", 1, 2);
        let chain = &forked.published;
        let last = Some(read(forked.tip_of(Branch::First)));
        let tip = forked.tip_of(Branch::Second);
        chain.publish_branches_to_come();
        chain.publish_all(&forked.blocks_up_to(Branch::Second), Vec::new());
        let mut coming_back = ComingBack::default();
        assert!(coming_back.is_awaited(chain, tip, last));

        let branch_left = forked.after_the_fork(Branch::First).to_vec();
        chain.branches_left().tell(branch_left);

        assert!(!coming_back.is_awaited(chain, tip, last));
    }

    /// The chain turns once the first block of a branch is read: the next one of the chain is not its child.
    #[test]
    fn breaking_a_chain_that_turns_between_two_blocks_ends_the_walk() {
        let forked = ForkedChain::new("walk-turned", 1, 3);
        let first = forked.after_the_fork(Branch::First);
        let mut walk = blocks_after(
            &forked.published,
            forked.tip_of(Branch::First),
            Some(read(forked.fork())),
        );
        assert_eq!(walk.next().unwrap().block_hash, first[0].block_hash);

        forked.turn_to(Branch::Second);

        assert!(walk.next().is_none());
    }

    #[test]
    fn neutral_blocks_that_come_after_the_tip_asked_for_wait_for_the_next_walk() {
        let forked = ForkedChain::new("walk-longer", 1, 3);
        let first = forked.after_the_fork(Branch::First);

        let walk = blocks_after(&forked.published, &first[0], Some(read(forked.fork())));

        assert_eq!(hashes_of(&walk.collect::<Vec<_>>()), hashes_of(&first[..1]));
        assert_eq!(
            blocks_after(&forked.published, &first[0], Some(read(&first[2]))).count(),
            0
        );
    }

    #[test]
    fn inverse_the_way_back_leads_to_the_last_block_that_both_branches_share() {
        let forked = ForkedChain::new("walk-back", 2, 3);
        let first = forked.after_the_fork(Branch::First);
        let shared_with = |block: &ChainEntry| {
            let shared = last_shared_block(&forked.published, &block.block_hash);
            shared.map(|shared| shared.block_hash)
        };
        assert_eq!(shared_with(&first[1]), Some(first[1].block_hash));

        forked.turn_to(Branch::Second);

        assert_eq!(shared_with(&first[1]), Some(forked.fork().block_hash));
        let unknown = BlockHash::from_hash(bitcoin2050_primitives::Hash256::ZERO);
        assert!(last_shared_block(&forked.published, &unknown).is_none());
    }

    /// A node that starts shows the genesis block alone before it knows its chain, then the branch asked for, then all of them.
    #[test]
    fn breaking_a_block_that_left_before_the_start_is_found_before_the_other_branches() {
        let forked = ForkedChain::new("walk-early", 1, 2);
        let chain = &forked.published;
        let left = forked.tip_of(Branch::First).block_hash;
        chain.publish_branches_to_come();
        chain.publish_all(&forked.blocks_up_to(Branch::Second), Vec::new());
        assert_eq!(look_for(chain, &left), LastBlock::NotToldYet);
        let fork = forked.fork();
        assert_eq!(look_for(chain, &fork.block_hash), LastBlock::Known(*fork));

        let branch = forked.after_the_fork(Branch::First);
        chain.branches_left().tell(branch.to_vec());
        assert_eq!(look_for(chain, &left), LastBlock::Known(branch[1]));
        let shared = last_shared_block(chain, &left);
        assert_eq!(shared.map(|block| block.block_hash), Some(fork.block_hash));

        chain.branches_left().tell(Vec::new());
        assert_eq!(look_for(chain, &left), LastBlock::Unknown);
    }

    /// Whenever the chain turns under it, an index that goes back and asks again has the blocks of the chain, one after the other, and no other.
    #[test]
    fn derived_an_index_has_every_block_whenever_the_chain_turns() {
        let forked = ForkedChain::new("walk-any-moment", 1, 4);
        let chain = &forked.published;
        let block_count = forked.blocks_up_to(Branch::First).len();
        for moment in 0..=block_count {
            for turned_to in [Branch::Second, Branch::First] {
                let left = turned_to.other();
                forked.turn_to(left);
                let mut index: Vec<ChainEntry> = Vec::new();
                let mut walk = blocks_after(chain, forked.tip_of(left), None);
                index.extend(walk.by_ref().take(moment));

                forked.turn_to(turned_to);
                index.extend(walk);
                go_back(chain, &mut index);
                let last = last_of(&index);
                index.extend(blocks_after(chain, forked.tip_of(turned_to), last));

                let expected = hashes_of(&forked.blocks_up_to(turned_to));
                assert_eq!(hashes_of(&index), expected, "{moment}, {turned_to:?}");
            }
        }
    }

    fn last_of(index: &[ChainEntry]) -> Option<BlockRead> {
        index.last().map(read)
    }

    /// Takes from `index` the blocks that left the chain.
    fn go_back(chain: &PublishedChain, index: &mut Vec<ChainEntry>) {
        let shared = index
            .last()
            .and_then(|last| last_shared_block(chain, &last.block_hash));
        index.truncate(shared.map_or(0, |shared| shared.height as usize + 1));
    }
}
