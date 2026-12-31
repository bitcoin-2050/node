//! The headers followed while their blocks are checked, so that the miners work on them meanwhile
//! ([`crate::work_ahead`]): told to the interfaces, which alone read them. Nothing else of the node changes with them.

use std::time::Duration;

use bitcoin2050_block_template::minimum_time_after;
use bitcoin2050_consensus::{
    BlockHeight, HeaderAncestry, HeaderContext, MinimumDifficultyBlocks, NetworkParameters,
    Retargeting, expected_bits,
};
use bitcoin2050_primitives::BlockHash;

use super::Follower;
use crate::branch_ancestry::BranchAncestry;
use crate::chain_work::ChainWork;
use crate::clock::Instant;
use crate::header_rules::{NodeClock, network_parameters_of};
use crate::header_tree::TreeHeader;
use crate::logging::LogCategory;
use crate::peer_pool::PeerId;
use crate::services::chain_view::{BlockBeingChecked, TipReference};
use crate::state::UtxoState;
use crate::work_ahead::{HeaderAhead, HeaderCost, MOST_HEADERS_AHEAD, WorkGiven};

/// How long past its time the interfaces still give a block, for the follower to put the next best in its place: they
/// go back to the last block checked only when it is held by something else.
const TIME_TO_REPLACE: Duration = Duration::from_millis(200);

/// What a header of `bits` costs on `network`. Where the difficulty never moves, the lowest is the one of every block: none is
/// cheaper than another.
fn cost_of(bits: u32, network: &NetworkParameters) -> HeaderCost {
    let is_allowed_to_any_block = network.retargeting() == Retargeting::Enabled
        && network.minimum_difficulty_blocks() != MinimumDifficultyBlocks::Forbidden;
    if is_allowed_to_any_block && bits == network.proof_of_work_limit_bits() {
        HeaderCost::LowestDifficulty
    } else {
        HeaderCost::OwnDifficulty
    }
}

/// What a miner needs to work on `block`, which ends `ancestry`, until `given_until`; `None` when a header is missing under it.
pub(crate) fn what_follows(
    block: TipReference,
    ancestry: &dyn HeaderAncestry,
    network: &'static NetworkParameters,
    given_until: Instant,
) -> Option<BlockBeingChecked> {
    let parent_height = BlockHeight::new(block.height);
    let now = NodeClock::System.now();
    let minimum_time = minimum_time_after(network, parent_height, ancestry).ok()?;
    let context = HeaderContext {
        network,
        parent_height,
        ancestry,
        current_time: now,
    };
    let time = now.seconds().max(minimum_time.seconds());
    let next_bits = expected_bits(u32::try_from(time).ok()?, &context).ok()?;
    Some(BlockBeingChecked {
        block,
        minimum_time: u32::try_from(minimum_time.seconds()).ok()?,
        next_bits,
        given_until,
    })
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Follows the header `entry`, just kept, unless its chain has less work than the active one, or the node is still
    /// catching up.
    pub(super) fn follow_header_ahead(&mut self, block_hash: BlockHash, entry: &TreeHeader) {
        let Some(tip) = self.active.tip() else {
            return;
        };
        if self.interfaces.is_none() || entry.chain_work < tip.chain_work {
            return;
        }
        let (tip_time, tip_work) = (tip.header.time, tip.chain_work);
        if !self.session.has_left_initial_download(tip_time, tip_work) {
            return;
        }
        for (forgotten_hash, forgotten) in self.forgotten_under(entry) {
            if !self.follow_or_say_why_not(forgotten_hash, &forgotten) {
                return;
            }
        }
        if self.follow_or_say_why_not(block_hash, entry) {
            self.give_work_ahead();
        }
    }

    fn follow_or_say_why_not(&mut self, block_hash: BlockHash, entry: &TreeHeader) -> bool {
        let followed = self.work_ahead.follow(self.ahead_of(block_hash, entry));
        if let Err(reason) = &followed {
            crate::log_debug!(
                LogCategory::Net,
                "header {block_hash} at height {} not given to the miners before its block is checked: {reason}",
                entry.height
            );
        }
        followed.is_ok()
    }

    fn ahead_of(&self, block_hash: BlockHash, entry: &TreeHeader) -> HeaderAhead {
        HeaderAhead {
            header: entry.header,
            block_hash,
            height: entry.height,
            chain_work: entry.chain_work,
            announcer: entry.announced_by,
            cost: cost_of(
                entry.header.bits,
                network_parameters_of(self.session.request.chain),
            ),
        }
    }

    /// The headers between the chain checked and `entry` that are not followed any more, the lowest first: a branch that falls behind
    /// has its first blocks let go of, then has the most work after all. The peer that tells of `entry` answers for them too. None when
    /// the branch is longer than can be followed.
    fn forgotten_under(&self, entry: &TreeHeader) -> Vec<(BlockHash, TreeHeader)> {
        let mut branch = Vec::new();
        let mut next = entry.header.previous_block_hash;
        while self.active.height_of(&next).is_none() {
            let Some(under) = self.tree.get(&next) else {
                break;
            };
            if branch.len() >= MOST_HEADERS_AHEAD {
                return Vec::new();
            }
            let answered_for = TreeHeader {
                announced_by: entry.announced_by,
                ..*under
            };
            branch.push((next, answered_for));
            next = under.header.previous_block_hash;
        }
        branch.retain(|(block_hash, _under)| !self.work_ahead.is_followed(block_hash));
        branch.reverse();
        branch
    }

    /// `announcer` tells of the header `block_hash`, which the node has already: its word counts when that of the peer that came
    /// first did not, or whoever is not believed would hold back all the others by coming first.
    pub(super) fn hear_header_again(&mut self, block_hash: &BlockHash, announcer: Option<PeerId>) {
        if self.work_ahead.is_followed(block_hash) || self.is_seen_invalid(block_hash) {
            return;
        }
        let Some(kept) = self.tree.get(block_hash).copied() else {
            return;
        };
        let heard_again = TreeHeader {
            announced_by: announcer,
            ..kept
        };
        self.follow_header_ahead(*block_hash, &heard_again);
    }

    /// The block `block_hash` was refused: the miners leave it at once.
    pub(super) fn note_refused_ahead(&mut self, block_hash: &BlockHash) {
        self.work_ahead.note_refused(block_hash);
        if let Some(attached) = self.interfaces.as_ref() {
            attached
                .published_chain()
                .leave_block_found_here(block_hash);
        }
        self.give_work_ahead();
    }

    /// The block `block_hash` is the active tip, of work `chain_work`.
    pub(super) fn note_checked_ahead(&mut self, block_hash: &BlockHash, chain_work: ChainWork) {
        self.work_ahead.note_checked(block_hash, chain_work);
        self.give_work_ahead();
    }

    /// Takes back the blocks whose time is over.
    pub(super) fn take_back_late_work_ahead(&mut self) {
        let is_one_late = self
            .work_ahead
            .next_deadline()
            .is_some_and(|deadline| deadline <= Instant::now());
        if is_one_late {
            self.give_work_ahead();
        }
    }

    /// Tells the interfaces the block to mine on ahead of its check, or that there is none.
    fn give_work_ahead(&mut self) {
        let active = &self.active;
        let given = self
            .work_ahead
            .choose(Instant::now(), active.tip_work(), |block_hash| {
                active.height_of(block_hash).is_some()
            });
        let being_checked = given.and_then(|given| self.block_being_checked(&given));
        if let Some(attached) = self.interfaces.as_ref() {
            attached
                .published_chain()
                .publish_block_being_checked(being_checked);
        }
        self.log_change_of_work_ahead(being_checked.map(|being_checked| being_checked.block));
    }

    /// What a miner needs to work on the block given.
    fn block_being_checked(&self, given: &WorkGiven) -> Option<BlockBeingChecked> {
        let WorkGiven { ahead, until } = given;
        // A header kept has its ancestors in the tree or the active chain: nothing is missing here.
        let ancestry = BranchAncestry::ending_at(ahead.block_hash, &self.active, &self.tree)?;
        let network = network_parameters_of(self.session.request.chain);
        let block = TipReference {
            block_hash: ahead.block_hash,
            height: ahead.height,
        };
        what_follows(block, &ancestry, network, *until + TIME_TO_REPLACE)
    }

    /// The miners go to `given` from what they had: a line for the operator when they leave a block that failed.
    fn log_change_of_work_ahead(&mut self, given: Option<TipReference>) {
        let left = std::mem::replace(&mut self.given_ahead, given);
        let Some(left) = left.filter(|left| Some(*left) != given) else {
            return;
        };
        let is_checked = self.active.height_of(&left.block_hash).is_some();
        let is_under_the_one_given = given.is_some_and(|given| given.height > left.height);
        if is_checked || is_under_the_one_given {
            return;
        }
        crate::log_info!(
            "block {} at height {} was announced, then refused or not received in time: the miners leave it",
            left.block_hash,
            left.height
        );
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_consensus::Network;

    use super::*;

    fn cost_at_the_limit(network: Network) -> HeaderCost {
        let parameters = NetworkParameters::for_network(network);
        cost_of(parameters.proof_of_work_limit_bits(), parameters)
    }

    /// A block that comes twenty minutes late may be of the lowest difficulty there, while the others cost far more.
    #[test]
    fn breaking_a_header_of_the_lowest_difficulty_costs_nothing_on_testnet3() {
        assert_eq!(
            cost_at_the_limit(Network::Testnet3),
            HeaderCost::LowestDifficulty
        );
    }

    #[test]
    fn breaking_a_header_of_the_lowest_difficulty_costs_nothing_on_testnet4() {
        assert_eq!(
            cost_at_the_limit(Network::Testnet4),
            HeaderCost::LowestDifficulty
        );
    }

    /// The rule is of what a network allows, not of its name.
    #[test]
    fn derived_the_lowest_difficulty_costs_nothing_only_where_a_harder_one_is_the_rule() {
        let networks = [
            Network::Mainnet,
            Network::Testnet3,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ];
        for network in networks {
            let parameters = NetworkParameters::for_network(network);
            let is_a_harder_one_the_rule = parameters.retargeting() == Retargeting::Enabled
                && parameters.minimum_difficulty_blocks() != MinimumDifficultyBlocks::Forbidden;
            let costs_nothing = cost_at_the_limit(network) == HeaderCost::LowestDifficulty;
            assert_eq!(costs_nothing, is_a_harder_one_the_rule, "{network:?}");
        }
    }

    /// On these, no block is ever of the lowest difficulty but when the chain itself is.
    #[test]
    fn neutral_every_header_of_the_mainnet_and_of_a_signet_costs_its_own_difficulty() {
        for network in [Network::Mainnet, Network::Signet] {
            let parameters = NetworkParameters::for_network(network);
            let harder_bits = 0x1703_4219;
            for bits in [parameters.proof_of_work_limit_bits(), harder_bits] {
                assert_eq!(cost_of(bits, parameters), HeaderCost::OwnDifficulty);
            }
        }
    }

    /// Where the target never moves, the lowest difficulty is that of every block: none is cheaper than another.
    #[test]
    fn neutral_a_header_of_regtest_costs_as_much_as_any_other_there() {
        assert_eq!(
            cost_at_the_limit(Network::Regtest),
            HeaderCost::OwnDifficulty
        );
    }

    /// Above the lowest difficulty, a header of a test network costs what it says.
    #[test]
    fn inverse_a_header_harder_than_the_lowest_is_followed_on_a_test_network_too() {
        let parameters = NetworkParameters::for_network(Network::Testnet4);
        assert_eq!(cost_of(0x1a00_ffff, parameters), HeaderCost::OwnDifficulty);
    }
}
