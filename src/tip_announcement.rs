//! What the node tells its peers of a new tip, once it has left its initial download.

use std::time::Duration;

use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_p2p::message::{InventoryEntry, InventoryKind, InventoryList, NetworkMessage};
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::chain_work::ChainWork;

/// The most blocks announced at one new tip: `MAX_BLOCKS_TO_ANNOUNCE`.
pub const MAX_BLOCKS_TO_ANNOUNCE: usize = 8;

/// How old a tip may be for the node to have left its initial download: 24 hours.
pub const MAX_TIP_AGE: Duration = Duration::from_hours(24);

/// Whether the node is still in its initial download: latched once it leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitialDownload {
    has_left: bool,
    max_tip_age: Duration,
    /// The work of the chain that the node left before it had the blocks of a better one; none otherwise.
    work_left: ChainWork,
    /// The node still stands on the chain that it leaves: its last block says nothing yet.
    is_going_back: bool,
}

impl Default for InitialDownload {
    fn default() -> InitialDownload {
        InitialDownload::new()
    }
}

/// What the initial-download rule reads of a tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipFacts {
    /// The tip's header time.
    pub time_seconds: u32,
    /// The work of the chain up to the tip.
    pub chain_work: ChainWork,
}

impl InitialDownload {
    /// In the initial download, as every node starts.
    #[must_use]
    pub const fn new() -> InitialDownload {
        InitialDownload::ending_with_a_tip_aged(MAX_TIP_AGE)
    }

    /// The same, over with a tip `max_tip_age` old at most (`-maxtipage`).
    #[must_use]
    pub const fn ending_with_a_tip_aged(max_tip_age: Duration) -> InitialDownload {
        InitialDownload {
            has_left: false,
            max_tip_age,
            work_left: ChainWork::ZERO,
            is_going_back: false,
        }
    }

    /// In the initial download again, by the same rule.
    #[must_use]
    pub const fn started_again(self) -> InitialDownload {
        InitialDownload::ending_with_a_tip_aged(self.max_tip_age)
    }

    /// The same, for a node that leaves a chain of `work_left` before it has the blocks of a better one: a recent tip of less work does not
    /// end it.
    #[must_use]
    pub const fn started_again_under(self, work_left: ChainWork) -> InitialDownload {
        InitialDownload {
            work_left,
            ..self.started_again()
        }
    }

    /// The same, that nothing ends before [`InitialDownload::gone_back`].
    #[must_use]
    pub const fn while_going_back(self) -> InitialDownload {
        InitialDownload {
            is_going_back: true,
            ..self
        }
    }

    /// The same, once the node stands under the chain that it left.
    #[must_use]
    pub const fn gone_back(self) -> InitialDownload {
        InitialDownload {
            is_going_back: false,
            ..self
        }
    }

    /// Whether the initial download was found over at the last look.
    #[must_use]
    pub const fn has_left(&self) -> bool {
        self.has_left
    }

    /// Whether the initial download is over: once `tip` has `minimum_chain_work` and is recent enough at `now`, and for
    /// good after that.
    pub fn has_left_after(
        &mut self,
        tip: TipFacts,
        minimum_chain_work: ChainWork,
        now: UnixTimeSeconds,
    ) -> bool {
        if self.has_left {
            return true;
        }
        if self.is_going_back {
            return false;
        }
        let max_tip_age_seconds = i64::try_from(self.max_tip_age.as_secs()).unwrap_or(i64::MAX);
        let oldest_recent_seconds = now.seconds().saturating_sub(max_tip_age_seconds);
        let is_recent = i64::from(tip.time_seconds) >= oldest_recent_seconds;
        let has_minimum_work = tip.chain_work >= minimum_chain_work.max(self.work_left);
        self.has_left = is_recent && has_minimum_work;
        self.has_left
    }
}

/// A new block of the active chain, to announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewBlock {
    pub height: u32,
    pub header: BlockHeader,
}

/// What the node knows of one peer's view of the active chain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerView {
    /// Whether the peer sent `sendheaders`.
    pub prefers_headers: bool,
    /// The height up to which our active chain leads to the best block the peer announced: that
    /// block's own when it is on it, that of its last ancestor on it otherwise.
    pub best_known_height: Option<u32>,
    /// The same of the best header we sent it, if any.
    pub best_sent_height: Option<u32>,
}

/// Whether a peer asked us to push new blocks as compact blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CompactBlockWish {
    /// It did not.
    #[default]
    NotAsked,
    /// It did: high-bandwidth mode.
    HighBandwidth,
}

impl PeerView {
    /// Whether the peer has the block of the active chain at `height`.
    #[must_use]
    pub fn has_header_at(&self, height: u32) -> bool {
        let is_below =
            |known_height: Option<u32>| known_height.is_some_and(|known| known >= height);
        is_below(self.best_known_height) || is_below(self.best_sent_height)
    }
}

/// What to send one peer at a new tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Announcement {
    /// Nothing: the peer has every new block, or nothing would connect.
    Nothing,
    /// These headers, the first one the peer lacks first.
    Headers(Vec<BlockHeader>),
    /// This one new block, as a compact block (BIP152, high bandwidth).
    CompactBlock(BlockHeader),
    /// An `inv` of the new tip alone.
    Inventory(BlockHash),
}

/// The `inv` that names `block_hash` alone: a block is announced as `MSG_BLOCK`.
#[must_use]
pub fn inventory_of_block(block_hash: BlockHash) -> Option<NetworkMessage> {
    let entry = InventoryEntry {
        kind: InventoryKind::BLOCK,
        hash: *block_hash.as_hash(),
    };
    InventoryList::new(vec![entry])
        .ok()
        .map(NetworkMessage::Inventory)
}

/// The blocks to announce at a new tip: the last [`MAX_BLOCKS_TO_ANNOUNCE`] of `connected`, the
/// blocks connected since the previous tip, in chain order.
#[must_use]
pub fn blocks_to_announce(connected: &[NewBlock]) -> &[NewBlock] {
    let first_kept = connected.len().saturating_sub(MAX_BLOCKS_TO_ANNOUNCE);
    connected.get(first_kept..).unwrap_or_default()
}

/// What to send `peer` for `new_blocks`, in chain order and connected to each other: the choice
/// between headers and an `inv`.
#[must_use]
pub fn announcement_for(peer: &PeerView, new_blocks: &[NewBlock]) -> Announcement {
    announcement_with_compact_blocks(peer, CompactBlockWish::NotAsked, new_blocks)
}

/// [`announcement_for`] for a peer whose wish for compact blocks is `wish`: one new block it lacks
/// goes to it as a compact block when it asked for high bandwidth.
#[must_use]
pub fn announcement_with_compact_blocks(
    peer: &PeerView,
    wish: CompactBlockWish,
    new_blocks: &[NewBlock],
) -> Announcement {
    let Some(tip) = new_blocks.last() else {
        return Announcement::Nothing;
    };
    let wants_compact_blocks = wish == CompactBlockWish::HighBandwidth;
    let is_too_many = new_blocks.len() > MAX_BLOCKS_TO_ANNOUNCE;
    let may_send_compact = wants_compact_blocks && new_blocks.len() == 1;
    if (peer.prefers_headers || may_send_compact) && !is_too_many {
        match headers_the_peer_lacks(peer, new_blocks) {
            HeaderRelay::Send(headers) => {
                if let ([header], true) = (headers.as_slice(), wants_compact_blocks) {
                    return Announcement::CompactBlock(*header);
                }
                if peer.prefers_headers {
                    return Announcement::Headers(headers);
                }
            }
            HeaderRelay::NothingNew => return Announcement::Nothing,
            HeaderRelay::RevertToInventory => {}
        }
    }
    if peer.has_header_at(tip.height) {
        return Announcement::Nothing;
    }
    Announcement::Inventory(tip.header.block_hash())
}

/// The outcome of the walk over the blocks to announce by headers.
enum HeaderRelay {
    /// The headers from the first one the peer lacks.
    Send(Vec<BlockHeader>),
    /// The peer has them all.
    NothingNew,
    /// The peer lacks the parent of the first one it lacks: nothing would connect.
    RevertToInventory,
}

/// The walk: skip the headers the peer has, start at the first it lacks if it has that one's
/// parent, then send every header after it.
fn headers_the_peer_lacks(peer: &PeerView, new_blocks: &[NewBlock]) -> HeaderRelay {
    let mut headers = Vec::new();
    for new_block in new_blocks {
        let has_started = !headers.is_empty();
        if has_started {
            headers.push(new_block.header);
            continue;
        }
        if peer.has_header_at(new_block.height) {
            continue;
        }
        let has_parent = match new_block.height.checked_sub(1) {
            None => true,
            Some(parent_height) => peer.has_header_at(parent_height),
        };
        if !has_parent {
            return HeaderRelay::RevertToInventory;
        }
        headers.push(new_block.header);
    }
    if headers.is_empty() {
        return HeaderRelay::NothingNew;
    }
    HeaderRelay::Send(headers)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_consensus::UnixTimeSeconds;
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};

    use super::{
        Announcement, CompactBlockWish, InitialDownload, MAX_BLOCKS_TO_ANNOUNCE, MAX_TIP_AGE,
        NewBlock, PeerView, TipFacts, announcement_for, announcement_with_compact_blocks,
        blocks_to_announce,
    };
    use crate::chain_work::ChainWork;

    const NOW_SECONDS: i64 = 1_766_000_000;
    const MINIMUM_WORK: ChainWork = ChainWork::from_u128(1_000);

    fn tip_aged(age_seconds: i64, chain_work: u128) -> TipFacts {
        TipFacts {
            time_seconds: u32::try_from(NOW_SECONDS - age_seconds).unwrap(),
            chain_work: ChainWork::from_u128(chain_work),
        }
    }

    fn max_tip_age_seconds() -> i64 {
        i64::try_from(MAX_TIP_AGE.as_secs()).unwrap()
    }

    /// Blocks at heights `first..=last`, each with a header that differs by its nonce.
    fn new_blocks(first: u32, last: u32) -> Vec<NewBlock> {
        let mut blocks = Vec::new();
        for height in first..=last {
            let header = BlockHeader {
                version: 0x2000_0000,
                previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
                merkle_root: bitcoin2050_primitives::MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_766_000_000,
                bits: 0x207f_ffff,
                nonce: height,
            };
            blocks.push(NewBlock { height, header });
        }
        blocks
    }

    fn headers_of(blocks: &[NewBlock]) -> Vec<BlockHeader> {
        blocks.iter().map(|block| block.header).collect()
    }

    #[test]
    fn passing_a_recent_tip_with_the_minimum_work_leaves_the_initial_download() {
        let mut initial_download = InitialDownload::new();
        let now = UnixTimeSeconds::new(NOW_SECONDS);

        let has_left = initial_download.has_left_after(tip_aged(3_600, 1_000), MINIMUM_WORK, now);

        assert!(has_left);
    }

    #[test]
    fn passing_a_peer_that_prefers_headers_gets_the_headers_it_lacks() {
        let peer = PeerView {
            prefers_headers: true,
            best_known_height: Some(101),
            best_sent_height: None,
        };
        let blocks = new_blocks(100, 103);

        let announcement = announcement_for(&peer, &blocks);

        assert_eq!(
            announcement,
            Announcement::Headers(headers_of(&blocks[2..]))
        );
    }

    #[test]
    fn breaking_a_tip_older_than_a_day_keeps_the_node_in_its_initial_download() {
        let mut initial_download = InitialDownload::new();
        let now = UnixTimeSeconds::new(NOW_SECONDS);
        let too_old = tip_aged(max_tip_age_seconds() + 1, 1_000);

        assert!(!initial_download.has_left_after(too_old, MINIMUM_WORK, now));
    }

    #[test]
    fn breaking_a_tip_below_the_minimum_work_keeps_the_node_in_its_initial_download() {
        let mut initial_download = InitialDownload::new();
        let now = UnixTimeSeconds::new(NOW_SECONDS);

        assert!(!initial_download.has_left_after(tip_aged(0, 999), MINIMUM_WORK, now));
    }

    /// The peer sent every header, so nothing is announced to it.
    #[test]
    fn neutral_a_peer_that_has_every_new_block_is_sent_nothing() {
        let blocks = new_blocks(160, 167);
        for prefers_headers in [true, false] {
            let peer = PeerView {
                prefers_headers,
                best_known_height: Some(167),
                best_sent_height: None,
            };

            assert_eq!(announcement_for(&peer, &blocks), Announcement::Nothing);
        }
    }

    /// A block under the one it left is as recent: only the work tells that the node is not back yet.
    #[test]
    fn inverse_a_node_that_leaves_its_chain_for_headers_is_in_its_initial_download_again() {
        let mut initial_download = InitialDownload::new();
        let now = UnixTimeSeconds::new(NOW_SECONDS);
        initial_download.has_left_after(tip_aged(0, 1_000), MINIMUM_WORK, now);

        let mut again = initial_download.started_again_under(ChainWork::from_u128(1_010));

        assert!(!again.has_left_after(tip_aged(0, 1_009), MINIMUM_WORK, now));
        assert!(again.has_left_after(tip_aged(0, 1_010), MINIMUM_WORK, now));
    }

    /// Once left, the initial download is never entered again, even for an old tip.
    #[test]
    fn neutral_the_initial_download_once_left_stays_left() {
        let mut initial_download = InitialDownload::new();
        let now = UnixTimeSeconds::new(NOW_SECONDS);
        initial_download.has_left_after(tip_aged(0, 1_000), MINIMUM_WORK, now);

        let old_tip = tip_aged(10 * max_tip_age_seconds(), 0);

        assert!(initial_download.has_left_after(old_tip, MINIMUM_WORK, now));
    }

    /// The other surface: a peer that never asked for headers, or that lacks the parent of the
    /// first new block, gets an `inv` of the tip alone.
    #[test]
    fn inverse_without_headers_preference_or_a_parent_the_tip_goes_by_inventory() {
        let blocks = new_blocks(100, 103);
        let tip_hash = blocks[3].header.block_hash();
        let without_preference = PeerView {
            prefers_headers: false,
            best_known_height: Some(99),
            best_sent_height: None,
        };
        let without_parent = PeerView {
            prefers_headers: true,
            best_known_height: Some(50),
            best_sent_height: None,
        };

        assert_eq!(
            announcement_for(&without_preference, &blocks),
            Announcement::Inventory(tip_hash)
        );
        assert_eq!(
            announcement_for(&without_parent, &blocks),
            Announcement::Inventory(tip_hash)
        );
    }

    /// At most the eight blocks are announced at one tip, the last ones; the header we sent counts
    /// as known.
    #[test]
    fn derived_at_most_eight_blocks_are_announced_and_sent_headers_count_as_known() {
        let connected = new_blocks(1, 20);
        let kept = blocks_to_announce(&connected);
        let peer = PeerView {
            prefers_headers: true,
            best_known_height: None,
            best_sent_height: Some(20),
        };

        assert_eq!(kept.len(), MAX_BLOCKS_TO_ANNOUNCE);
        assert_eq!(kept[0].height, 13);
        assert_eq!(announcement_for(&peer, kept), Announcement::Nothing);
    }

    /// A peer that asked for high-bandwidth compact blocks and has the parent gets one new block as
    /// a compact block, even without `sendheaders`.
    #[test]
    fn passing_one_new_block_goes_as_a_compact_block_to_a_high_bandwidth_peer() {
        let peer = PeerView {
            prefers_headers: false,
            best_known_height: None,
            best_sent_height: Some(100),
        };
        let blocks = new_blocks(101, 101);

        let announcement =
            announcement_with_compact_blocks(&peer, CompactBlockWish::HighBandwidth, &blocks);

        assert_eq!(announcement, Announcement::CompactBlock(blocks[0].header));
    }

    /// Two new blocks at once are never a compact block: headers to a peer that prefers them.
    #[test]
    fn neutral_two_new_blocks_go_as_headers_even_to_a_high_bandwidth_peer() {
        let peer = PeerView {
            prefers_headers: true,
            best_known_height: Some(100),
            best_sent_height: None,
        };
        let blocks = new_blocks(101, 102);

        let announcement =
            announcement_with_compact_blocks(&peer, CompactBlockWish::HighBandwidth, &blocks);

        assert_eq!(announcement, Announcement::Headers(headers_of(&blocks)));
    }

    /// Without the parent, nothing would connect: an `inv`, never a compact block; and a peer that
    /// never asked gets what it got before compact blocks existed.
    #[test]
    fn inverse_a_peer_lacking_the_parent_or_the_wish_gets_no_compact_block() {
        let lacking = PeerView {
            prefers_headers: false,
            best_known_height: Some(50),
            best_sent_height: None,
        };
        let blocks = new_blocks(101, 101);
        let tip_hash = blocks[0].header.block_hash();
        let without_parent =
            announcement_with_compact_blocks(&lacking, CompactBlockWish::HighBandwidth, &blocks);
        assert_eq!(without_parent, Announcement::Inventory(tip_hash));

        let has_parent = PeerView {
            prefers_headers: true,
            best_known_height: Some(100),
            best_sent_height: None,
        };
        let not_asked =
            announcement_with_compact_blocks(&has_parent, CompactBlockWish::NotAsked, &blocks);
        assert_eq!(not_asked, announcement_for(&has_parent, &blocks));
        assert_eq!(not_asked, Announcement::Headers(headers_of(&blocks)));
    }
}
