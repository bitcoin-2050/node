//! Which blocks a peer may be asked for, by the services its `version` offers.

use std::time::Duration;

use bitcoin2050_p2p::message::ServiceFlags;

/// How far below its best block a pruned peer is asked for a block.
pub const RECENT_BLOCKS: u32 = 286;
/// How many blocks behind the present the node still opens connections to pruned peers: half of
/// what they offer.
const PRUNED_PEERS_DEPTH: u32 = 144;
/// The time between two blocks, of every chain.
const BLOCK_SPACING: Duration = Duration::from_mins(10);

/// The blocks a peer serves, with their witnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServedBlocks {
    /// Every one (`NODE_NETWORK`).
    Every,
    /// The last ones of its chain (`NODE_NETWORK_LIMITED`).
    Recent,
}

impl ServedBlocks {
    /// What a peer of `services` serves; `None` when it promises no block, or none with its
    /// witnesses.
    #[must_use]
    pub fn of_services(services: ServiceFlags) -> Option<ServedBlocks> {
        if !services.contains(ServiceFlags::WITNESS) {
            return None;
        }
        if services.contains(ServiceFlags::NETWORK) {
            return Some(ServedBlocks::Every);
        }
        services
            .contains(ServiceFlags::NETWORK_LIMITED)
            .then_some(ServedBlocks::Recent)
    }

    /// Whether a block at `height` is among them, for a peer whose best block stands at
    /// `best_height`.
    #[must_use]
    pub fn includes(self, height: u32, best_height: u32) -> bool {
        match self {
            ServedBlocks::Every => true,
            ServedBlocks::Recent => best_height.saturating_sub(height) < RECENT_BLOCKS,
        }
    }
}

/// The blocks the node needs of the peers it chooses itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlocksNeeded {
    /// Every one: it is far behind the present.
    #[default]
    Every,
    /// The recent ones are enough.
    Recent,
}

impl BlocksNeeded {
    /// What a node needs whose best block has the time `tip_time_seconds`, at `now_seconds`.
    #[must_use]
    pub fn behind(tip_time_seconds: u32, now_seconds: u32) -> BlocksNeeded {
        let age_seconds = u64::from(now_seconds.saturating_sub(tip_time_seconds));
        let blocks_behind = age_seconds / BLOCK_SPACING.as_secs();
        if blocks_behind < u64::from(PRUNED_PEERS_DEPTH) {
            BlocksNeeded::Recent
        } else {
            BlocksNeeded::Every
        }
    }

    /// Whether a peer of `services` serves them.
    #[must_use]
    pub fn are_served_by(self, services: ServiceFlags) -> bool {
        match (self, ServedBlocks::of_services(services)) {
            (_, None) | (BlocksNeeded::Every, Some(ServedBlocks::Recent)) => false,
            (_, Some(ServedBlocks::Every)) | (BlocksNeeded::Recent, Some(ServedBlocks::Recent)) => {
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::message::ServiceFlags;

    use super::{BlocksNeeded, RECENT_BLOCKS, ServedBlocks};
    use crate::handshake::{NODE_SERVICES, PRUNED_NODE_SERVICES};

    const NOW_SECONDS: u32 = 1_800_000_000;

    #[test]
    fn passing_a_full_node_serves_every_block_and_a_pruned_one_the_recent_ones() {
        assert_eq!(
            ServedBlocks::of_services(NODE_SERVICES),
            Some(ServedBlocks::Every)
        );
        assert_eq!(
            ServedBlocks::of_services(PRUNED_NODE_SERVICES),
            Some(ServedBlocks::Recent)
        );
        assert!(ServedBlocks::Every.includes(0, 900_000));
    }

    #[test]
    fn breaking_a_peer_without_witnesses_or_without_blocks_serves_none() {
        let without_witnesses = ServiceFlags::NETWORK.union(ServiceFlags::NETWORK_LIMITED);

        assert_eq!(ServedBlocks::of_services(without_witnesses), None);
        assert_eq!(ServedBlocks::of_services(ServiceFlags::WITNESS), None);
        assert!(!BlocksNeeded::Recent.are_served_by(without_witnesses));
    }

    /// Other services say nothing of the blocks.
    #[test]
    fn neutral_other_services_do_not_change_what_is_served() {
        let with_v2 = PRUNED_NODE_SERVICES.union(ServiceFlags::P2P_V2);

        assert_eq!(
            ServedBlocks::of_services(with_v2),
            ServedBlocks::of_services(PRUNED_NODE_SERVICES)
        );
    }

    /// The last block a pruned peer is asked for, and the one before it; a peer known to be behind
    /// the block serves it as soon as it has it.
    #[test]
    fn inverse_a_pruned_peer_stops_286_blocks_below_its_best() {
        let best_height = 1_000;

        assert!(ServedBlocks::Recent.includes(best_height - RECENT_BLOCKS + 1, best_height));
        assert!(!ServedBlocks::Recent.includes(best_height - RECENT_BLOCKS, best_height));
        assert!(ServedBlocks::Recent.includes(best_height + 1, best_height));
    }

    /// `NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS`: a day behind, a node needs peers with every block
    /// again.
    #[test]
    fn derived_a_node_a_day_behind_needs_every_block() {
        let a_day_of_blocks = 144 * 600;
        let close = BlocksNeeded::behind(NOW_SECONDS - a_day_of_blocks + 1, NOW_SECONDS);
        let far = BlocksNeeded::behind(NOW_SECONDS - a_day_of_blocks, NOW_SECONDS);

        assert_eq!((close, far), (BlocksNeeded::Recent, BlocksNeeded::Every));
        assert!(close.are_served_by(PRUNED_NODE_SERVICES));
        assert!(!far.are_served_by(PRUNED_NODE_SERVICES));
        assert!(far.are_served_by(NODE_SERVICES));
        // A clock behind the chain's: the node is not behind.
        assert_eq!(
            BlocksNeeded::behind(NOW_SECONDS + 600, NOW_SECONDS),
            BlocksNeeded::Recent
        );
    }
}
