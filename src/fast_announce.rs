//! The relay of a new block before its connection: when a block is relayed early, and to whom.

/// The protocol version from which a peer does not punish a compact block that turns out invalid.
pub const INVALID_COMPACT_BLOCK_NO_BAN_VERSION: i32 = 70_015;

/// What decides an early relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedBlockFacts {
    /// Whether the node has left its initial download (latched).
    pub has_left_initial_download: bool,
    /// Whether the block's parent is the active tip.
    pub extends_active_tip: bool,
}

/// Why a block is not relayed before its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoEarlyRelay {
    /// The node is in its initial download.
    InitialDownload,
    /// The block's parent is not the active tip: the announcement after its connection relays it.
    NotOnActiveTip,
    /// A block as high or higher was relayed early already.
    NotHigherThanRelayed {
        /// The block's height.
        height: u32,
        /// The highest block relayed early so far.
        highest_relayed: u32,
    },
    /// Segwit is not active at the block
    SegwitInactive,
}

/// Whether a block that passed its checks is relayed before its connection.
///
/// # Errors
///
/// [`NoEarlyRelay::InitialDownload`] or [`NoEarlyRelay::NotOnActiveTip`].
pub fn relay_precondition(facts: AcceptedBlockFacts) -> Result<(), NoEarlyRelay> {
    if !facts.has_left_initial_download {
        return Err(NoEarlyRelay::InitialDownload);
    }
    if !facts.extends_active_tip {
        return Err(NoEarlyRelay::NotOnActiveTip);
    }
    Ok(())
}

/// The height of the last block relayed early, zero at start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastAnnouncer {
    highest_fast_announce: u32,
}

impl FastAnnouncer {
    /// Nothing relayed early yet.
    #[must_use]
    pub const fn new() -> FastAnnouncer {
        FastAnnouncer {
            highest_fast_announce: 0,
        }
    }

    /// The height of the highest block `NewPoWValidBlock` went on for.
    #[must_use]
    pub const fn highest_relayed(&self) -> u32 {
        self.highest_fast_announce
    }

    /// `NewPoWValidBlock` for a block at `height`: goes on only above the highest block so far,
    /// which it raises at once, even when segwit is inactive at the block.
    ///
    /// # Errors
    ///
    /// [`NoEarlyRelay::NotHigherThanRelayed`] or [`NoEarlyRelay::SegwitInactive`].
    pub fn admit(&mut self, height: u32, is_segwit_active: bool) -> Result<(), NoEarlyRelay> {
        if height <= self.highest_fast_announce {
            return Err(NoEarlyRelay::NotHigherThanRelayed {
                height,
                highest_relayed: self.highest_fast_announce,
            });
        }
        self.highest_fast_announce = height;
        if !is_segwit_active {
            return Err(NoEarlyRelay::SegwitInactive);
        }
        Ok(())
    }
}

/// What `NewPoWValidBlock` reads of one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPushFacts {
    /// The protocol version the peer announced in its `version`.
    pub peer_version: i32,
    /// The node's own protocol version.
    pub our_version: i32,
    /// Whether it asked for high-bandwidth compact blocks (`sendcmpct` 1).
    pub wants_high_bandwidth: bool,
    /// Whether it has the block already.
    pub has_block: bool,
    /// Whether it has the block's parent.
    pub has_parent: bool,
}

/// Whether `NewPoWValidBlock` pushes the compact block to the peer.
#[must_use]
pub fn is_pushed_to(peer: &PeerPushFacts) -> bool {
    let common_version = peer.peer_version.min(peer.our_version);
    if common_version < INVALID_COMPACT_BLOCK_NO_BAN_VERSION {
        return false;
    }
    peer.wants_high_bandwidth && !peer.has_block && peer.has_parent
}

#[cfg(test)]
mod tests {
    use super::{
        AcceptedBlockFacts, FastAnnouncer, INVALID_COMPACT_BLOCK_NO_BAN_VERSION, NoEarlyRelay,
        PeerPushFacts, is_pushed_to, relay_precondition,
    };

    const OUR_VERSION: i32 = 70_016;

    fn on_tip_out_of_download() -> AcceptedBlockFacts {
        AcceptedBlockFacts {
            has_left_initial_download: true,
            extends_active_tip: true,
        }
    }

    fn eager_peer() -> PeerPushFacts {
        PeerPushFacts {
            peer_version: OUR_VERSION,
            our_version: OUR_VERSION,
            wants_high_bandwidth: true,
            has_block: false,
            has_parent: true,
        }
    }

    /// A block on the tip, out of the initial download, higher than any before, segwit active:
    /// relayed, to a high-bandwidth peer that has its parent.
    #[test]
    fn passing_a_new_block_on_the_tip_is_relayed_to_a_high_bandwidth_peer() {
        let mut announcer = FastAnnouncer::new();

        assert_eq!(relay_precondition(on_tip_out_of_download()), Ok(()));
        assert_eq!(announcer.admit(101, true), Ok(()));
        assert!(is_pushed_to(&eager_peer()));
        assert_eq!(announcer.highest_relayed(), 101);
    }

    /// In the initial download, or off the active tip, `NewPoWValidBlock` is not called.
    #[test]
    fn breaking_the_initial_download_or_another_parent_stops_the_relay() {
        let in_download = AcceptedBlockFacts {
            has_left_initial_download: false,
            ..on_tip_out_of_download()
        };
        let off_tip = AcceptedBlockFacts {
            extends_active_tip: false,
            ..on_tip_out_of_download()
        };

        assert_eq!(
            relay_precondition(in_download),
            Err(NoEarlyRelay::InitialDownload)
        );
        assert_eq!(
            relay_precondition(off_tip),
            Err(NoEarlyRelay::NotOnActiveTip)
        );
    }

    /// A block no higher than the last one relayed is not relayed again: a competing block at the
    /// same height, or the same block twice.
    #[test]
    fn breaking_a_block_no_higher_than_the_last_relayed_is_not_relayed() {
        let mut announcer = FastAnnouncer::new();
        announcer.admit(101, true).unwrap();

        assert_eq!(
            announcer.admit(101, true),
            Err(NoEarlyRelay::NotHigherThanRelayed {
                height: 101,
                highest_relayed: 101
            })
        );
        assert_eq!(announcer.highest_relayed(), 101);
    }

    /// Without segwit the block is neither kept nor pushed, but its height still counts.
    #[test]
    fn neutral_segwit_inactive_pushes_nothing_but_raises_the_height() {
        let mut announcer = FastAnnouncer::new();

        assert_eq!(
            announcer.admit(50, false),
            Err(NoEarlyRelay::SegwitInactive)
        );

        assert_eq!(announcer.highest_relayed(), 50);
        assert!(matches!(
            announcer.admit(50, true),
            Err(NoEarlyRelay::NotHigherThanRelayed { .. })
        ));
    }

    /// The other side of each peer condition: a peer that has the block, lacks its parent, or never
    /// asked for high bandwidth gets nothing.
    #[test]
    fn inverse_a_peer_with_the_block_or_without_its_parent_or_wish_gets_nothing() {
        let has_block = PeerPushFacts {
            has_block: true,
            ..eager_peer()
        };
        let lacks_parent = PeerPushFacts {
            has_parent: false,
            ..eager_peer()
        };
        let low_bandwidth = PeerPushFacts {
            wants_high_bandwidth: false,
            ..eager_peer()
        };

        assert!(!is_pushed_to(&has_block));
        assert!(!is_pushed_to(&lacks_parent));
        assert!(!is_pushed_to(&low_bandwidth));
    }

    /// A peer below the no-ban version never gets a block before its connection, the common version
    /// being the lower of both.
    #[test]
    fn derived_a_peer_below_the_no_ban_version_is_never_pushed_to() {
        let old_peer = PeerPushFacts {
            peer_version: INVALID_COMPACT_BLOCK_NO_BAN_VERSION - 1,
            ..eager_peer()
        };
        let at_version = PeerPushFacts {
            peer_version: INVALID_COMPACT_BLOCK_NO_BAN_VERSION,
            ..eager_peer()
        };

        assert!(!is_pushed_to(&old_peer));
        assert!(is_pushed_to(&at_version));
    }
}
