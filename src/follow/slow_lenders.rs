//! Which peer the node leaves at the tip because it holds the history back. The old blocks take hours after
//! the tip is reached, and the peers of that moment would stay all along, however slow.

use std::time::Duration;

use crate::clock::Instant;
use crate::download_rates::{
    DownloadRates, LaggingPeer, WholeDownload, WorkingPeer, is_judged_by_rate,
};
use crate::lent_blocks::LentBlocks;
use crate::peer_pool::{ConnectionKind, PeerPool};

/// The looks at the peers over one period: one a second.
const LOOKS_PER_PERIOD: u32 = 10;
/// The kind of connection judged. The two of blocks alone, which keep the node from being cut off, stay.
const JUDGED_KIND: ConnectionKind = ConnectionKind::OutboundFullRelay;
const _: () = assert!(is_judged_by_rate(JUDGED_KIND));

/// What the peers that owe blocks of the history give.
#[derive(Debug)]
pub(super) struct SlowLenders {
    rates: DownloadRates,
    look_interval: Duration,
    next_look_at: Instant,
}

impl SlowLenders {
    /// The peers are judged over `period`, or longer.
    pub(super) fn starting_at(now: Instant, period: Duration) -> SlowLenders {
        SlowLenders {
            rates: DownloadRates::with_sample_period(now, period).sparing_all_while_supplied(),
            look_interval: period / LOOKS_PER_PERIOD,
            next_look_at: now,
        }
    }

    /// The slowest of the peers of `pool` that owe `loan` blocks, when the history waits for them and it
    /// lags the others. One alone on its network stays.
    pub(super) fn peer_to_leave(
        &mut self,
        now: Instant,
        pool: &PeerPool,
        loan: &LentBlocks,
    ) -> Option<LaggingPeer> {
        if now < self.next_look_at {
            return None;
        }
        self.next_look_at = now + self.look_interval;
        self.rates.note_whole_download(WholeDownload {
            received_bytes: pool.traffic_totals().received_bytes,
            validation_waited: loan.borrower_waited(),
        });
        self.rates.lagging_peer(now, &lenders_judged(pool, loan))
    }
}

fn lenders_judged(pool: &PeerPool, loan: &LentBlocks) -> Vec<WorkingPeer> {
    let lent = loan.lent_counts();
    let mut judged = Vec::new();
    for lender in pool.automatic_peers(JUDGED_KIND) {
        if lender.is_alone_on_its_network || lent.count_of(lender.peer) == 0 {
            continue;
        }
        if let Some(received_bytes) = pool.received_bytes_of(lender.peer) {
            judged.push(WorkingPeer {
                peer: lender.peer,
                received_bytes,
            });
        }
    }
    judged
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::SlowLenders;
    use crate::address_book::AddressBook;
    use crate::chain::ChainName;
    use crate::clock::Instant;
    use crate::download_rates::RATE_SAMPLE_PERIOD;
    use crate::lent_blocks::LentBlocks;
    use crate::peer_pool::{CandidateOrder, ConnectionKind, PeerId, PeerPool, PoolOptions};

    /// The history at the tip: peers that owe a block each, and the first period they are judged over.
    struct Scene {
        pool: PeerPool,
        loan: LentBlocks,
        peers: Vec<PeerId>,
        lenders: SlowLenders,
        now: Instant,
    }

    impl Scene {
        fn with(kinds: &[ConnectionKind]) -> Scene {
            let options = PoolOptions {
                chain: ChainName::Regtest,
                outbound_peers: NonZeroUsize::MIN,
                connect_timeout: Duration::from_secs(1),
                handshake_timeout: Duration::from_secs(1),
                start_height: 0,
            };
            let mut pool = PeerPool::new(options, AddressBook::new(), CandidateOrder::Random);
            let loan = LentBlocks::new();
            let now = Instant::now();
            let mut peers = Vec::new();
            for (kind, number) in kinds.iter().zip(1_u8..) {
                let address = SocketAddr::from(([203, 0, 114, number], 8_333));
                let peer = pool.register_connected_peer(address, *kind);
                let block_hash = BlockHash::from_hash(Hash256::from_bytes([number; 32]));
                loan.want(u32::from(number), block_hash);
                assert_eq!(loan.lend_to(peer, 1, now), [block_hash]);
                peers.push(peer);
            }
            let mut lenders = SlowLenders::starting_at(now, RATE_SAMPLE_PERIOD);
            let now = now + RATE_SAMPLE_PERIOD;
            assert_eq!(lenders.peer_to_leave(now, &pool, &loan), None);
            Scene {
                pool,
                loan,
                peers,
                lenders,
                now,
            }
        }

        /// The peer left after one period in which each peer gave the megabytes of `given`.
        fn left_after_a_period(&mut self, given: &[usize]) -> Option<PeerId> {
            for (peer, megabytes) in self.peers.iter().zip(given) {
                self.pool.count_received_from(*peer, megabytes * 1_000_000);
            }
            self.now += RATE_SAMPLE_PERIOD;
            let slowest = self.lenders.peer_to_leave(self.now, &self.pool, &self.loan);
            slowest.map(|lagging| lagging.peer)
        }

        /// The validation of the history waits for a block that does not come, for over a tenth of a
        /// period.
        fn history_waits(&self) {
            let wait = RATE_SAMPLE_PERIOD / 9;
            assert!(self.loan.take_delivered(1, wait).is_none());
        }
    }

    const FULL_RELAY: ConnectionKind = ConnectionKind::OutboundFullRelay;

    #[test]
    fn passing_a_slow_peer_leaves_its_place_while_the_history_waits() {
        let mut scene = Scene::with(&[FULL_RELAY; 4]);
        scene.history_waits();

        assert_eq!(
            scene.left_after_a_period(&[20, 50, 50, 50]),
            Some(scene.peers[0])
        );
    }

    /// Those that keep the node from being cut off are not judged, nor those that called it.
    #[test]
    fn breaking_a_connection_of_blocks_alone_or_from_a_caller_is_never_left() {
        for kind in [ConnectionKind::BlockRelayOnly, ConnectionKind::Inbound] {
            let mut scene = Scene::with(&[kind, FULL_RELAY, FULL_RELAY, FULL_RELAY]);
            scene.history_waits();

            assert_eq!(
                scene.left_after_a_period(&[0, 50, 50, 50]),
                None,
                "{kind:?}"
            );
        }
    }

    /// Even one that gives nothing: at the tip, it brings transactions and new blocks.
    #[test]
    fn neutral_nobody_is_left_while_the_history_has_its_blocks() {
        let mut scene = Scene::with(&[FULL_RELAY; 4]);

        assert_eq!(scene.left_after_a_period(&[0, 50, 50, 50]), None);
    }

    /// The history over, nobody owes it anything, and the same peers stay.
    #[test]
    fn inverse_peers_that_owe_nothing_more_are_not_judged() {
        let mut scene = Scene::with(&[FULL_RELAY; 4]);
        scene.history_waits();
        for peer in &scene.peers {
            scene.loan.release_peer(*peer);
        }

        assert_eq!(scene.left_after_a_period(&[20, 50, 50, 50]), None);
    }

    /// The look at the peers costs a turn of the node: one a second is enough.
    #[test]
    fn derived_the_peers_are_looked_at_once_a_second() {
        let mut scene = Scene::with(&[FULL_RELAY; 4]);
        scene.history_waits();
        let one_look_too_early = RATE_SAMPLE_PERIOD.saturating_sub(Duration::from_millis(1));
        let just_before = scene.now + one_look_too_early;
        for (peer, megabytes) in scene.peers.iter().zip([20, 50, 50, 50]) {
            scene.pool.count_received_from(*peer, megabytes * 1_000_000);
        }

        let mut look = |now| scene.lenders.peer_to_leave(now, &scene.pool, &scene.loan);

        assert_eq!(look(just_before), None);
        assert_eq!(look(just_before + Duration::from_millis(2)), None);
        assert!(look(just_before + Duration::from_secs(1)).is_some());
    }
}
