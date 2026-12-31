//! When the orphans that their parent freed are tried again: on the node's loop, where the blocks and the other peers wait
//! meanwhile.

use std::time::Duration;

use super::TransactionRelay;
use super::download::Attempt;
use super::incoming::RelayContext;
use crate::clock::Instant;
use crate::peer_pool::PeerId;

/// The most orphans tried in a row after a transaction.
const MOST_ORPHANS_IN_A_ROW: usize = 10;
/// How long orphans hold the loop: a row of small ones takes less. One as heavy as a transaction may be takes more by
/// itself, and is then alone in its turn: ten of them would have a block wait for a quarter of a second.
const LONGEST_RUN: Duration = Duration::from_millis(10);

/// Whose orphans come next, and whether they still have this turn of the loop.
#[derive(Debug)]
pub(crate) struct OrphanTurns {
    longest_run: Duration,
    /// The peer whose orphans were tried last: the next turn begins after it.
    last_served: Option<PeerId>,
    /// Those that a transaction freed took all the time of this turn.
    is_turn_over: bool,
}

impl Default for OrphanTurns {
    fn default() -> OrphanTurns {
        OrphanTurns {
            longest_run: LONGEST_RUN,
            last_served: None,
            is_turn_over: false,
        }
    }
}

impl TransactionRelay {
    /// Whether some orphan has its parent and was not tried since: the loop comes back to it without waiting for an event.
    #[must_use]
    pub fn has_orphans_to_try(&self) -> bool {
        self.download.orphanage().has_some_to_reconsider()
    }

    /// The orphans that the transaction `peer` just gave may free, before anything else it says is taken: one that is
    /// accepted may free others. Past [`MOST_ORPHANS_IN_A_ROW`] or [`LONGEST_RUN`], the others wait for the next turns.
    pub(super) fn try_orphans_after_a_transaction(
        &mut self,
        peer: PeerId,
        context: &mut RelayContext<'_>,
    ) {
        let started_at = Instant::now();
        for _ in 0..MOST_ORPHANS_IN_A_ROW {
            if !self.try_an_orphan_of(peer, context) {
                return;
            }
            if started_at.elapsed() >= self.orphan_turns.longest_run {
                self.orphan_turns.is_turn_over = true;
                return;
            }
        }
    }

    /// An orphan of each peer that has one to try, as long as [`LONGEST_RUN`] is not over; the next turn goes on from
    /// there.
    pub(super) fn try_orphans_in_turn(&mut self, context: &mut RelayContext<'_>) {
        if std::mem::take(&mut self.orphan_turns.is_turn_over) {
            return;
        }
        let mut peers: Vec<PeerId> = self.peers.keys().copied().collect();
        if let Some(last_served) = self.orphan_turns.last_served {
            let served_count = peers.partition_point(|peer| *peer <= last_served);
            peers.rotate_left(served_count);
        }
        let started_at = Instant::now();
        for peer in peers {
            if !self.try_an_orphan_of(peer, context) {
                continue;
            }
            self.orphan_turns.last_served = Some(peer);
            if started_at.elapsed() >= self.orphan_turns.longest_run {
                return;
            }
        }
    }

    /// The orphans of `peer` marked for another try, until one is decided; whether one was.
    fn try_an_orphan_of(&mut self, peer: PeerId, context: &mut RelayContext<'_>) -> bool {
        while let Some(orphan) = self.download.orphan_to_reconsider(peer) {
            if self.judge_alone(peer, &orphan, context, Attempt::Retry) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Transaction;

    use super::*;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{
        FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, bytes_of, confirmed_outpoint, context_on,
        output_of, spending,
    };
    use crate::tx_relay::TransactionRelayMessage;
    use crate::tx_relay::tests::relay_with_two_peers;

    /// The outputs of a parent, each spent by an orphan.
    const OUTPUTS: [u32; 3] = [0, 1, 2];
    /// Every orphan takes longer than that.
    const NO_TIME: Duration = Duration::ZERO;

    struct Scene {
        chain: TestChain,
        mempool: Mempool,
        relay: TransactionRelay,
        first: PeerId,
        second: PeerId,
    }

    impl Scene {
        fn with_runs_of(longest_run: Duration) -> Scene {
            let (mut relay, first, second) = relay_with_two_peers();
            relay.orphan_turns.longest_run = longest_run;
            Scene {
                chain: TestChain::with_coins(2),
                mempool: Mempool::new(MempoolOptions::default()),
                relay,
                first,
                second,
            }
        }

        fn context<'scene>(
            mempool: &'scene mut Mempool,
            chain: &'scene TestChain,
        ) -> RelayContext<'scene> {
            RelayContext {
                mempool,
                accept: context_on(chain),
                now: Instant::now(),
            }
        }

        fn give(&mut self, peer: PeerId, transaction: &Transaction) {
            let mut context = Scene::context(&mut self.mempool, &self.chain);
            let message = TransactionRelayMessage::Transaction(bytes_of(transaction));
            self.relay.take_message(peer, message, &mut context);
        }

        fn turn(&mut self) {
            let mut context = Scene::context(&mut self.mempool, &self.chain);
            self.relay.tick(&mut context);
        }

        fn holds(&self, transaction: &Transaction) -> bool {
            self.mempool.contains_txid(&transaction.identifiers().txid)
        }
    }

    /// The coin `index` spent to as many outputs as the orphans that come with it, and these.
    fn family(index: u8) -> (Transaction, Vec<Transaction>) {
        let share = (TEST_COIN_VALUE_SATS - FEE_SATS) / 3;
        let parent = spending(&[confirmed_outpoint(index)], &OUTPUTS.map(|_output| share));
        let orphan =
            |output_index| spending(&[output_of(&parent, output_index)], &[share - FEE_SATS]);
        let orphans = OUTPUTS.map(orphan).to_vec();
        (parent, orphans)
    }

    #[test]
    fn passing_orphans_that_take_no_time_are_all_tried_after_their_parent() {
        let mut scene = Scene::with_runs_of(Duration::MAX);
        let (parent, orphans) = family(0);
        for orphan in &orphans {
            scene.give(scene.first, orphan);
        }

        scene.give(scene.first, &parent);

        assert!(orphans.iter().all(|orphan| scene.holds(orphan)));
        assert!(!scene.relay.has_orphans_to_try());
    }

    /// A block may wait behind each of them: the loop has its turn after one, and none is forgotten.
    #[test]
    fn breaking_orphans_that_take_long_leave_the_loop_after_each() {
        let mut scene = Scene::with_runs_of(NO_TIME);
        let (parent, orphans) = family(0);
        for orphan in &orphans {
            scene.give(scene.first, orphan);
        }

        scene.give(scene.first, &parent);
        let mut held_after_each_turn = Vec::new();
        for _ in 0..4 {
            held_after_each_turn.push((scene.mempool.len(), scene.relay.has_orphans_to_try()));
            scene.turn();
        }

        // The turn in which the parent came is over with its first orphan.
        assert_eq!(
            held_after_each_turn,
            [(2, true), (2, true), (3, true), (4, false)]
        );
    }

    #[test]
    fn derived_no_peer_keeps_the_turns_of_the_others() {
        let mut scene = Scene::with_runs_of(NO_TIME);
        let (first_parent, first_orphans) = family(0);
        let (second_parent, second_orphans) = family(1);
        for orphan in &first_orphans {
            scene.give(scene.first, orphan);
        }
        for orphan in &second_orphans {
            scene.give(scene.second, orphan);
        }
        scene.give(scene.first, &first_parent);
        scene.give(scene.second, &second_parent);
        scene.turn();

        scene.turn();
        scene.turn();

        let held_of = |orphans: &[Transaction]| {
            let held = orphans.iter().filter(|orphan| scene.holds(orphan));
            held.count()
        };
        assert_eq!((held_of(&first_orphans), held_of(&second_orphans)), (2, 2));
    }

    #[test]
    fn neutral_an_orphan_without_its_parent_calls_nobody_back() {
        let mut scene = Scene::with_runs_of(NO_TIME);
        let (_parent, orphans) = family(0);

        scene.give(scene.first, &orphans[0]);

        assert_eq!(scene.relay.orphan_count(), 1);
        assert!(!scene.relay.has_orphans_to_try());
    }
}
