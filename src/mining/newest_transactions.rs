//! The transactions of a template that the peers have the least chance to have: those that came last.
//!
//! A peer that lacks one transaction of a block asks for it before it has the block, a whole round trip later. BIP152 lets a
//! node send some of them with the announcement.

use bitcoin2050_block_template::BlockTemplate;
use bitcoin2050_block_template::identifier_tables::IdentifierMap;
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_primitives::Txid;

use crate::mempool::Mempool;

/// The most bytes of transactions sent with an announcement: BIP152 asks for 10,000 at most, the coinbase among them.
const MOST_BYTES_SENT_WHOLE: usize = 9_000;
/// Past this age, a transaction has gone from peer to peer: each tells its own of what came every two to five seconds.
const NEW_FOR_SECONDS: i64 = 10;

/// The most of them looked for in a template: thousands may come at once when a node starts.
const MOST_LOOKED_FOR: usize = 2_000;

/// The transactions of a mempool that came a moment ago, and when each did: what is left to look for in a template once the
/// mempool is given back.
#[derive(Debug, Default)]
pub(super) struct LateComers {
    came_at: IdentifierMap<Txid, i64>,
}

impl LateComers {
    /// Those of `mempool` at `now`.
    pub(super) fn held_in(mempool: &Mempool, now: UnixTimeSeconds) -> LateComers {
        let oldest_second = now.seconds().saturating_sub(NEW_FOR_SECONDS);
        let last_first = mempool.came_since(oldest_second);
        LateComers {
            came_at: last_first.take(MOST_LOOKED_FOR).collect(),
        }
    }

    /// The places in a block of `template`, the coinbase at 0, of those that it takes: in block order, as many of the last
    /// ones as an announcement holds.
    pub(super) fn places_in(&self, template: &BlockTemplate) -> Vec<usize> {
        if self.came_at.is_empty() {
            return Vec::new();
        }
        let mut newest: Vec<(i64, usize, usize)> = (1..)
            .zip(&template.transactions)
            .filter_map(|(place, entry)| {
                let came_at = self.came_at.get(&entry.identifiers.txid)?;
                Some((*came_at, place, entry.raw_bytes.len()))
            })
            .collect();
        newest.sort_unstable_by(|left, right| right.cmp(left));
        let mut bytes_left = MOST_BYTES_SENT_WHOLE;
        let mut places: Vec<usize> = newest
            .into_iter()
            .filter_map(|(_came_at, place, size_bytes)| {
                bytes_left = bytes_left.checked_sub(size_bytes)?;
                Some(place)
            })
            .collect();
        places.sort_unstable();
        places
    }
}

/// [`LateComers::places_in`], for who holds the mempool.
pub(super) fn newest_transactions(
    mempool: &Mempool,
    template: &BlockTemplate,
    now: UnixTimeSeconds,
) -> Vec<usize> {
    LateComers::held_in(mempool, now).places_in(template)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainName;
    use crate::mempool::options::MempoolOptions;
    use crate::mining::MiningService;
    use crate::test_mempool::{TEST_COIN_VALUE_SATS, confirmed_outpoint, spending};

    const NOW: UnixTimeSeconds = UnixTimeSeconds::new(1_766_000_000);
    const NOWHERE: [usize; 0] = [];

    /// A mempool of one transaction for each of `came_seconds_ago`, `output_count` outputs in each, and the template that
    /// takes them all in that order.
    fn held_and_taken(came_seconds_ago: &[i64], output_count: usize) -> (Mempool, BlockTemplate) {
        let mut mempool = Mempool::new(MempoolOptions::default());
        let service = MiningService::at_genesis(ChainName::Regtest, None).unwrap();
        let mut template = service.last_work().unwrap().template().clone();
        for (index, seconds_ago) in (0..).zip(came_seconds_ago) {
            let values = vec![TEST_COIN_VALUE_SATS / 1_000; output_count];
            let transaction = spending(&[confirmed_outpoint(index)], &values);
            mempool.hold_since_for_tests(&transaction, NOW.seconds() - seconds_ago);
            let taken = mempool.entry_for_templates(&transaction.txid()).unwrap();
            template.transactions.push(taken);
        }
        (mempool, template)
    }

    fn places_of(came_seconds_ago: &[i64], output_count: usize) -> Vec<usize> {
        let (mempool, template) = held_and_taken(came_seconds_ago, output_count);
        newest_transactions(&mempool, &template, NOW)
    }

    #[test]
    fn passing_what_came_a_moment_ago_is_sent_whole() {
        assert_eq!(places_of(&[600, 2, 60, 0], 1), [2, 4]);
    }

    #[test]
    fn breaking_what_every_peer_had_the_time_to_get_is_not_sent() {
        assert_eq!(places_of(&[NEW_FOR_SECONDS + 1, 3_600], 1), NOWHERE);
        assert_eq!(places_of(&[NEW_FOR_SECONDS], 1), [1]);
    }

    /// A payment may leave the mempool between the template and the announcement.
    #[test]
    fn neutral_what_the_mempool_no_longer_holds_is_left_out() {
        let (_held, template) = held_and_taken(&[0, 0], 1);
        let emptied = Mempool::new(MempoolOptions::default());

        assert_eq!(newest_transactions(&emptied, &template, NOW), NOWHERE);
    }

    /// When they do not all fit, those that came last go first, and they are told in the order of the block all the same.
    #[test]
    fn inverse_the_last_to_come_go_before_the_first_of_the_block() {
        let output_count = 80;
        let (_mempool, template) = held_and_taken(&[0], output_count);
        let size_bytes = template.transactions[0].raw_bytes.len();
        let fitting = MOST_BYTES_SENT_WHOLE / size_bytes;
        assert_eq!(fitting, 2, "the test is about two of three");

        assert_eq!(places_of(&[1, 9, 0], output_count), [1, 3]);
        assert_eq!(places_of(&[9, 1, 0], output_count), [2, 3]);
    }

    #[test]
    fn derived_an_announcement_never_carries_more_than_its_bytes() {
        for output_count in [1, 40, 100, 400] {
            let (mempool, template) = held_and_taken(&[0; 60], output_count);
            let places = newest_transactions(&mempool, &template, NOW);
            let sizes = places
                .iter()
                .map(|place| template.transactions[place - 1].raw_bytes.len());

            assert!(sizes.sum::<usize>() <= MOST_BYTES_SENT_WHOLE);
        }
    }
}
