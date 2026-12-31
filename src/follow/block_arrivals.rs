//! The order in which the blocks came: between two branches of equal work, the node keeps the one
//! whose blocks it had first.

use std::collections::HashMap;

use bitcoin2050_primitives::BlockHash;

/// The blocks whose place is kept: a month of them, far more than a reorganisation undoes. An older
/// one counts as there from the start.
const MOST_PLACES_KEPT: i64 = 4_320;

/// The place of each recent block in the order they came.
#[derive(Debug, Default)]
pub(super) struct BlockArrivals {
    last_place: i64,
    /// Below 0 once a block was put before the others.
    first_place: i64,
    places: HashMap<BlockHash, i64>,
}

impl BlockArrivals {
    /// Gives `block_hash` the next place, unless it came before.
    pub(super) fn note(&mut self, block_hash: BlockHash) {
        if self.places.contains_key(&block_hash) {
            return;
        }
        self.last_place = self.last_place.saturating_add(1);
        self.places.insert(block_hash, self.last_place);
        let kept_count = i64::try_from(self.places.len()).unwrap_or(i64::MAX);
        if kept_count > MOST_PLACES_KEPT.saturating_mul(2) {
            let oldest_kept = self.last_place.saturating_sub(MOST_PLACES_KEPT);
            self.places
                .retain(|_, place| *place > oldest_kept || *place < 0);
        }
    }

    /// Puts `block_hash` before every other, the ones put there before it included.
    pub(super) fn put_first(&mut self, block_hash: BlockHash) {
        self.first_place = self.first_place.saturating_sub(1);
        self.places.insert(block_hash, self.first_place);
    }

    /// The place of `block_hash`. A block with no place was there when the node started, before any
    /// other.
    pub(super) fn place_of(&self, block_hash: &BlockHash) -> i64 {
        self.places.get(block_hash).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{BlockArrivals, MOST_PLACES_KEPT};

    fn block(number: i64) -> BlockHash {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&number.to_le_bytes());
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    #[test]
    fn passing_the_blocks_have_the_places_they_came_in() {
        let mut arrivals = BlockArrivals::default();
        for number in [7, 5, 6] {
            arrivals.note(block(number));
        }

        assert_eq!(arrivals.place_of(&block(5)), 2);
        assert_eq!(arrivals.place_of(&block(6)), 3);
        assert_eq!(arrivals.place_of(&block(7)), 1);
    }

    #[test]
    fn neutral_a_block_that_comes_again_keeps_its_place() {
        let mut arrivals = BlockArrivals::default();
        arrivals.note(block(1));
        arrivals.note(block(2));

        arrivals.note(block(1));

        assert_eq!(arrivals.place_of(&block(1)), 1);
    }

    #[test]
    fn inverse_a_block_never_noted_was_there_before_every_other() {
        let mut arrivals = BlockArrivals::default();
        arrivals.note(block(1));

        assert_eq!(arrivals.place_of(&block(9)), 0);
    }

    /// The last put first is before the others put first, and before a block there from the start.
    #[test]
    fn passing_a_block_put_first_is_before_all_the_others() {
        let mut arrivals = BlockArrivals::default();
        arrivals.note(block(1));
        arrivals.note(block(2));

        arrivals.put_first(block(2));
        arrivals.put_first(block(3));

        let place = |number| arrivals.place_of(&block(number));
        assert!(place(3) < place(2));
        assert!(place(2) < place(9));
        assert!(place(9) < place(1));
    }

    #[test]
    fn derived_the_places_kept_stay_bounded_and_in_order() {
        let mut arrivals = BlockArrivals::default();
        let last = MOST_PLACES_KEPT * 5;
        for number in 0..last {
            arrivals.note(block(number));
        }

        let bound = usize::try_from(MOST_PLACES_KEPT * 2).unwrap();
        assert!(arrivals.places.len() <= bound);
        let newest = arrivals.place_of(&block(last - 1));
        let before = arrivals.place_of(&block(last - 2));
        assert_eq!((before, newest), (last - 1, last));
        assert_eq!(arrivals.place_of(&block(0)), 0);
    }
}
