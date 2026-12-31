//! How many blocks are asked of a peer at once, from the size of the last ones: the first hundred
//! thousand blocks of the chain hold a few hundred bytes each, and sixteen of them at a time come no
//! faster than a peer's answers go back and forth.

/// What a block counts for before any came: the size of mainnet's blocks of today.
const ASSUMED_BLOCK_BYTES: usize = 1024 * 1024;

/// The bytes of small blocks that take one place among the blocks in flight from a peer.
pub(crate) const PLACE_BYTES: usize = 64 * 1024;

/// The most small blocks of one place, however small they are.
const MOST_BLOCKS_PER_PLACE: usize = 64;

/// The most small blocks in flight from one peer: an eighth of the window, so that one that falls
/// silent does not hold them all.
pub(crate) const MOST_SMALL_BLOCKS_OF_A_PEER: usize = 128;

/// The weight of the last block in the mean size of the blocks ([`MeanSize`]), as a divisor.
const MEAN_BLOCK_WEIGHT_DIVISOR: usize = 16;

/// The mean size of the last blocks.
#[derive(Debug, Clone, Copy, Default)]
struct MeanSize {
    /// `None` before the first block.
    bytes: Option<usize>,
}

impl MeanSize {
    /// Takes the size of a block into the mean.
    fn note(&mut self, block_bytes: usize) {
        let mean = match self.bytes {
            None => block_bytes,
            Some(mean) => {
                let kept = mean.saturating_sub(mean / MEAN_BLOCK_WEIGHT_DIVISOR);
                kept.saturating_add(block_bytes / MEAN_BLOCK_WEIGHT_DIVISOR)
            }
        };
        self.bytes = Some(mean);
    }
}

/// The sizes of the last blocks of a download, delivered and found good.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BlockSizes {
    /// Of the copies the peers sent, good or not: it grows as soon as the blocks do.
    delivered: MeanSize,
    /// Of the copies found good: small ones that a peer made up open no place.
    good: MeanSize,
}

impl BlockSizes {
    /// A peer sent a copy of `block_bytes`, not checked yet.
    pub(crate) fn note_delivered(&mut self, block_bytes: usize) {
        self.delivered.note(block_bytes);
    }

    /// A copy of `block_bytes` was found good.
    pub(crate) fn note_good(&mut self, block_bytes: usize) {
        self.good.note(block_bytes);
    }

    /// The size a block in flight counts for: the mean of the last ones, the larger of those
    /// delivered and of those found good.
    pub(crate) fn expected_bytes(self) -> usize {
        let good_bytes = self.good.bytes.unwrap_or(ASSUMED_BLOCK_BYTES);
        let delivered_bytes = self.delivered.bytes.unwrap_or(good_bytes);
        good_bytes.max(delivered_bytes).max(1)
    }

    /// The blocks that one place holds: one, unless they are small.
    pub(crate) fn blocks_per_place(self) -> usize {
        let fitting = PLACE_BYTES / self.expected_bytes();
        fitting.clamp(1, MOST_BLOCKS_PER_PLACE)
    }

    /// The most blocks in flight from a peer that has `places` places.
    pub(crate) fn blocks_in(self, places: usize) -> usize {
        let blocks_per_place = self.blocks_per_place();
        if blocks_per_place == 1 {
            return places;
        }
        let small_blocks = places.saturating_mul(blocks_per_place);
        small_blocks.min(places.max(MOST_SMALL_BLOCKS_OF_A_PEER))
    }

    /// The places that `block_count` blocks in flight take.
    pub(crate) fn places_of(self, block_count: usize) -> usize {
        block_count.div_ceil(self.blocks_per_place())
    }
}

#[cfg(test)]
mod tests {
    use super::{ASSUMED_BLOCK_BYTES, BlockSizes, MOST_SMALL_BLOCKS_OF_A_PEER, PLACE_BYTES};

    /// Places of a peer in the tests: the limit of the node.
    const PLACES: usize = 16;

    fn sizes_of_blocks_of(block_bytes: usize) -> BlockSizes {
        let mut sizes = BlockSizes::default();
        sizes.note_delivered(block_bytes);
        sizes.note_good(block_bytes);
        sizes
    }

    #[test]
    fn passing_small_blocks_come_many_to_a_place() {
        for (block_bytes, expected) in [(300, 128), (4_096, 128), (20_000, 48), (32_768, 32)] {
            let sizes = sizes_of_blocks_of(block_bytes);

            assert_eq!(sizes.blocks_in(PLACES), expected, "{block_bytes} bytes");
        }
    }

    #[test]
    fn breaking_small_copies_nobody_found_good_open_no_place() {
        let mut sizes = BlockSizes::default();
        for _copy in 0..100 {
            sizes.note_delivered(300);
        }

        assert_eq!(sizes.blocks_in(PLACES), PLACES);
        assert_eq!(sizes.expected_bytes(), ASSUMED_BLOCK_BYTES);
    }

    #[test]
    fn neutral_a_block_of_a_place_or_more_takes_one_each() {
        for block_bytes in [PLACE_BYTES / 2 + 1, PLACE_BYTES, 1_800_000] {
            let sizes = sizes_of_blocks_of(block_bytes);

            assert_eq!(sizes.blocks_in(PLACES), PLACES, "{block_bytes} bytes");
            assert_eq!(sizes.places_of(PLACES), PLACES, "{block_bytes} bytes");
        }
    }

    #[test]
    fn inverse_the_blocks_of_some_places_take_those_places() {
        for block_bytes in [4_096, 20_000, 1_000_000] {
            let sizes = sizes_of_blocks_of(block_bytes);

            assert_eq!(
                sizes.places_of(sizes.blocks_in(3)),
                3,
                "{block_bytes} bytes"
            );
        }
    }

    /// The blocks of the chain grow: larger ones take the places of a few small ones at once,
    /// before any was checked.
    #[test]
    fn derived_blocks_that_grow_close_the_places_at_the_first_ones() {
        let mut sizes = sizes_of_blocks_of(300);
        assert_eq!(sizes.blocks_in(PLACES), MOST_SMALL_BLOCKS_OF_A_PEER);

        sizes.note_delivered(1_000_000);

        assert_eq!(sizes.blocks_in(PLACES), PLACES);
    }
}
