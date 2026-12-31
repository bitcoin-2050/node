//! The blocks of the history under a snapshot, as the node serves them once the history is
//! validated.

use crate::storage::StoredBlockReader;
use crate::storage::block_index::{BlockPosition, UndoPosition};

/// Where each stored block of a history directory stands, by height.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryPositions {
    /// `(height, position)`, in height order, one per height.
    by_height: Vec<(u32, BlockPosition)>,
    /// `(height, undo position)`, in height order: what BIP-455's spent coins of the history are
    /// read from ([`crate::swiftsync::serving`]).
    undo_by_height: Vec<(u32, UndoPosition)>,
    /// The transactions of each block of `by_height`, in the same order; empty when not given.
    transaction_counts: Vec<u32>,
}

impl HistoryPositions {
    /// The positions of `stored`, in any order; of two at the same height, the last one given is
    /// kept.
    #[must_use]
    pub fn from_unsorted(mut stored: Vec<(u32, BlockPosition)>) -> HistoryPositions {
        // A stable sort keeps the order given among blocks of one height, so that the last one
        // given comes last, and the deduplication below keeps it.
        stored.sort_by_key(|(height, _)| *height);
        let mut by_height: Vec<(u32, BlockPosition)> = Vec::with_capacity(stored.len());
        for (height, position) in stored {
            match by_height.last_mut() {
                Some(last) if last.0 == height => *last = (height, position),
                _ => by_height.push((height, position)),
            }
        }
        HistoryPositions {
            by_height,
            undo_by_height: Vec::new(),
            transaction_counts: Vec::new(),
        }
    }

    /// The same positions with how many transactions each block has: `(height, count)`, in any
    /// order; of two at the same height, the last one given is kept, and a block not given has 0.
    #[must_use]
    pub fn with_transaction_counts(mut self, counts: &[(u32, u32)]) -> HistoryPositions {
        let mut transaction_counts = vec![0; self.by_height.len()];
        for (height, count) in counts {
            let place = self
                .by_height
                .binary_search_by_key(height, |(stored_height, _)| *stored_height);
            if let Ok(place) = place
                && let Some(slot) = transaction_counts.get_mut(place)
            {
                *slot = *count;
            }
        }
        self.transaction_counts = transaction_counts;
        self
    }

    /// The height of each block whose transactions were counted, and how many it has.
    pub fn counted_blocks(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.heights().zip(self.transaction_counts.iter().copied())
    }

    /// The same positions with the undo data of `stored_undo`, in any order; of two at the same
    /// height, the last one given is kept.
    #[must_use]
    pub fn with_undo_positions(
        mut self,
        mut stored_undo: Vec<(u32, UndoPosition)>,
    ) -> HistoryPositions {
        stored_undo.sort_by_key(|(height, _)| *height);
        let mut undo_by_height: Vec<(u32, UndoPosition)> = Vec::with_capacity(stored_undo.len());
        for (height, position) in stored_undo {
            match undo_by_height.last_mut() {
                Some(last) if last.0 == height => *last = (height, position),
                _ => undo_by_height.push((height, position)),
            }
        }
        self.undo_by_height = undo_by_height;
        self
    }

    /// Where the undo data of the block at `height` stands, if it is stored.
    #[must_use]
    pub fn undo_position_at(&self, height: u32) -> Option<UndoPosition> {
        let place = self
            .undo_by_height
            .binary_search_by_key(&height, |(stored_height, _)| *stored_height)
            .ok()?;
        self.undo_by_height
            .get(place)
            .map(|(_, position)| *position)
    }

    /// Where the block at `height` stands, if it is stored.
    #[must_use]
    pub fn position_at(&self, height: u32) -> Option<BlockPosition> {
        let place = self
            .by_height
            .binary_search_by_key(&height, |(stored_height, _)| *stored_height)
            .ok()?;
        self.by_height.get(place).map(|(_, position)| *position)
    }

    /// The blocks stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_height.len()
    }

    /// Whether no block is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_height.is_empty()
    }

    /// The heights stored, in order.
    pub fn heights(&self) -> impl Iterator<Item = u32> + '_ {
        self.by_height.iter().map(|(height, _)| *height)
    }
}

/// A history directory's blocks, read for the peers.
#[derive(Debug)]
pub struct HistoryBlocks {
    reader: StoredBlockReader,
    positions: HistoryPositions,
}

impl HistoryBlocks {
    /// The blocks at `positions`, read with `reader`.
    #[must_use]
    pub fn new(reader: StoredBlockReader, positions: HistoryPositions) -> HistoryBlocks {
        HistoryBlocks { reader, positions }
    }

    /// Where each block stands.
    #[must_use]
    pub fn positions(&self) -> &HistoryPositions {
        &self.positions
    }

    /// The reader of the directory's blocks.
    #[must_use]
    pub fn reader(&self) -> &StoredBlockReader {
        &self.reader
    }
}

#[cfg(test)]
mod tests {
    use super::HistoryPositions;
    use crate::storage::block_index::BlockPosition;

    fn position_in_file(file_number: u32) -> BlockPosition {
        BlockPosition {
            file_number,
            data_offset_bytes: 8,
        }
    }

    /// Each stored height finds its position, in any order given.
    #[test]
    fn passing_each_stored_height_finds_its_position() {
        let positions = HistoryPositions::from_unsorted(vec![
            (30, position_in_file(3)),
            (10, position_in_file(1)),
            (20, position_in_file(2)),
        ]);

        assert_eq!(positions.position_at(10), Some(position_in_file(1)));
        assert_eq!(positions.position_at(20), Some(position_in_file(2)));
        assert_eq!(positions.position_at(30), Some(position_in_file(3)));
        assert_eq!(positions.len(), 3);
    }

    /// A height not stored has no position.
    #[test]
    fn breaking_a_height_not_stored_has_no_position() {
        let positions = HistoryPositions::from_unsorted(vec![
            (10, position_in_file(1)),
            (30, position_in_file(3)),
        ]);

        assert_eq!(positions.position_at(20), None);
        assert_eq!(positions.position_at(0), None);
        assert_eq!(positions.position_at(u32::MAX), None);
    }

    /// No position at all: nothing to serve, nothing found.
    #[test]
    fn neutral_no_positions_find_nothing() {
        let positions = HistoryPositions::default();

        assert!(positions.is_empty());
        assert_eq!(positions.position_at(0), None);
    }

    /// Two blocks at one height: the last one given wins, whatever the order of the others.
    #[test]
    fn inverse_the_last_block_given_at_a_height_wins() {
        let positions = HistoryPositions::from_unsorted(vec![
            (20, position_in_file(7)),
            (10, position_in_file(1)),
            (20, position_in_file(9)),
        ]);

        assert_eq!(positions.position_at(20), Some(position_in_file(9)));
        assert_eq!(positions.len(), 2);
    }

    /// Each block keeps its own count of transactions, whatever the order they come in; one that
    /// is not stored is left out, one not counted has none.
    #[test]
    fn passing_each_block_keeps_its_count_of_transactions() {
        let positions = HistoryPositions::from_unsorted(vec![
            (30, position_in_file(3)),
            (10, position_in_file(1)),
            (20, position_in_file(2)),
        ]);
        let without_counts: Vec<(u32, u32)> = positions.counted_blocks().collect();

        let counted = positions.with_transaction_counts(&[(20, 7), (99, 5), (10, 1)]);

        assert_eq!(without_counts, vec![]);
        let counts: Vec<(u32, u32)> = counted.counted_blocks().collect();
        assert_eq!(counts, vec![(10, 1), (20, 7), (30, 0)]);
    }

    /// The heights come out in order, once each.
    #[test]
    fn derived_the_heights_come_out_in_order_once_each() {
        let positions = HistoryPositions::from_unsorted(vec![
            (5, position_in_file(5)),
            (2, position_in_file(2)),
            (5, position_in_file(6)),
            (9, position_in_file(9)),
        ]);

        let heights: Vec<u32> = positions.heights().collect();

        assert_eq!(heights, vec![2, 5, 9]);
    }

    mod undo_positions {
        use super::super::HistoryPositions;
        use crate::storage::block_index::{BlockPosition, UndoPosition};

        fn undo_in_file(file_number: u32) -> UndoPosition {
            UndoPosition {
                file_number,
                data_offset_bytes: 8,
            }
        }

        fn blocks_at(heights: &[u32]) -> HistoryPositions {
            let stored = heights
                .iter()
                .map(|height| {
                    (
                        *height,
                        BlockPosition {
                            file_number: *height,
                            data_offset_bytes: 8,
                        },
                    )
                })
                .collect();
            HistoryPositions::from_unsorted(stored)
        }

        #[test]
        fn passing_each_height_finds_its_undo_position() {
            let positions = blocks_at(&[1, 2])
                .with_undo_positions(vec![(2, undo_in_file(2)), (1, undo_in_file(1))]);

            assert_eq!(positions.undo_position_at(1), Some(undo_in_file(1)));
            assert_eq!(positions.undo_position_at(2), Some(undo_in_file(2)));
        }

        #[test]
        fn breaking_a_height_without_undo_finds_none() {
            let positions = blocks_at(&[1, 2]).with_undo_positions(vec![(1, undo_in_file(1))]);

            assert_eq!(positions.undo_position_at(2), None);
        }

        #[test]
        fn neutral_undo_positions_leave_the_block_positions_alone() {
            let without = blocks_at(&[3, 4]);
            let with = blocks_at(&[3, 4]).with_undo_positions(vec![(3, undo_in_file(3))]);

            assert_eq!(with.position_at(3), without.position_at(3));
            assert_eq!(with.len(), without.len());
        }

        #[test]
        fn inverse_positions_without_undo_find_no_undo() {
            assert_eq!(blocks_at(&[5]).undo_position_at(5), None);
        }

        #[test]
        fn derived_of_two_undo_positions_at_one_height_the_last_given_is_kept() {
            let positions = blocks_at(&[6])
                .with_undo_positions(vec![(6, undo_in_file(1)), (6, undo_in_file(9))]);

            assert_eq!(positions.undo_position_at(6), Some(undo_in_file(9)));
        }
    }
}
