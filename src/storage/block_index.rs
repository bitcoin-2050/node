//! The block index: what the node knows of each block, in memory, and what changed since it was
//! last written to the disk.

use bitcoin2050_p2p::block_hash_index::BlockHashIndex;
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::chunked_list::{ChunkedList, ENTRIES_PER_CHUNK};

mod best_chain;
mod descendants;
#[cfg(test)]
mod known_hashes_tests;

// A chunk of records and the chunk of headers of the same number cover the same places, so that the
// index lets both go together (`BlockIndex::release_pruned_chunks`).
const _: () = assert!(ENTRIES_PER_CHUNK == bitcoin2050_p2p::chunked_headers::HEADER_CHUNK_LEN);

/// Where a block's bytes stand: a block file and the offset of the block in it, after its record
/// header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockPosition {
    /// The block file.
    pub file_number: u32,
    /// The offset of the block's first byte.
    pub data_offset_bytes: u32,
}

/// Where a block's undo data stands: the undo file of the same number as its block file, and the
/// offset of the undo data after its record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(Rust, packed(4))]
pub struct UndoPosition {
    /// The undo file.
    pub file_number: u32,
    /// The offset of the undo data's first byte.
    pub data_offset_bytes: u64,
}

/// How far a block was validated: the validity levels that a sync reaches, and its failure mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BlockValidity {
    /// Its header is valid and in the tree of headers.
    Header,
    /// Its transactions passed the checks done on receipt.
    Transactions,
    /// It was connected, every script verified.
    Scripts,
    /// It, or a block before it, failed validation.
    Failed,
}

/// What the node knows of one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockIndexEntry {
    pub height: u32,
    pub header: BlockHeader,
    /// How far it was validated.
    pub validity: BlockValidity,
    /// Its transactions, once its data is held.
    pub transaction_count: u32,
    /// Where its bytes are, once held.
    pub block_position: Option<BlockPosition>,
    /// Where its undo data is, once connected.
    pub undo_position: Option<UndoPosition>,
}

impl BlockIndexEntry {
    /// The block's hash, from its header.
    #[must_use]
    pub fn block_hash(&self) -> BlockHash {
        self.header.block_hash()
    }

    /// What may change of it once known: how far it was validated and what is stored.
    #[must_use]
    pub fn status(&self) -> EntryStatus {
        EntryStatus {
            validity: self.validity,
            transaction_count: self.transaction_count,
            block_position: self.block_position,
            undo_position: self.undo_position,
        }
    }
}

/// What may change of a block once it is known: its height and its header never do, a block's
/// header being what names it ([`BlockIndex::update`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryStatus {
    /// How far it was validated.
    pub validity: BlockValidity,
    /// Its transactions, once its data is held.
    pub transaction_count: u32,
    /// Where its bytes are, once held.
    pub block_position: Option<BlockPosition>,
    /// Where its undo data is, once connected.
    pub undo_position: Option<UndoPosition>,
}

/// What the index keeps of a block beside its header: 32 bytes, the header standing in chunks the
/// header chain shares ([`BlockIndex`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntryRecord {
    height: u32,
    status: PackedStatus,
}

/// An [`EntryStatus`] without what it says twice: the undo data stands in the file of the same
/// number as the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PackedStatus {
    validity: BlockValidity,
    transaction_count: u32,
    held: HeldPlaces,
}

/// Which of a block's data is held, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldPlaces {
    Nothing,
    Data(BlockPosition),
    DataAndUndo {
        data: BlockPosition,
        undo_offset_bytes: PackedOffset,
    },
}

/// A 64-bit offset in two halves, which four bytes align.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PackedOffset([u8; 8]);

impl PackedStatus {
    fn packing(status: &EntryStatus) -> PackedStatus {
        let held = match (status.block_position, status.undo_position) {
            // Without its block, undo data is of no use: the log keeps no trace of it either.
            (None, _) => HeldPlaces::Nothing,
            (Some(data), None) => HeldPlaces::Data(data),
            (Some(data), Some(undo)) => HeldPlaces::DataAndUndo {
                data,
                undo_offset_bytes: PackedOffset(undo.data_offset_bytes.to_le_bytes()),
            },
        };
        PackedStatus {
            validity: status.validity,
            transaction_count: status.transaction_count,
            held,
        }
    }

    fn unpacked(self) -> EntryStatus {
        let (block_position, undo_position) = match self.held {
            HeldPlaces::Nothing => (None, None),
            HeldPlaces::Data(data) => (Some(data), None),
            HeldPlaces::DataAndUndo {
                data,
                undo_offset_bytes: PackedOffset(offset_bytes),
            } => {
                let undo = UndoPosition {
                    file_number: data.file_number,
                    data_offset_bytes: u64::from_le_bytes(offset_bytes),
                };
                (Some(data), Some(undo))
            }
        };
        EntryStatus {
            validity: self.validity,
            transaction_count: self.transaction_count,
            block_position,
            undo_position,
        }
    }
}

/// What a block file and its undo file hold.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockFileInfo {
    /// Blocks in the block file.
    pub block_count: u32,
    /// Bytes of records in the block file.
    pub size_bytes: u32,
    /// Bytes of records in the undo file.
    pub undo_size_bytes: u64,
    /// The lowest height of its blocks.
    pub lowest_height: u32,
    /// The highest height of its blocks.
    pub highest_height: u32,
    /// The earliest header time of its blocks.
    pub earliest_time: u32,
    /// The latest header time of its blocks.
    pub latest_time: u32,
}

impl BlockFileInfo {
    /// Counts a block of `height` and header `time` in the file.
    pub fn add_block(&mut self, height: u32, time: u32) {
        if self.block_count == 0 || height < self.lowest_height {
            self.lowest_height = height;
        }
        if self.block_count == 0 || time < self.earliest_time {
            self.earliest_time = time;
        }
        self.block_count = self.block_count.saturating_add(1);
        self.highest_height = self.highest_height.max(height);
        self.latest_time = self.latest_time.max(time);
    }
}

/// The records of the index, in chunks that are each allocated once at their full size (4,096
/// records of 32 bytes, 128 KiB).
type RecordList = ChunkedList<EntryRecord>;

/// The places a word of [`MarkedPlaces`] covers.
const PLACES_PER_WORD: usize = u64::BITS as usize;

/// Places of the index with something in common, one bit a place.
#[derive(Debug, Default)]
struct MarkedPlaces {
    words: Vec<u64>,
    marked_count: usize,
}

impl MarkedPlaces {
    /// Marks `place`; nothing when it is marked already.
    fn mark(&mut self, place: usize) {
        let word_index = place / PLACES_PER_WORD;
        if self.words.len() <= word_index {
            self.words.resize(word_index.saturating_add(1), 0);
        }
        let bit = 1_u64 << (place % PLACES_PER_WORD);
        let Some(word) = self.words.get_mut(word_index) else {
            return;
        };
        if *word & bit == 0 {
            *word |= bit;
            self.marked_count = self.marked_count.saturating_add(1);
        }
    }

    /// Whether `place` is marked.
    fn contains(&self, place: usize) -> bool {
        let bit = 1_u64 << (place % PLACES_PER_WORD);
        self.words
            .get(place / PLACES_PER_WORD)
            .is_some_and(|word| word & bit != 0)
    }

    /// The places marked.
    fn len(&self) -> usize {
        self.marked_count
    }

    /// The places marked, in increasing order, every mark gone and its words freed.
    fn take(&mut self) -> Vec<usize> {
        let words = std::mem::take(&mut self.words);
        let mut places = Vec::with_capacity(self.marked_count);
        self.marked_count = 0;
        for (word_index, word) in words.into_iter().enumerate() {
            let first_place = word_index.saturating_mul(PLACES_PER_WORD);
            let mut remaining = word;
            while remaining != 0 {
                let offset = usize::try_from(remaining.trailing_zeros()).unwrap_or(0);
                places.push(first_place.saturating_add(offset));
                remaining &= remaining - 1;
            }
        }
        places
    }

    /// The bytes of its words.
    fn heap_bytes(&self) -> usize {
        self.words.capacity().saturating_mul(size_of::<u64>())
    }
}

/// The block index in memory, with what changed since it was last written.
#[derive(Debug, Default)]
pub struct BlockIndex {
    headers: ChunkedHeaders,
    records: RecordList,
    places_by_hash: BlockHashIndex,
    /// The entries changed since they were last written.
    dirty_places: MarkedPlaces,
    /// The entries whose block comes right after that of the entry before: the header of the one holds the hash of the other,
    /// which is not hashed again.
    children_of_the_entry_before: MarkedPlaces,
    /// The hash of the last entry.
    last_hash: Option<BlockHash>,
}

impl BlockIndex {
    /// Puts an entry read back from the log, already on the disk: a later entry of a block replaces
    /// its earlier one, and nothing is marked dirty.
    pub fn load_entry(&mut self, entry: BlockIndexEntry) {
        let block_hash = entry.block_hash();
        if let Some(place) = self.place_of(&block_hash) {
            if let Some(held_record) = self.records.get_mut(place) {
                held_record.status = PackedStatus::packing(&entry.status());
            }
            return;
        }
        let place = self.insert(block_hash, entry);
        if place.is_none() {
            crate::log_warning!(
                "block index: {block_hash} not loaded, the index holds four billion blocks"
            );
        }
    }

    /// The entry of `block_hash`, if the block is known.
    #[must_use]
    pub fn entry(&self, block_hash: &BlockHash) -> Option<BlockIndexEntry> {
        let place = self.place_of(block_hash)?;
        self.entry_at(place)
    }

    /// The entry at `place`, its header and its record put together.
    fn entry_at(&self, place: usize) -> Option<BlockIndexEntry> {
        let record = self.records.get(place)?;
        let header = *self.headers.get(place)?;
        let status = record.status.unpacked();
        Some(BlockIndexEntry {
            height: record.height,
            header,
            validity: status.validity,
            transaction_count: status.transaction_count,
            block_position: status.block_position,
            undo_position: status.undo_position,
        })
    }

    /// Takes from `headers` (the header chain's, by height) every full chunk that holds the same
    /// headers at the same places as this index's: the index's copy goes, and the two share the
    /// chunk.
    pub fn share_header_chunks_of(&mut self, headers: &ChunkedHeaders) -> usize {
        self.headers.share_equal_chunks_of(headers)
    }

    /// The places of the chain that ends at `tip_hash`, from the genesis block up, each entry found
    /// by its parent's hash.
    #[must_use]
    pub fn chain_places_to(&self, tip_hash: &BlockHash) -> Option<Vec<u32>> {
        let tip_place = self.place_of(tip_hash)?;
        let tip_height = self.records.get(tip_place)?.height;
        let mut places = Vec::with_capacity(usize::try_from(tip_height).ok()?.saturating_add(1));
        let mut current_place = tip_place;
        loop {
            let height = self.records.get(current_place)?.height;
            places.push(u32::try_from(current_place).ok()?);
            if height == 0 {
                break;
            }
            let parent_hash = self.headers.get(current_place)?.previous_block_hash;
            let parent_place = self.place_of(&parent_hash)?;
            let parent_height = self.records.get(parent_place)?.height;
            if parent_height.checked_add(1) != Some(height) {
                return None;
            }
            current_place = parent_place;
        }
        places.reverse();
        Some(places)
    }

    /// The header of the entry at `place`.
    #[must_use]
    pub fn header_at_place(&self, place: u32) -> Option<&BlockHeader> {
        let position = usize::try_from(place).ok()?;
        self.records.get(position)?;
        self.headers.get(position)
    }

    fn place_of(&self, block_hash: &BlockHash) -> Option<usize> {
        let is_entry = |place: u32| {
            let found = usize::try_from(place)
                .ok()
                .and_then(|position| self.hash_at(position));
            found == Some(*block_hash)
        };
        let place = self.places_by_hash.get(block_hash, is_entry)?;
        usize::try_from(place).ok()
    }

    /// The hash of the block at `place`: read where it is known, hashed otherwise.
    fn hash_at(&self, place: usize) -> Option<BlockHash> {
        let header = self.headers.get(place)?;
        let next_place = place.checked_add(1)?;
        if next_place == self.records.len() {
            return self.last_hash;
        }
        if self.children_of_the_entry_before.contains(next_place)
            && let Some(child) = self.headers.get(next_place)
        {
            return Some(child.previous_block_hash);
        }
        Some(header.block_hash())
    }

    /// Whether every entry stands after the entries of lower heights: how the sync places them, and
    /// how a log written reads back.
    #[must_use]
    pub fn is_in_height_order(&self) -> bool {
        let mut previous_height: u32 = 0;
        for record in self.records.iter() {
            if record.height < previous_height {
                return false;
            }
            previous_height = record.height;
        }
        true
    }

    /// This index with its entries placed by height, those of one height in the order their blocks
    /// became known, and its dirty entries still dirty.
    #[must_use]
    pub fn placed_by_height(self) -> BlockIndex {
        let mut places: Vec<usize> = (0..self.records.len()).collect();
        // Stable: the entries of one height keep their order.
        places.sort_by_key(|place| self.records.get(*place).map(|record| record.height));
        let mut ordered = BlockIndex::default();
        ordered.reserve(places.len());
        for place in places {
            // An index read back from its log holds every header it lists: an entry missing here
            // would be a fault of the index, said rather than lost unseen.
            let Some(entry) = self.entry_at(place) else {
                crate::log_warning!(
                    "block index: the entry at place {place} has no header: not placed"
                );
                continue;
            };
            let block_hash = entry.block_hash();
            let Some(ordered_place) = ordered.insert(block_hash, entry) else {
                crate::log_warning!(
                    "block index: {block_hash} not placed, the index holds four billion blocks"
                );
                continue;
            };
            if self.dirty_places.contains(place) {
                ordered.dirty_places.mark(ordered_place);
            }
        }
        ordered
    }

    /// Makes room for `additional` more blocks, so that a whole chain of headers is indexed without
    /// the slack of a list or a table grown by doubling.
    pub fn reserve(&mut self, additional: usize) {
        self.records.reserve(additional);
        self.places_by_hash.reserve(additional);
    }

    /// Makes room for `total_blocks` blocks in all: a whole chain of headers indexed after a
    /// restart, most of them known already, takes room only for the new ones.
    pub fn reserve_for(&mut self, total_blocks: usize) {
        let missing_blocks = total_blocks.saturating_sub(self.records.len());
        self.reserve(missing_blocks);
    }

    /// Blocks known.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Forgets the entries of every whole chunk (but the last) whose blocks were all connected and
    /// pruned, none of them waiting to be written: their hashes leave the index and their chunk is
    /// freed.
    pub fn release_pruned_chunks(&mut self) -> usize {
        let mut released_count: usize = 0;
        for chunk_index in 0..self.records.chunk_count() {
            let Some(hashes) = self.releasable_hashes(chunk_index) else {
                continue;
            };
            if !self.records.release_chunk(chunk_index) {
                continue;
            }
            // The same places' headers: freed unless the header chain shares them.
            self.headers.release_chunk(chunk_index);
            released_count = released_count.saturating_add(hashes.len());
            for (place, block_hash) in hashes {
                // The entry is gone already: the hash leaves the index by its place.
                self.places_by_hash
                    .remove(&block_hash, |candidate| candidate == place);
            }
        }
        released_count
    }

    /// The places and hashes of the chunk at `chunk_index` when every entry in it was connected and
    /// pruned and none waits to be written; `None` otherwise, or for an empty chunk.
    fn releasable_hashes(&self, chunk_index: usize) -> Option<Vec<(u32, BlockHash)>> {
        let chunk = self.records.chunk(chunk_index)?;
        if chunk.is_empty() {
            return None;
        }
        let first_place = chunk_index.checked_mul(ENTRIES_PER_CHUNK)?;
        let mut hashes = Vec::with_capacity(chunk.len());
        for (offset, record) in chunk.iter().enumerate() {
            let position = first_place.checked_add(offset)?;
            let place = u32::try_from(position).ok()?;
            let status = record.status;
            let is_pruned = status.held == HeldPlaces::Nothing;
            let is_connected = status.validity == BlockValidity::Scripts;
            if !is_pruned || !is_connected || self.is_dirty_place(place) {
                return None;
            }
            hashes.push((place, self.hash_at(position)?));
        }
        Some(hashes)
    }

    /// The bytes it holds in memory: its records at their chunks' capacity, the chunks of headers
    /// it alone holds (one the header chain shares is counted there), its index of hashes, and its marks.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.records
            .heap_bytes()
            .saturating_add(self.headers.unshared_heap_bytes())
            .saturating_add(self.places_by_hash.heap_bytes())
            .saturating_add(self.dirty_places.heap_bytes())
            .saturating_add(self.children_of_the_entry_before.heap_bytes())
    }

    /// Whether the entry at `place` waits to be written.
    fn is_dirty_place(&self, place: u32) -> bool {
        usize::try_from(place).is_ok_and(|position| self.dirty_places.contains(position))
    }

    /// Whether no block is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Adds the header of the block at `height`, valid and linked to the chain, unless the block is
    /// already known.
    pub fn add_header(&mut self, height: u32, header: BlockHeader) {
        self.add_hashed_header(height, &HashedHeader::new(header));
    }

    /// The same, of a header whose hash is known.
    pub fn add_hashed_header(&mut self, height: u32, hashed: &HashedHeader) {
        let (header, block_hash) = (*hashed.header(), hashed.block_hash());
        if self.place_of(&block_hash).is_some() {
            return;
        }
        let entry = BlockIndexEntry {
            height,
            header,
            validity: BlockValidity::Header,
            transaction_count: 0,
            block_position: None,
            undo_position: None,
        };
        if let Some(place) = self.insert(block_hash, entry) {
            self.dirty_places.mark(place);
        }
    }

    /// Puts `entry` at the next place, its header beside its record, and its place in the table;
    /// its place, unless the index holds four billion blocks.
    fn insert(&mut self, block_hash: BlockHash, entry: BlockIndexEntry) -> Option<usize> {
        let position = self.records.len();
        let place = u32::try_from(position).ok()?;
        if self.last_hash == Some(entry.header.previous_block_hash) {
            self.children_of_the_entry_before.mark(position);
        }
        self.last_hash = Some(block_hash);
        self.headers.push(entry.header);
        self.records.push(EntryRecord {
            height: entry.height,
            status: PackedStatus::packing(&entry.status()),
        });
        self.places_by_hash.insert_new(&block_hash, place);
        Some(position)
    }

    /// Every entry, in the order the blocks became known: what the archive reads the positions of
    /// its stored blocks from ([`crate::archive`]).
    pub fn entries(&self) -> impl Iterator<Item = BlockIndexEntry> + '_ {
        (0..self.records.len()).filter_map(|place| self.entry_at(place))
    }

    /// The blocks whose bytes stand in block file `file_number`.
    #[must_use]
    pub fn blocks_in_file(&self, file_number: u32) -> Vec<BlockHash> {
        let mut block_hashes = Vec::new();
        // By place: a chunk released counts in the places of those after it, and gives no record.
        for place in 0..self.records.len() {
            let Some(record) = self.records.get(place) else {
                continue;
            };
            let is_in_file = record
                .status
                .unpacked()
                .block_position
                .is_some_and(|position| position.file_number == file_number);
            if !is_in_file {
                continue;
            }
            if let Some(header) = self.headers.get(place) {
                block_hashes.push(header.block_hash());
            }
        }
        block_hashes
    }

    /// Changes what may change of the entry of `block_hash` with `change`, and marks it dirty; the
    /// entry changed, `None` when the block is unknown.
    pub fn update(
        &mut self,
        block_hash: &BlockHash,
        change: impl FnOnce(&mut EntryStatus),
    ) -> Option<BlockIndexEntry> {
        let place = self.place_of(block_hash)?;
        self.dirty_places.mark(place);
        let record = self.records.get_mut(place)?;
        let mut status = record.status.unpacked();
        change(&mut status);
        record.status = PackedStatus::packing(&status);
        self.entry_at(place)
    }

    /// The entries changed since the last call, in the order their blocks became known, and the
    /// index now clean.
    pub fn take_dirty_entries(&mut self) -> Vec<BlockIndexEntry> {
        let dirty_places = self.dirty_places.take();
        let mut dirty_entries = Vec::with_capacity(dirty_places.len());
        for place in dirty_places {
            if let Some(entry) = self.entry_at(place) {
                dirty_entries.push(entry);
            }
        }
        dirty_entries
    }

    /// Entries changed and not written yet.
    #[must_use]
    pub fn dirty_count(&self) -> usize {
        self.dirty_places.len()
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{BlockFileInfo, BlockIndex, BlockValidity};

    fn header(nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 4,
            previous_block_hash: BlockHash::default(),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_700_000_000,
            bits: 0x1d00_ffff,
            nonce,
        }
    }

    #[test]
    fn passing_a_new_header_is_known_valid_as_a_header_and_dirty() {
        let mut index = BlockIndex::default();

        index.add_header(5, header(1));

        let entry = index.entry(&header(1).block_hash()).unwrap();
        assert_eq!(entry.validity, BlockValidity::Header);
        assert_eq!(entry.height, 5);
        assert_eq!(index.dirty_count(), 1);
    }

    #[test]
    fn neutral_a_header_already_known_changes_nothing_and_is_not_dirty_again() {
        let mut index = BlockIndex::default();
        index.add_header(5, header(1));
        index.take_dirty_entries();

        index.add_header(5, header(1));

        assert_eq!(index.dirty_count(), 0);
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn inverse_taking_the_dirty_entries_leaves_the_index_clean() {
        let mut index = BlockIndex::default();
        index.add_header(1, header(1));
        index.add_header(2, header(2));

        let dirty = index.take_dirty_entries();

        assert_eq!(dirty.len(), 2);
        assert_eq!(index.dirty_count(), 0);
        assert_eq!(index.take_dirty_entries(), Vec::new());
    }

    #[test]
    fn breaking_an_unknown_block_cannot_be_updated() {
        let mut index = BlockIndex::default();

        let updated = index.update(&header(9).block_hash(), |entry| {
            entry.validity = BlockValidity::Scripts;
        });

        assert_eq!(updated, None);
        assert_eq!(index.dirty_count(), 0);
    }

    /// The lowest and highest height and time are kept, whatever the order blocks come in.
    #[test]
    fn derived_file_information_keeps_the_extremes_whatever_the_order() {
        let mut info = BlockFileInfo::default();

        info.add_block(10, 300);
        info.add_block(7, 400);
        info.add_block(12, 100);

        assert_eq!(info.block_count, 3);
        assert_eq!((info.lowest_height, info.highest_height), (7, 12));
        assert_eq!((info.earliest_time, info.latest_time), (100, 400));
    }
}

/// The entries loaded from the log at the node's start.
#[cfg(test)]
mod loading_tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{BlockIndex, BlockIndexEntry, BlockPosition, BlockValidity};

    fn header(nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 4,
            previous_block_hash: BlockHash::default(),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_700_000_000,
            bits: 0x1d00_ffff,
            nonce,
        }
    }

    fn stored_entry(nonce: u32, validity: BlockValidity) -> BlockIndexEntry {
        BlockIndexEntry {
            height: nonce,
            header: header(nonce),
            validity,
            transaction_count: 1,
            block_position: Some(BlockPosition {
                file_number: 7,
                data_offset_bytes: nonce,
            }),
            undo_position: None,
        }
    }

    /// An entry loaded from the log is on the disk already: a later one of the same block replaces
    /// it in place, and neither is marked to be written again.
    #[test]
    fn neutral_loading_entries_marks_nothing_dirty_and_the_later_one_wins() {
        let mut index = BlockIndex::default();

        index.load_entry(stored_entry(3, BlockValidity::Transactions));
        index.load_entry(stored_entry(4, BlockValidity::Header));
        index.load_entry(stored_entry(3, BlockValidity::Scripts));

        assert_eq!(index.len(), 2);
        assert_eq!(index.dirty_count(), 0);
        let replaced = index.entry(&header(3).block_hash()).unwrap();
        assert_eq!(replaced.validity, BlockValidity::Scripts);
    }

    /// Loading and adding are the two directions of the log: an entry loaded is never written back,
    /// a header added is, and adding the header of a loaded block changes nothing.
    #[test]
    fn inverse_a_loaded_entry_is_never_written_back_and_an_added_header_is() {
        let mut index = BlockIndex::default();
        index.load_entry(stored_entry(3, BlockValidity::Scripts));

        index.add_header(3, header(3));
        index.add_header(9, header(9));
        let written = index.take_dirty_entries();

        assert_eq!(written.len(), 1);
        assert_eq!(written[0].height, 9);
        let loaded = index.entry(&header(3).block_hash()).unwrap();
        assert_eq!(loaded.validity, BlockValidity::Scripts);
    }

    /// More entries than two chunks hold.
    const SPANNING_ENTRY_COUNT: usize = 2 * super::ENTRIES_PER_CHUNK + 5;

    fn spanning_index() -> BlockIndex {
        let mut index = BlockIndex::default();
        for nonce in 0..u32::try_from(SPANNING_ENTRY_COUNT).unwrap() {
            index.load_entry(stored_entry(nonce, BlockValidity::Header));
        }
        index
    }

    #[test]
    fn passing_entries_loaded_across_chunks_are_found_by_their_hash() {
        let index = spanning_index();

        assert_eq!(index.len(), SPANNING_ENTRY_COUNT);
        for nonce in 0..u32::try_from(SPANNING_ENTRY_COUNT).unwrap() {
            let entry = index.entry(&header(nonce).block_hash()).unwrap();
            assert_eq!(entry.height, nonce);
        }
        assert_eq!(index.blocks_in_file(7).len(), SPANNING_ENTRY_COUNT);
    }

    #[test]
    fn breaking_a_place_past_the_last_entry_holds_no_entry() {
        let mut index = spanning_index();

        assert!(index.records.get(SPANNING_ENTRY_COUNT).is_none());
        assert!(index.records.get_mut(SPANNING_ENTRY_COUNT).is_none());
        assert!(index.records.get(SPANNING_ENTRY_COUNT - 1).is_some());
    }

    /// The list never moves an entry it holds: the first entry stays where it was while chunks are
    /// added, and each chunk was allocated once, at its full size.
    #[test]
    fn derived_the_list_never_moves_an_entry_it_holds() {
        let mut index = BlockIndex::default();
        index.load_entry(stored_entry(0, BlockValidity::Header));
        let first_entry_address = std::ptr::from_ref(index.records.get(0).unwrap());

        for nonce in 1..u32::try_from(SPANNING_ENTRY_COUNT).unwrap() {
            index.load_entry(stored_entry(nonce, BlockValidity::Header));
        }

        let first_entry_now = std::ptr::from_ref(index.records.get(0).unwrap());
        assert_eq!(first_entry_address, first_entry_now);
        for chunk in &index.records.chunks {
            assert_eq!(chunk.capacity(), super::ENTRIES_PER_CHUNK);
        }
    }
}

/// The chain of entries read back by parent hash at a restart, and the background chainstate's
/// index forgetting its pruned blocks.
#[cfg(test)]
mod chain_and_release_tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{
        BlockIndex, BlockIndexEntry, BlockPosition, BlockValidity, ENTRIES_PER_CHUNK, EntryRecord,
    };

    /// A chain of `count` headers, each on the one before it.
    fn chain_headers(count: u32) -> Vec<BlockHeader> {
        let mut headers: Vec<BlockHeader> = Vec::new();
        for height in 0..count {
            let previous_block_hash = headers
                .last()
                .map_or_else(BlockHash::default, BlockHeader::block_hash);
            headers.push(BlockHeader {
                version: 4,
                previous_block_hash,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_700_000_000 + height,
                bits: 0x207f_ffff,
                nonce: height,
            });
        }
        headers
    }

    /// The entry of a block connected, stored or pruned as `is_stored` says.
    fn connected_entry(height: u32, header: BlockHeader, is_stored: bool) -> BlockIndexEntry {
        let block_position = is_stored.then_some(BlockPosition {
            file_number: 1,
            data_offset_bytes: height,
        });
        BlockIndexEntry {
            height,
            header,
            validity: BlockValidity::Scripts,
            transaction_count: 3,
            block_position,
            undo_position: None,
        }
    }

    /// An index loaded with `count` connected entries, those under `stored_from` pruned.
    fn loaded_index(count: u32, stored_from: u32) -> (BlockIndex, Vec<BlockHeader>) {
        let headers = chain_headers(count);
        let mut index = BlockIndex::default();
        for (height, header) in (0..count).zip(&headers) {
            index.load_entry(connected_entry(height, *header, height >= stored_from));
        }
        (index, headers)
    }

    #[test]
    fn passing_the_chain_to_a_tip_reads_every_ancestor_in_height_order() {
        let (index, headers) = loaded_index(10, 0);
        let tip_hash = headers[9].block_hash();

        let places = index.chain_places_to(&tip_hash).unwrap();

        assert_eq!(places.len(), 10);
        for (height, place) in places.iter().enumerate() {
            assert_eq!(index.header_at_place(*place), Some(&headers[height]));
        }
    }

    #[test]
    fn breaking_a_chain_with_a_missing_ancestor_is_not_read() {
        let headers = chain_headers(5);
        let mut index = BlockIndex::default();
        for (height, header) in (0_u32..5).zip(&headers) {
            if height != 2 {
                index.load_entry(connected_entry(height, *header, true));
            }
        }

        assert_eq!(index.chain_places_to(&headers[4].block_hash()), None);
        assert_eq!(index.chain_places_to(&BlockHash::default()), None);
    }

    #[test]
    fn breaking_an_entry_still_stored_keeps_its_chunk() {
        let count = u32::try_from(2 * ENTRIES_PER_CHUNK + 10).unwrap();
        let (mut index, headers) = loaded_index(count, 5);

        let released = index.release_pruned_chunks();

        assert_eq!(released, 0);
        assert!(index.entry(&headers[0].block_hash()).is_some());
    }

    #[test]
    fn neutral_the_last_chunk_and_entries_waiting_to_be_written_are_kept() {
        let count = u32::try_from(ENTRIES_PER_CHUNK + 10).unwrap();
        let (mut index, headers) = loaded_index(count, count);
        let dirty_hash = headers[0].block_hash();
        index.update(&dirty_hash, |entry| entry.transaction_count = 4);

        let released = index.release_pruned_chunks();

        assert_eq!(released, 0);
        let last_hash = headers[headers.len() - 1].block_hash();
        assert!(index.entry(&last_hash).is_some());
        assert!(index.entry(&dirty_hash).is_some());
    }

    #[test]
    fn inverse_released_entries_leave_the_index_and_a_new_block_is_still_added() {
        let count = u32::try_from(2 * ENTRIES_PER_CHUNK + 10).unwrap();
        let pruned_until = u32::try_from(ENTRIES_PER_CHUNK).unwrap();
        let (mut index, headers) = loaded_index(count, pruned_until);
        let heap_before = index.heap_bytes();

        let released = index.release_pruned_chunks();

        assert_eq!(released, ENTRIES_PER_CHUNK);
        assert_eq!(index.entry(&headers[0].block_hash()), None);
        let kept_hash = headers[ENTRIES_PER_CHUNK].block_hash();
        assert_eq!(
            index.entry(&kept_hash).map(|entry| entry.height),
            Some(pruned_until)
        );
        assert!(index.heap_bytes() < heap_before);
        let next = chain_headers(count + 1)[usize::try_from(count).unwrap()];
        index.add_header(count, next);
        assert_eq!(
            index.entry(&next.block_hash()).map(|entry| entry.height),
            Some(count)
        );
    }

    /// A prune asks for the blocks of a file once chunks went: the places of the others are the same.
    #[test]
    fn derived_the_blocks_of_a_file_are_the_same_after_a_release() {
        let count = u32::try_from(2 * ENTRIES_PER_CHUNK + 10).unwrap();
        let pruned_until = u32::try_from(ENTRIES_PER_CHUNK).unwrap();
        let (mut index, headers) = loaded_index(count, pruned_until);

        let released = index.release_pruned_chunks();

        assert_eq!(released, ENTRIES_PER_CHUNK);
        let stored_headers = headers[ENTRIES_PER_CHUNK..].iter();
        let stored_hashes: Vec<BlockHash> = stored_headers.map(BlockHeader::block_hash).collect();
        assert_eq!(index.blocks_in_file(1), stored_hashes);
    }

    #[test]
    fn derived_the_heap_counts_each_chunk_at_its_capacity() {
        let (index, _) = loaded_index(3, 0);

        // What a chunk holds for each entry: its header, and its record beside it.
        let entry_size_bytes = size_of::<BlockHeader>() + size_of::<EntryRecord>();
        let entry_bytes = ENTRIES_PER_CHUNK * entry_size_bytes;

        assert!(index.heap_bytes() >= entry_bytes);
        assert!(index.heap_bytes() < 2 * entry_bytes);
    }
}

/// The entries to write marked by one bit a place, where a set of hashes took 40 bytes an entry.
#[cfg(test)]
mod dirty_places_tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{BlockIndex, BlockValidity, MarkedPlaces};

    fn header(nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 4,
            previous_block_hash: BlockHash::default(),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_700_000_000,
            bits: 0x1d00_ffff,
            nonce,
        }
    }

    #[test]
    fn passing_marked_places_come_back_in_increasing_order() {
        let mut places = MarkedPlaces::default();

        for place in [130_usize, 3, 64, 0, 63] {
            places.mark(place);
        }

        assert_eq!(places.len(), 5);
        assert!(places.contains(64));
        assert_eq!(places.take(), vec![0, 3, 63, 64, 130]);
    }

    /// A place marked twice counts once; a place never marked is not held, far beyond the words as
    /// well.
    #[test]
    fn breaking_a_place_marked_twice_counts_once_and_an_unmarked_one_is_not_held() {
        let mut places = MarkedPlaces::default();

        places.mark(9);
        places.mark(9);

        assert_eq!(places.len(), 1);
        assert!(!places.contains(8));
        assert!(!places.contains(1_000_000));
    }

    /// Loading entries marks nothing, and an update of a loaded entry marks it alone.
    #[test]
    fn neutral_an_update_marks_its_entry_alone() {
        let mut index = BlockIndex::default();
        for nonce in 0..10 {
            index.add_header(nonce, header(nonce));
        }
        index.take_dirty_entries();

        index.update(&header(6).block_hash(), |entry| {
            entry.validity = BlockValidity::Scripts;
        });

        let written = index.take_dirty_entries();
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].height, 6);
    }

    /// Taking the places empties the marks and frees their words; marking again starts from
    /// nothing.
    #[test]
    fn inverse_taking_the_places_frees_the_marks() {
        let mut places = MarkedPlaces::default();
        places.mark(5_000);

        let taken = places.take();
        places.mark(2);

        assert_eq!(taken, vec![5_000]);
        assert_eq!(places.take(), vec![2]);
        assert_eq!(places.heap_bytes(), 0);
    }

    /// The entries to write come in the order their blocks became known, and the marks of 100,000
    /// headers take one bit each, at most twice that while their words grow by doubling.
    #[test]
    fn derived_the_entries_come_in_known_order_and_the_marks_take_a_bit_each() {
        let mut index = BlockIndex::default();
        for nonce in 0..100_000 {
            index.add_header(nonce, header(nonce));
        }
        let index_bytes = index.heap_bytes();
        let mut clean = BlockIndex::default();
        for nonce in 0..100_000 {
            clean.add_header(nonce, header(nonce));
        }
        clean.take_dirty_entries();

        let written = index.take_dirty_entries();

        assert_eq!(written.len(), 100_000);
        assert!(
            written
                .windows(2)
                .all(|pair| pair[0].height < pair[1].height)
        );
        let mark_bytes = index_bytes - clean.heap_bytes();
        assert!(mark_bytes <= 2 * (100_000 / 8) + 64, "{mark_bytes}");
    }
}

/// The headers of the index shared with the header chain's chunks, where each entry held a copy of
/// its header: 75 MiB on the mainnet.
#[cfg(test)]
mod shared_headers_tests {
    use bitcoin2050_p2p::chunked_headers::{ChunkedHeaders, HEADER_CHUNK_LEN};
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{BlockIndex, BlockValidity};

    /// Two chunks and a few headers more: the full chunks can be shared.
    const HEADER_COUNT: u32 = 2 * 4_096 + 10;

    /// `count` headers of the branch `seed`, each on the one before it.
    fn branch(count: u32, seed: u32) -> Vec<BlockHeader> {
        let mut headers = Vec::new();
        let mut previous_block_hash = BlockHash::default();
        for height in 0..count {
            let header = BlockHeader {
                version: 4,
                previous_block_hash,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_700_000_000 + height,
                bits: 0x207f_ffff,
                nonce: seed.wrapping_mul(1_000_003).wrapping_add(height),
            };
            previous_block_hash = header.block_hash();
            headers.push(header);
        }
        headers
    }

    /// The index of `headers`, each at the place of its height, as the sync indexes them.
    fn index_of(headers: &[BlockHeader]) -> BlockIndex {
        let mut index = BlockIndex::default();
        for (height, header) in (0_u32..).zip(headers) {
            index.add_header(height, *header);
        }
        index
    }

    #[test]
    fn passing_the_full_chunks_of_the_header_chain_are_shared() {
        let headers = branch(HEADER_COUNT, 1);
        let header_chain = ChunkedHeaders::from(headers.clone());
        let mut index = index_of(&headers);

        let shared_count = index.share_header_chunks_of(&header_chain);

        assert_eq!(shared_count, 2);
        assert_eq!(index.headers.shared_chunk_count(&header_chain), 2);
    }

    /// Another branch's chunks hold other headers at the same places: none is taken, and every
    /// entry still reads its own header.
    #[test]
    fn breaking_another_branchs_chunks_are_not_shared() {
        let headers = branch(HEADER_COUNT, 1);
        let other_chain = ChunkedHeaders::from(branch(HEADER_COUNT, 2));
        let mut index = index_of(&headers);

        let shared_count = index.share_header_chunks_of(&other_chain);

        assert_eq!(shared_count, 0);
        let entry = index.entry(&headers[100].block_hash()).unwrap();
        assert_eq!(entry.header, headers[100]);
    }

    /// Sharing changes no entry: each reads the same header, height and status.
    #[test]
    fn neutral_sharing_changes_no_entry() {
        let headers = branch(HEADER_COUNT, 1);
        let header_chain = ChunkedHeaders::from(headers.clone());
        let mut index = index_of(&headers);
        let before: Vec<_> = index.entries().collect();

        index.share_header_chunks_of(&header_chain);

        let after: Vec<_> = index.entries().collect();
        assert_eq!(before, after);
        assert_eq!(
            index
                .chain_places_to(&headers[8_000].block_hash())
                .unwrap()
                .len(),
            8_001
        );
    }

    /// An index that adds headers after the sharing, and updates entries, leaves the header chain
    /// as it was.
    #[test]
    fn inverse_an_index_growing_after_the_sharing_leaves_the_header_chain_unchanged() {
        let headers = branch(HEADER_COUNT + 5, 1);
        let header_chain = ChunkedHeaders::from(headers[..8_192].to_vec());
        let mut index = index_of(&headers[..8_192]);
        index.share_header_chunks_of(&header_chain);

        for (height, header) in (8_192_u32..).zip(&headers[8_192..]) {
            index.add_header(height, *header);
        }
        index.update(&headers[5].block_hash(), |status| {
            status.validity = BlockValidity::Scripts;
        });

        assert_eq!(header_chain.len(), 8_192);
        assert_eq!(
            header_chain,
            ChunkedHeaders::from(headers[..8_192].to_vec())
        );
        let updated = index.entry(&headers[5].block_hash()).unwrap();
        assert_eq!(
            (updated.validity, updated.header),
            (BlockValidity::Scripts, headers[5])
        );
    }

    /// The index's own bytes drop by the chunks it shares: about 80 bytes a header, and it keeps 32
    /// bytes of its own for each block beside its index of hashes.
    #[test]
    fn derived_the_shared_chunks_leave_the_index_bytes() {
        let headers = branch(HEADER_COUNT, 1);
        let header_chain = ChunkedHeaders::from(headers.clone());
        let mut index = index_of(&headers);
        index.take_dirty_entries();
        let bytes_before = index.heap_bytes();

        index.share_header_chunks_of(&header_chain);

        let chunk_bytes = HEADER_CHUNK_LEN * size_of::<BlockHeader>();
        assert_eq!(index.heap_bytes(), bytes_before - 2 * chunk_bytes);
        assert_eq!(size_of::<super::EntryRecord>(), 32);
    }

    /// `headers` loaded in the order of their hashes: no block at the place of its height.
    fn index_loaded_by_hash(headers: &[BlockHeader]) -> BlockIndex {
        let mut by_hash: Vec<(u32, BlockHeader)> = (0_u32..).zip(headers.iter().copied()).collect();
        by_hash.sort_by_key(|(_height, header)| header.block_hash());
        let mut index = BlockIndex::default();
        for (height, header) in by_hash {
            index.load_entry(header_entry(height, header));
        }
        index
    }

    /// A header known, nothing more.
    fn header_entry(height: u32, header: BlockHeader) -> super::BlockIndexEntry {
        super::BlockIndexEntry {
            height,
            header,
            validity: BlockValidity::Header,
            transaction_count: 0,
            block_position: None,
            undo_position: None,
        }
    }

    /// Placed by height, an index read back in the order of the hashes shares every full chunk of
    /// the header chain.
    #[test]
    fn passing_an_index_read_by_hash_placed_by_height_shares_the_header_chain() {
        let headers = branch(HEADER_COUNT, 1);
        let header_chain = ChunkedHeaders::from(headers.clone());
        let index = index_loaded_by_hash(&headers);

        let mut placed = index.placed_by_height();

        assert!(placed.is_in_height_order());
        assert_eq!(placed.share_header_chunks_of(&header_chain), 2);
    }

    /// Left in the order of the hashes, the index shares nothing: no chunk holds the same headers
    /// at the same places.
    #[test]
    fn derived_an_index_read_by_hash_shares_no_chunk_before_it_is_placed() {
        let headers = branch(HEADER_COUNT, 1);
        let header_chain = ChunkedHeaders::from(headers.clone());
        let mut index = index_loaded_by_hash(&headers);

        assert!(!index.is_in_height_order());
        assert_eq!(index.share_header_chunks_of(&header_chain), 0);
    }

    /// An index in height order already keeps every entry at its place.
    #[test]
    fn neutral_an_index_in_height_order_keeps_its_places() {
        let headers = branch(100, 1);
        let index = index_of(&headers);
        let before: Vec<_> = index.entries().collect();

        let placed = index.placed_by_height();

        let after: Vec<_> = placed.entries().collect();
        assert_eq!(after, before);
    }

    /// Placing by height and finding by hash: every entry is found with the same header, height and
    /// status, and the dirty ones are still to be written.
    #[test]
    fn inverse_every_entry_is_found_by_hash_after_placing_and_dirty_stays_dirty() {
        let headers = branch(300, 1);
        let mut index = index_loaded_by_hash(&headers);
        index.update(&headers[7].block_hash(), |status| {
            status.validity = BlockValidity::Scripts;
        });
        let before: Vec<_> = index.entries().collect();

        let mut placed = index.placed_by_height();

        for entry in &before {
            assert_eq!(placed.entry(&entry.block_hash()), Some(*entry));
        }
        let dirty = placed.take_dirty_entries();
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].header, headers[7]);
    }

    /// Two blocks of one height, from two branches, keep the order they became known in, and the
    /// chain to a tip reads its ancestors at the places of their heights.
    #[test]
    fn derived_blocks_of_one_height_keep_their_order_and_the_chain_reads_by_height() {
        let headers = branch(50, 1);
        let other_branch = branch(50, 2);
        let mut index = index_loaded_by_hash(&headers);
        index.load_entry(header_entry(0, other_branch[0]));

        let placed = index.placed_by_height();

        assert_eq!(placed.header_at_place(0), Some(&headers[0]));
        assert_eq!(placed.header_at_place(1), Some(&other_branch[0]));
        let chain_places = placed.chain_places_to(&headers[49].block_hash()).unwrap();
        let expected_places: Vec<u32> = std::iter::once(0).chain(2..=50).collect();
        assert_eq!(chain_places, expected_places);
    }
}
