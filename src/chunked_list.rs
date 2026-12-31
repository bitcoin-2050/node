//! A list that grows a chunk at a time, never by doubling: what the node keeps per block of its
//! chain (the index's entries, the active chain's works, the published records).

/// The entries a chunk holds: 4,096, a few hundred kilobytes at most for the node's entries, so
/// that the chunk left unfilled stays small beside a list of a million entries.
pub(crate) const ENTRIES_PER_CHUNK: usize = 4096;

/// Entries in chunks of [`ENTRIES_PER_CHUNK`], in the order they were pushed.
#[derive(Debug, Clone)]
pub(crate) struct ChunkedList<Entry> {
    /// The chunks, each allocated once at [`ENTRIES_PER_CHUNK`] entries: seen by the tests of the
    /// lists built on it, which check that no chunk was reallocated.
    pub(crate) chunks: Vec<Vec<Entry>>,
    len: usize,
}

impl<Entry> Default for ChunkedList<Entry> {
    fn default() -> Self {
        ChunkedList {
            chunks: Vec::new(),
            len: 0,
        }
    }
}

impl<Entry> ChunkedList<Entry> {
    /// An empty list.
    pub(crate) fn new() -> Self {
        ChunkedList::default()
    }

    /// The entries held.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Whether no entry is held.
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Frees the chunk at `chunk_index`: its places stay counted and read as empty, so that every
    /// other place keeps its number.
    pub(crate) fn release_chunk(&mut self, chunk_index: usize) -> bool {
        let is_last = chunk_index.saturating_add(1) >= self.chunks.len();
        if is_last {
            return false;
        }
        let Some(chunk) = self.chunks.get_mut(chunk_index) else {
            return false;
        };
        *chunk = Vec::new();
        true
    }

    /// The chunks, oldest first: a freed one is empty.
    pub(crate) fn chunk(&self, chunk_index: usize) -> Option<&[Entry]> {
        self.chunks.get(chunk_index).map(Vec::as_slice)
    }

    /// How many chunks it holds, freed ones included.
    pub(crate) fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// The bytes its chunks take at their capacity, and the list of chunks.
    pub(crate) fn heap_bytes(&self) -> usize {
        let mut chunk_bytes: usize = 0;
        for chunk in &self.chunks {
            let capacity_bytes = chunk.capacity().saturating_mul(size_of::<Entry>());
            chunk_bytes = chunk_bytes.saturating_add(capacity_bytes);
        }
        let list_bytes = self
            .chunks
            .capacity()
            .saturating_mul(size_of::<Vec<Entry>>());
        chunk_bytes.saturating_add(list_bytes)
    }

    /// The entry at `place`.
    pub(crate) fn get(&self, place: usize) -> Option<&Entry> {
        let chunk = self.chunks.get(place / ENTRIES_PER_CHUNK)?;
        chunk.get(place % ENTRIES_PER_CHUNK)
    }

    /// The entry at `place`, to change.
    pub(crate) fn get_mut(&mut self, place: usize) -> Option<&mut Entry> {
        let chunk = self.chunks.get_mut(place / ENTRIES_PER_CHUNK)?;
        chunk.get_mut(place % ENTRIES_PER_CHUNK)
    }

    /// The last entry.
    pub(crate) fn last(&self) -> Option<&Entry> {
        self.chunks.last()?.last()
    }

    /// Puts `entry` at the end, in a new chunk when the last one is full.
    pub(crate) fn push(&mut self, entry: Entry) {
        let needs_a_chunk = self
            .chunks
            .last()
            .is_none_or(|chunk| chunk.len() == ENTRIES_PER_CHUNK);
        if needs_a_chunk {
            self.chunks.push(Vec::with_capacity(ENTRIES_PER_CHUNK));
        }
        if let Some(last_chunk) = self.chunks.last_mut() {
            last_chunk.push(entry);
            self.len = self.len.saturating_add(1);
        }
    }

    /// Takes the last entry off.
    pub(crate) fn pop(&mut self) -> Option<Entry> {
        let last_chunk = self.chunks.last_mut()?;
        let entry = last_chunk.pop()?;
        if last_chunk.is_empty() {
            self.chunks.pop();
        }
        self.len = self.len.saturating_sub(1);
        Some(entry)
    }

    /// Room in the list of chunks for `additional` more entries; the chunks themselves are
    /// allocated as the entries come.
    pub(crate) fn reserve(&mut self, additional: usize) {
        let entries_after = self.len.saturating_add(additional);
        let chunks_after = entries_after.div_ceil(ENTRIES_PER_CHUNK);
        let missing_chunks = chunks_after.saturating_sub(self.chunks.len());
        self.chunks.reserve_exact(missing_chunks);
    }

    /// The entries, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.chunks.iter().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list_of(count: usize) -> ChunkedList<usize> {
        let mut list = ChunkedList::new();
        for value in 0..count {
            list.push(value);
        }
        list
    }

    /// Entries pushed across several chunks are read back at their places, in order.
    #[test]
    fn passing_entries_pushed_across_chunks_are_read_back_in_order() {
        let count = 3 * ENTRIES_PER_CHUNK + 5;

        let list = list_of(count);

        assert_eq!(list.len(), count);
        assert_eq!(list.get(ENTRIES_PER_CHUNK), Some(&ENTRIES_PER_CHUNK));
        assert_eq!(list.last(), Some(&(count - 1)));
        assert!(list.iter().copied().eq(0..count));
    }

    /// A place past the end holds nothing, and an empty list gives nothing back.
    #[test]
    fn breaking_a_place_past_the_end_holds_nothing() {
        let mut empty: ChunkedList<usize> = ChunkedList::new();
        let list = list_of(ENTRIES_PER_CHUNK);

        assert_eq!(list.get(ENTRIES_PER_CHUNK), None);
        assert_eq!(empty.pop(), None);
        assert_eq!(empty.last(), None);
        assert!(empty.is_empty());
    }

    /// Changing an entry leaves the others as they were.
    #[test]
    fn neutral_changing_an_entry_leaves_the_others() {
        let mut list = list_of(ENTRIES_PER_CHUNK + 2);

        if let Some(entry) = list.get_mut(ENTRIES_PER_CHUNK) {
            *entry = usize::MAX;
        }

        assert_eq!(list.get(ENTRIES_PER_CHUNK), Some(&usize::MAX));
        assert_eq!(
            list.get(ENTRIES_PER_CHUNK - 1),
            Some(&(ENTRIES_PER_CHUNK - 1))
        );
        assert_eq!(
            list.get(ENTRIES_PER_CHUNK + 1),
            Some(&(ENTRIES_PER_CHUNK + 1))
        );
    }

    /// Popping what was pushed gives back the list as it stood, its emptied chunk let go.
    #[test]
    fn inverse_popping_undoes_the_pushes() {
        let mut popped = list_of(ENTRIES_PER_CHUNK);
        popped.push(7);
        popped.push(8);

        assert_eq!(popped.pop(), Some(8));
        assert_eq!(popped.pop(), Some(7));

        let expected = list_of(ENTRIES_PER_CHUNK);
        assert!(popped.iter().eq(expected.iter()));
        assert_eq!(popped.chunks.len(), expected.chunks.len());
    }

    /// A list holds at most one chunk it does not fill: never twice its entries, as a list grown by
    /// doubling may.
    #[test]
    fn derived_a_list_holds_at_most_one_unfilled_chunk() {
        let count = 10 * ENTRIES_PER_CHUNK + 1;

        let list = list_of(count);

        let mut held_capacity = 0;
        for chunk in &list.chunks {
            assert_eq!(chunk.capacity(), ENTRIES_PER_CHUNK);
            held_capacity += chunk.capacity();
        }
        assert!(held_capacity < count + ENTRIES_PER_CHUNK);
    }

    /// A freed chunk reads empty while every other place keeps its entry.
    #[test]
    fn passing_a_freed_chunk_reads_empty_and_the_others_keep_their_places() {
        let mut list = list_of(2 * ENTRIES_PER_CHUNK + 5);

        assert!(list.release_chunk(0));

        assert_eq!(list.get(0), None);
        assert_eq!(list.get(ENTRIES_PER_CHUNK), Some(&ENTRIES_PER_CHUNK));
        assert_eq!(list.len(), 2 * ENTRIES_PER_CHUNK + 5);
    }

    /// The last chunk, where the next entry goes, is never freed.
    #[test]
    fn breaking_the_last_chunk_is_never_freed() {
        let mut list = list_of(ENTRIES_PER_CHUNK + 5);

        assert!(!list.release_chunk(1));
        assert!(!list.release_chunk(7));
        assert_eq!(list.get(ENTRIES_PER_CHUNK), Some(&ENTRIES_PER_CHUNK));
    }

    /// A push after a freed chunk goes to its own place, after the others.
    #[test]
    fn neutral_a_push_after_a_freed_chunk_keeps_numbering() {
        let mut list = list_of(ENTRIES_PER_CHUNK + 5);
        assert!(list.release_chunk(0));

        list.push(42);

        assert_eq!(list.get(ENTRIES_PER_CHUNK + 5), Some(&42));
        assert_eq!(list.len(), ENTRIES_PER_CHUNK + 6);
    }

    /// Freeing a chunk gives its bytes back: the heap shrinks by one chunk.
    #[test]
    fn inverse_freeing_a_chunk_gives_its_bytes_back() {
        let mut list = list_of(2 * ENTRIES_PER_CHUNK + 5);
        let before = list.heap_bytes();

        assert!(list.release_chunk(0));

        let chunk_bytes = ENTRIES_PER_CHUNK * size_of::<usize>();
        assert_eq!(before - list.heap_bytes(), chunk_bytes);
        assert_eq!(list.chunk(0).map(<[usize]>::len), Some(0));
        assert_eq!(list.chunk_count(), 3);
    }

    /// The heap is the chunks at their full capacity and the list of chunks.
    #[test]
    fn derived_the_heap_is_whole_chunks_and_their_list() {
        let list = list_of(ENTRIES_PER_CHUNK + 1);

        let chunk_bytes = 2 * ENTRIES_PER_CHUNK * size_of::<usize>();
        let list_bytes = list.chunks.capacity() * size_of::<Vec<usize>>();

        assert_eq!(list.heap_bytes(), chunk_bytes + list_bytes);
    }
}
