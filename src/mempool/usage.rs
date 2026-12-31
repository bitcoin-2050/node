//! The memory counted for one entry beside its transaction and the graph: the entry with its index
//! overhead, and one node per input.

use bitcoin2050_primitives::{Transaction, Witness};

/// An allocation rounded up to 16 bytes, plus 16 bytes of overhead: `((size + 31) >> 4) << 4`.
#[must_use]
pub fn malloc_usage(allocated_bytes: u64) -> u64 {
    if allocated_bytes == 0 {
        return 0;
    }
    (allocated_bytes.saturating_add(MALLOC_OVERHEAD_BYTES) / MALLOC_ALIGNMENT_BYTES)
        .saturating_mul(MALLOC_ALIGNMENT_BYTES)
}

/// The rounding on 64 bits: 16 bytes.
const MALLOC_ALIGNMENT_BYTES: u64 = 16;
/// What is added before rounding: 31 bytes (`(size + 31) >> 4 << 4`).
const MALLOC_OVERHEAD_BYTES: u64 = 31;
/// A pointer on a 64-bit build.
const POINTER_BYTES: u64 = 8;

/// A transaction: its two lists, its version, its lock time and its two identifiers.
const TRANSACTION_OBJECT_BYTES: u64 = 128;
/// The control block of a shared pointer, three words.
const SHARED_COUNTER_BYTES: u64 = 3 * POINTER_BYTES;
/// A script: its 36 bytes in place, aligned to 8, then a 4-byte size: 40 bytes.
const SCRIPT_OBJECT_BYTES: u64 = 40;
/// An input: an outpoint (36), padding to 40, a script (40), a sequence (4), padding to
/// 88, a witness (one vector, 24): 112 bytes.
const TRANSACTION_INPUT_OBJECT_BYTES: u64 = 40 + SCRIPT_OBJECT_BYTES + 8 + 24;
/// An output: its amount (8) and its script (40).
const TRANSACTION_OUTPUT_OBJECT_BYTES: u64 = 8 + SCRIPT_OBJECT_BYTES;
/// A vector of bytes: three pointers.
const BYTE_VECTOR_OBJECT_BYTES: u64 = 3 * POINTER_BYTES;
/// The bytes a script holds in place; a longer script is allocated apart.
const SCRIPT_INLINE_CAPACITY_BYTES: usize = 36;

/// An entry of the pool, its transaction aside.
const MEMPOOL_ENTRY_OBJECT_BYTES: u64 = 128;
/// What the indexes add to each entry: nine pointers.
const MEMPOOL_INDEX_OVERHEAD_BYTES: u64 = 9 * POINTER_BYTES;
/// The links of a node of an ordered map or set: its color and three pointers, 32 bytes.
const TREE_NODE_LINK_BYTES: u64 = 32;
/// One spent output in the ordered map of them: the links, then two pointers.
const SPENT_OUTPUT_NODE_BYTES: u64 = TREE_NODE_LINK_BYTES + 2 * POINTER_BYTES;
/// One element of the shuffled list: a wtxid and a pointer to its entry, 40 bytes.
const RANDOMIZED_ELEMENT_BYTES: u64 = 32 + POINTER_BYTES;
/// One node of a list: two links and the 16-byte shared pointer.
const TRANSACTION_LIST_NODE_BYTES: u64 = 2 * POINTER_BYTES + 16;
/// One node of a hash map: the txid, the iterator and a link.
const TXID_MAP_NODE_BYTES: u64 = 32 + 2 * POINTER_BYTES;

/// The `Ref` pointer and the chunk index iterator (8 each), two locators (a cluster pointer and an
/// index, 16 each), the chunk fee rate (16), then three 4-byte fields padded to 16: 80 bytes.
const GRAPH_ENTRY_BYTES: u64 = 80;
/// One node of the chunk index (two 4-byte indexes).
const CHUNK_INDEX_NODE_BYTES: u64 = TREE_NODE_LINK_BYTES + 8;
/// What every cluster starts with: a virtual table pointer, a quality and a set index (4 each), a
/// sequence (8): 24 bytes.
const CLUSTER_BASE_BYTES: u64 = 24;
/// The base, a fee and size (16) and a graph index (4), padded to 48.
const SINGLETON_CLUSTER_OBJECT_BYTES: u64 = CLUSTER_BASE_BYTES + 24;
/// The base, a dependency graph (its vector of entries and a 64-bit set, 32), and two
/// index vectors (24 each): 104.
const GENERIC_CLUSTER_OBJECT_BYTES: u64 = CLUSTER_BASE_BYTES + 32 + 2 * 24;
/// One 32-bit index.
const CLUSTER_INDEX_ELEMENT_BYTES: u64 = 4;
/// One dependency entry: a fee and size (16), ancestors and descendants (8 each).
const DEPENDENCY_ENTRY_BYTES: u64 = 32;

/// The shared transaction object and its counter, then the memory of `transaction`'s vectors,
/// scripts and witnesses.
#[must_use]
pub fn transaction_inner_usage(transaction: &Transaction) -> u64 {
    let input_count = u64::try_from(transaction.inputs.len()).unwrap_or(u64::MAX);
    let output_count = u64::try_from(transaction.outputs.len()).unwrap_or(u64::MAX);
    let shared_object_usage =
        malloc_usage(TRANSACTION_OBJECT_BYTES).saturating_add(malloc_usage(SHARED_COUNTER_BYTES));
    let input_vector_usage =
        malloc_usage(input_count.saturating_mul(TRANSACTION_INPUT_OBJECT_BYTES));
    let output_vector_usage =
        malloc_usage(output_count.saturating_mul(TRANSACTION_OUTPUT_OBJECT_BYTES));
    let mut usage_bytes = shared_object_usage
        .saturating_add(input_vector_usage)
        .saturating_add(output_vector_usage);
    for input in &transaction.inputs {
        usage_bytes = usage_bytes
            .saturating_add(script_usage(&input.script_sig))
            .saturating_add(witness_usage(&input.witness));
    }
    for output in &transaction.outputs {
        usage_bytes = usage_bytes.saturating_add(script_usage(&output.script_pubkey));
    }
    usage_bytes
}

/// The memory the node counts for one entry beside its transaction and the graph: the entry with
/// its index overhead, and one node per input.
#[must_use]
pub fn entry_overhead_usage(input_count: usize) -> u64 {
    let inputs = u64::try_from(input_count).unwrap_or(u64::MAX);
    let spent_output_nodes = malloc_usage(SPENT_OUTPUT_NODE_BYTES).saturating_mul(inputs);
    let entry_object_bytes = MEMPOOL_ENTRY_OBJECT_BYTES + MEMPOOL_INDEX_OVERHEAD_BYTES;
    malloc_usage(entry_object_bytes).saturating_add(spent_output_nodes)
}

/// What the node counts for one transaction of a disconnected block while it waits to come back.
#[must_use]
pub fn disconnected_transaction_usage(transaction: &Transaction) -> u64 {
    transaction_inner_usage(transaction)
        .saturating_add(malloc_usage(TRANSACTION_LIST_NODE_BYTES))
        .saturating_add(malloc_usage(TXID_MAP_NODE_BYTES))
        .saturating_add(POINTER_BYTES)
}

/// The memory the transaction graph counts for one cluster of `transaction_count` transactions cut
/// into `chunk_count` chunks.
#[must_use]
pub fn cluster_usage(transaction_count: usize, chunk_count: usize) -> u64 {
    let transactions = u64::try_from(transaction_count).unwrap_or(u64::MAX);
    let chunks = u64::try_from(chunk_count).unwrap_or(u64::MAX);
    let entries_bytes = GRAPH_ENTRY_BYTES.saturating_mul(transactions);
    let chunk_nodes_usage = malloc_usage(CHUNK_INDEX_NODE_BYTES).saturating_mul(chunks);
    entries_bytes
        .saturating_add(chunk_nodes_usage)
        .saturating_add(cluster_object_usage(transactions))
}

/// The cluster's object and vectors, with its pointer in the cluster set.
fn cluster_object_usage(transactions: u64) -> u64 {
    match transactions {
        0 => 0,
        1 => malloc_usage(SINGLETON_CLUSTER_OBJECT_BYTES).saturating_add(POINTER_BYTES),
        _ => {
            let index_vector_usage =
                malloc_usage(transactions.saturating_mul(CLUSTER_INDEX_ELEMENT_BYTES));
            let dependency_vector_usage =
                malloc_usage(transactions.saturating_mul(DEPENDENCY_ENTRY_BYTES));
            malloc_usage(GENERIC_CLUSTER_OBJECT_BYTES)
                .saturating_add(index_vector_usage.saturating_mul(2))
                .saturating_add(dependency_vector_usage)
                .saturating_add(POINTER_BYTES)
        }
    }
}

/// The capacity of the shuffled list, which doubles when it is full and shrinks to fit when it falls
/// under half full.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RandomizedCapacity {
    length: u64,
    capacity: u64,
}

impl RandomizedCapacity {
    /// One element added.
    pub fn push(&mut self) {
        if self.length == self.capacity {
            self.capacity = self.capacity.saturating_mul(2).max(1);
        }
        self.length = self.length.saturating_add(1);
    }

    /// One element removed.
    pub fn remove(&mut self) {
        if self.length <= 1 {
            self.length = 0;
            return;
        }
        self.length -= 1;
        if self.length.saturating_mul(2) < self.capacity {
            self.capacity = self.length;
        }
    }

    /// The memory the node counts for the vector.
    #[must_use]
    pub fn usage_bytes(&self) -> u64 {
        malloc_usage(self.capacity.saturating_mul(RANDOMIZED_ELEMENT_BYTES))
    }
}

/// Nothing for a script held in place, its allocation otherwise.
fn script_usage(script: &[u8]) -> u64 {
    if script.len() <= SCRIPT_INLINE_CAPACITY_BYTES {
        return 0;
    }
    malloc_usage(u64::try_from(script.len()).unwrap_or(u64::MAX))
}

/// The stack, plus each item's: what the other nodes count, not the one piece that we hold, so that the
/// same limit keeps the same transactions.
fn witness_usage(witness: &Witness) -> u64 {
    let item_count = u64::try_from(witness.item_count()).unwrap_or(u64::MAX);
    let mut usage_bytes = malloc_usage(item_count.saturating_mul(BYTE_VECTOR_OBJECT_BYTES));
    for item in witness.items() {
        let item_bytes = u64::try_from(item.len()).unwrap_or(u64::MAX);
        usage_bytes = usage_bytes.saturating_add(malloc_usage(item_bytes));
    }
    usage_bytes
}

#[cfg(test)]
mod tests {
    use super::{
        RandomizedCapacity, SCRIPT_INLINE_CAPACITY_BYTES, cluster_usage, malloc_usage, script_usage,
    };

    /// A transaction alone: its entry (80), its chunk's node (64), and a cluster of one (64) with
    /// its pointer (8).
    const LONE_TRANSACTION_GRAPH_BYTES: u64 = 80 + 64 + 64 + 8;
    /// Two transactions in one chunk: two entries (160), one chunk node (64), and a cluster (128)
    /// with its pointer (8), its two index vectors (32 each) and its dependency entries (80).
    const PAIR_GRAPH_BYTES: u64 = 160 + 64 + 128 + 8 + 2 * 32 + 80;
    /// An emptied mempool after two transactions: one vector keeps a capacity of two.
    const EMPTIED_AFTER_TWO_USAGE_BYTES: u64 = 96;

    #[test]
    fn passing_a_lone_transaction_counts_its_entry_chunk_and_singleton_cluster() {
        assert_eq!(cluster_usage(1, 1), LONE_TRANSACTION_GRAPH_BYTES);
    }

    #[test]
    fn passing_a_pair_counts_a_generic_cluster_with_its_vectors() {
        assert_eq!(cluster_usage(2, 1), PAIR_GRAPH_BYTES);
    }

    #[test]
    fn neutral_an_empty_cluster_counts_nothing() {
        assert_eq!(cluster_usage(0, 0), 0);
    }

    #[test]
    fn neutral_the_randomized_vector_keeps_its_capacity_while_half_full() {
        let mut randomized = RandomizedCapacity::default();
        for _ in 0..4 {
            randomized.push();
        }
        let full_usage = randomized.usage_bytes();
        randomized.remove();
        randomized.remove();
        assert_eq!(randomized.usage_bytes(), full_usage);
        randomized.remove();
        assert_eq!(randomized.usage_bytes(), malloc_usage(40));
    }

    #[test]
    fn inverse_emptying_the_randomized_vector_keeps_the_last_capacity() {
        let mut randomized = RandomizedCapacity::default();
        randomized.push();
        randomized.push();
        randomized.remove();
        randomized.remove();
        assert_eq!(randomized.usage_bytes(), EMPTIED_AFTER_TWO_USAGE_BYTES);
    }

    #[test]
    fn derived_each_chunk_more_counts_one_node_of_the_chunk_index() {
        let one_chunk = cluster_usage(3, 1);
        let three_chunks = cluster_usage(3, 3);
        assert_eq!(three_chunks - one_chunk, 2 * malloc_usage(40));
    }

    #[test]
    fn passing_malloc_usage_rounds_as_the_formula() {
        assert_eq!(malloc_usage(1), 32);
        assert_eq!(malloc_usage(16), 32);
        assert_eq!(malloc_usage(17), 48);
        assert_eq!(malloc_usage(104), 128);
    }

    #[test]
    fn breaking_an_empty_allocation_counts_nothing() {
        assert_eq!(malloc_usage(0), 0);
    }

    #[test]
    fn neutral_a_script_held_in_place_counts_nothing() {
        let taproot_output = [0x51; 34];
        assert_eq!(script_usage(&taproot_output), 0);
        assert_eq!(script_usage(&[0x51; SCRIPT_INLINE_CAPACITY_BYTES]), 0);
    }

    #[test]
    fn inverse_one_byte_past_the_inline_capacity_is_allocated() {
        let one_past_inline = [0x51; SCRIPT_INLINE_CAPACITY_BYTES + 1];
        assert_eq!(script_usage(&one_past_inline), malloc_usage(37));
    }

    #[test]
    fn derived_usage_never_decreases_with_the_allocation() {
        let mut previous = 0;
        for allocated_bytes in 0..1_000 {
            let usage = malloc_usage(allocated_bytes);
            assert!(usage >= previous);
            assert!(usage >= allocated_bytes);
            previous = usage;
        }
    }
}
