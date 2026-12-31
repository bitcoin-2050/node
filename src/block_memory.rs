//! The memory a block received during the download takes while it waits for its turn: its bytes and
//! its decoded form, counted together against the download's memory budget.

use std::mem::size_of;

use bitcoin2050_primitives::{
    Block, IdentifiedBlock, Transaction, TransactionIdentifiers, TransactionInput,
    TransactionOutput,
};

use crate::receipt_check::WaitingCopy;

/// The granule of the system allocator's small blocks: an allocation takes a multiple of it
/// (macOS's malloc rounds up to 16 bytes, glibc's chunks to 16 bytes as well).
const ALLOCATION_GRANULE_BYTES: usize = 16;

/// The heap one allocation of `bytes` takes; none for an empty vector, which allocates nothing.
fn allocation_bytes(bytes: usize) -> usize {
    if bytes == 0 {
        return 0;
    }
    bytes.div_ceil(ALLOCATION_GRANULE_BYTES) * ALLOCATION_GRANULE_BYTES
}

/// The heap of a byte vector of `capacity`.
fn byte_vector_bytes(capacity: usize) -> usize {
    allocation_bytes(capacity)
}

/// The heap of the vector of `capacity` elements of `Element`.
fn element_vector_bytes<Element>(capacity: usize) -> usize {
    allocation_bytes(capacity.saturating_mul(size_of::<Element>()))
}

/// The heap of one input: its script and its witness, one piece that a decoded block holds at its size.
fn input_heap_bytes(input: &TransactionInput) -> usize {
    let script_bytes = byte_vector_bytes(input.script_sig.capacity());
    script_bytes.saturating_add(byte_vector_bytes(input.witness.encoded_items().len()))
}

/// The heap of one transaction: its vectors of inputs and outputs and what they hold.
fn transaction_heap_bytes(transaction: &Transaction) -> usize {
    let inputs = &transaction.inputs;
    let outputs = &transaction.outputs;
    let mut bytes = element_vector_bytes::<TransactionInput>(inputs.capacity()).saturating_add(
        element_vector_bytes::<TransactionOutput>(outputs.capacity()),
    );
    for input in inputs {
        bytes = bytes.saturating_add(input_heap_bytes(input));
    }
    for output in outputs {
        bytes = bytes.saturating_add(byte_vector_bytes(output.script_pubkey.bytes_apart()));
    }
    bytes
}

/// The heap a decoded block takes: its transactions, their inputs and outputs, scripts and
/// witnesses, and its identifiers.
#[must_use]
pub fn decoded_heap_bytes(decoded: &IdentifiedBlock) -> usize {
    let identifier_count = decoded.identifiers().len();
    block_heap_bytes(decoded.block()).saturating_add(
        element_vector_bytes::<TransactionIdentifiers>(identifier_count),
    )
}

/// The heap a block's transactions take: the vector of them, their inputs and outputs, scripts and
/// witnesses.
#[must_use]
pub fn block_heap_bytes(block: &Block) -> usize {
    let transactions = &block.transactions;
    let mut bytes = element_vector_bytes::<Transaction>(transactions.capacity());
    for transaction in transactions {
        bytes = bytes.saturating_add(transaction_heap_bytes(transaction));
    }
    bytes
}

/// The memory a copy takes while it waits for its turn, not decoded yet.
#[must_use]
pub fn waiting_copy_bytes(copy: &WaitingCopy) -> usize {
    let identifiers_bytes =
        element_vector_bytes::<TransactionIdentifiers>(copy.identifiers.capacity());
    byte_vector_bytes(copy.bytes.capacity()).saturating_add(identifiers_bytes)
}

/// The memory a received block takes while it waits: its bytes, of `bytes_capacity`, and its
/// decoded form.
#[must_use]
pub fn waiting_block_bytes(bytes_capacity: usize, decoded: &IdentifiedBlock) -> usize {
    byte_vector_bytes(bytes_capacity).saturating_add(decoded_heap_bytes(decoded))
}
