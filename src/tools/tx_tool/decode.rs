//! A transaction from its hex.

use bitcoin2050_primitives::Transaction;

use crate::hex_transaction::{self, TriedWritings};

/// The transaction `hex` holds, or `None`.
#[must_use]
pub fn decode_hex_transaction(hex: &[u8]) -> Option<Transaction> {
    let text = std::str::from_utf8(hex).ok()?;
    let (transaction, _bytes) = hex_transaction::decode_hex_transaction(text, TriedWritings::Both)?;
    Some(transaction)
}
