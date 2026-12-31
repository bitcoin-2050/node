//! One transaction of the mempool, with what the node keeps beside it: its fee, its sizes, when and
//! at which height it entered, its relative lock points, and the memory the node counts for it.

use std::sync::Arc;

use bitcoin2050_block_template::MempoolEntry as TemplateEntry;
use bitcoin2050_primitives::{BlockHash, Transaction, Txid, Wtxid};

/// Where a transaction's relative locks (BIP68) stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPoints {
    /// The last locked height, `-1` for no height lock.
    pub last_locked_height: i64,
    /// The last locked median time past, `-1` for no time lock.
    pub last_locked_time: i64,
    /// The highest block holding a confirmed input, by height and hash.
    pub max_input_block: Option<(u32, BlockHash)>,
}

/// One transaction of the mempool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MempoolEntry {
    /// The transaction, decoded, shared with every block template that holds it.
    pub transaction: Arc<Transaction>,
    /// Its bytes with witness, as received: relayed and served as they are, shared the same way.
    pub raw_bytes: Arc<Vec<u8>>,
    pub txid: Txid,
    pub wtxid: Wtxid,
    /// Inputs minus outputs, in satoshis.
    pub fee_sats: i64,
    /// Its weight (BIP141).
    pub weight_units: u64,
    /// Its virtual size, signature operations counted.
    pub vsize_vbytes: u64,
    /// Its signature-operation cost.
    pub sigop_cost: u64,
    /// When it entered, in seconds since the Unix epoch: the clock of its expiry.
    pub entry_time_seconds: i64,
    /// The tip's height when it entered.
    pub entry_height: u32,
    /// The mempool's sequence number when it entered: a peer may fetch it only once an announcement
    /// sent after that number.
    pub entry_sequence: u64,
    /// Whether it spends a coinbase output, checked again after a reorganisation.
    pub spends_coinbase: bool,
    /// Its relative lock points.
    pub lock_points: LockPoints,
    /// The memory the node counts for its transaction.
    pub inner_usage_bytes: u64,
    /// The same as block templates read it, made once, when the transaction enters the mempool: a full block takes
    /// thousands of them while its miners wait.
    pub for_templates: Option<Arc<TemplateEntry>>,
}

impl MempoolEntry {
    /// Its fee rate, signature operations counted.
    #[must_use]
    pub fn fee_rate(&self) -> super::fee_rate::FeeRate {
        let size_vbytes = i64::try_from(self.vsize_vbytes).unwrap_or(i64::MAX);
        super::fee_rate::FeeRate::from_fee_and_size(self.fee_sats, size_vbytes)
    }

    /// Whether it signals BIP125 replaceability itself: an input's sequence below `0xfffffffe`.
    #[must_use]
    pub fn signals_replaceability(&self) -> bool {
        signals_replaceability(&self.transaction)
    }
}

/// The highest sequence that still signals BIP125 replaceability.
pub const MAX_BIP125_REPLACEABLE_SEQUENCE: u32 = 0xffff_fffd;

/// Whether `transaction` signals BIP125 replaceability.
#[must_use]
pub fn signals_replaceability(transaction: &Transaction) -> bool {
    transaction
        .inputs
        .iter()
        .any(|input| input.sequence <= MAX_BIP125_REPLACEABLE_SEQUENCE)
}
