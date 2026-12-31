//! A wallet transaction and its state.

use std::collections::BTreeMap;

use bitcoin2050_primitives::{BlockHash, Hash256, Transaction, Txid, Wtxid};

use crate::wallet::storage::records::StoredTransaction;

/// The serialized block hash of an abandoned transaction (`uint256::ONE`).
const ABANDONED_BLOCK_HASH: [u8; 32] = {
    let mut bytes = [0_u8; 32];
    bytes[0] = 1;
    bytes
};

/// Where a wallet transaction stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionState {
    /// In a block of the active chain.
    Confirmed {
        /// The block.
        block_hash: BlockHash,
        /// Its height; -1 until looked up after loading.
        block_height: i32,
        /// The transaction's position in the block.
        position_in_block: i32,
    },
    /// In the node's mempool.
    InMempool,
    /// Conflicting with a transaction of a block of the active chain.
    BlockConflicted {
        /// The conflicting block.
        block_hash: BlockHash,
        /// Its height.
        block_height: i32,
    },
    /// Neither in a block nor in the mempool, abandoned or not.
    Inactive {
        /// Whether the user abandoned it (`abandontransaction`).
        is_abandoned: bool,
    },
}

impl TransactionState {
    pub(super) fn serialized_block_hash(&self) -> [u8; 32] {
        match self {
            TransactionState::Confirmed { block_hash, .. }
            | TransactionState::BlockConflicted { block_hash, .. } => {
                *block_hash.as_hash().as_bytes()
            }
            TransactionState::InMempool
            | TransactionState::Inactive {
                is_abandoned: false,
            } => [0; 32],
            TransactionState::Inactive { is_abandoned: true } => ABANDONED_BLOCK_HASH,
        }
    }

    pub(super) fn serialized_index(&self) -> i32 {
        match self {
            TransactionState::Confirmed {
                position_in_block, ..
            } => *position_in_block,
            TransactionState::InMempool
            | TransactionState::Inactive {
                is_abandoned: false,
            } => 0,
            TransactionState::Inactive { is_abandoned: true }
            | TransactionState::BlockConflicted { .. } => -1,
        }
    }

    /// An unrecognized pair is kept as inactive.
    fn from_serialized(block_hash: [u8; 32], index: i32) -> TransactionState {
        if block_hash == [0; 32] {
            return TransactionState::Inactive {
                is_abandoned: false,
            };
        }
        if block_hash == ABANDONED_BLOCK_HASH && index == -1 {
            return TransactionState::Inactive { is_abandoned: true };
        }
        let block_hash = BlockHash::from_hash(Hash256::from_bytes(block_hash));
        if index >= 0 {
            return TransactionState::Confirmed {
                block_hash,
                block_height: -1,
                position_in_block: index,
            };
        }
        if index == -1 {
            return TransactionState::BlockConflicted {
                block_hash,
                block_height: -1,
            };
        }
        TransactionState::Inactive {
            is_abandoned: false,
        }
    }

    /// The block that gives it this state, when one does.
    #[must_use]
    pub const fn block_hash(&self) -> Option<BlockHash> {
        match self {
            TransactionState::Confirmed { block_hash, .. }
            | TransactionState::BlockConflicted { block_hash, .. } => Some(*block_hash),
            TransactionState::InMempool | TransactionState::Inactive { .. } => None,
        }
    }

    /// Whether confirmed.
    #[must_use]
    pub const fn is_confirmed(&self) -> bool {
        matches!(self, TransactionState::Confirmed { .. })
    }

    /// Whether abandoned.
    #[must_use]
    pub const fn is_abandoned(&self) -> bool {
        matches!(self, TransactionState::Inactive { is_abandoned: true })
    }

    /// Whether the coins of its inputs are spent by it, or may still be: neither once it is abandoned, nor once a block spends one of them otherwise.
    pub(super) const fn spends_its_coins(&self) -> bool {
        match self {
            TransactionState::Confirmed { .. }
            | TransactionState::InMempool
            | TransactionState::Inactive {
                is_abandoned: false,
            } => true,
            TransactionState::Inactive { is_abandoned: true }
            | TransactionState::BlockConflicted { .. } => false,
        }
    }
}

/// A transaction the wallet keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletTransaction {
    /// The transaction, with its witness.
    pub transaction: Transaction,
    pub txid: Txid,
    pub wtxid: Wtxid,
    /// The same payment under other witnesses.
    pub other_forms: BTreeMap<Wtxid, Transaction>,
    /// Where it stands.
    pub state: TransactionState,
    /// When the wallet first saw it, in seconds since 1970.
    pub time_received: u32,
    /// Its "smart" time.
    pub time_smart: u32,
    /// Its order among the wallet's transactions, -1 when unset.
    pub order_position: i64,
    /// `comment` given to `sendtoaddress`.
    pub comment: Option<String>,
    /// `comment_to` given to `sendtoaddress`.
    pub comment_to: Option<String>,
    /// `from` string, kept as read.
    pub from: Option<String>,
    /// `message` string, kept as read.
    pub message: Option<String>,
    /// The transaction it replaced by fee bumping.
    pub replaces_txid: Option<Txid>,
    /// The transaction that replaced it by fee bumping.
    pub replaced_by_txid: Option<Txid>,
    /// Messages and payment requests, kept as read.
    pub messages: Vec<(String, String)>,
}

impl WalletTransaction {
    /// A transaction first seen now, in `state`.
    #[must_use]
    pub fn new(
        transaction: Transaction,
        state: TransactionState,
        time_received: u32,
    ) -> WalletTransaction {
        let txid = transaction.txid();
        let wtxid = transaction.wtxid();
        WalletTransaction {
            transaction,
            txid,
            wtxid,
            other_forms: BTreeMap::new(),
            state,
            time_received,
            time_smart: time_received,
            order_position: -1,
            comment: None,
            comment_to: None,
            from: None,
            message: None,
            replaces_txid: None,
            replaced_by_txid: None,
            messages: Vec::new(),
        }
    }

    /// Whether it is a coinbase.
    #[must_use]
    pub fn is_coinbase(&self) -> bool {
        self.transaction.is_coinbase()
    }

    /// The `tx` record of it.
    #[must_use]
    pub fn to_stored(&self) -> StoredTransaction {
        let mut string_values = vec![("fromaccount".to_owned(), String::new())];
        let optional_values = [
            ("from", self.from.clone()),
            ("message", self.message.clone()),
            ("comment", self.comment.clone()),
            ("to", self.comment_to.clone()),
            (
                "replaces_txid",
                self.replaces_txid
                    .map(|txid| txid.as_hash().to_display_hex()),
            ),
            (
                "replaced_by_txid",
                self.replaced_by_txid
                    .map(|txid| txid.as_hash().to_display_hex()),
            ),
        ];
        for (name, value) in optional_values {
            if let Some(value) = value {
                string_values.push((name.to_owned(), value));
            }
        }
        if self.order_position != -1 {
            string_values.push(("n".to_owned(), self.order_position.to_string()));
        }
        if self.time_smart != 0 {
            string_values.push(("timesmart".to_owned(), self.time_smart.to_string()));
        }
        StoredTransaction {
            transaction: self.transaction.clone(),
            block_hash: self.state.serialized_block_hash(),
            index_in_block: self.state.serialized_index(),
            string_values,
            messages: self.messages.clone(),
            time_received: self.time_received,
        }
    }

    /// The transaction of a `tx` record: heights unknown (-1) until the wallet looks them up in the
    /// chain.
    #[must_use]
    pub fn from_stored(stored: StoredTransaction) -> WalletTransaction {
        let state = TransactionState::from_serialized(stored.block_hash, stored.index_in_block);
        let mut wallet_transaction =
            WalletTransaction::new(stored.transaction, state, stored.time_received);
        wallet_transaction.time_smart = 0;
        wallet_transaction.messages = stored.messages;
        for (name, value) in stored.string_values {
            wallet_transaction.read_string_value(&name, value);
        }
        wallet_transaction
    }

    fn read_string_value(&mut self, name: &str, value: String) {
        match name {
            "n" => self.order_position = value.parse::<i64>().unwrap_or(-1),
            "timesmart" => self.time_smart = value.parse::<u32>().unwrap_or(0),
            "from" => self.from = Some(value),
            "message" => self.message = Some(value),
            "comment" => self.comment = Some(value),
            "to" => self.comment_to = Some(value),
            "replaces_txid" => self.replaces_txid = parse_txid(&value),
            "replaced_by_txid" => self.replaced_by_txid = parse_txid(&value),
            // `fromaccount` and `spent` are dropped; any other key is kept.
            _ => {}
        }
    }
}

/// A txid from its display hex.
#[must_use]
pub fn parse_txid(text: &str) -> Option<Txid> {
    let bytes = crate::rpc::json::decode_hex(text)?;
    let mut array: [u8; 32] = bytes.try_into().ok()?;
    array.reverse();
    Some(Txid::from_hash(Hash256::from_bytes(array)))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        OutPoint, SerializedAmount, TransactionInput, TransactionOutput, Witness,
    };

    use super::*;

    fn sample() -> Transaction {
        Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint {
                    txid: Txid::from_hash(Hash256::from_bytes([3; 32])),
                    output_index: 1,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Witness::default(),
            }],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(5000),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        }
    }

    #[test]
    fn passing_a_confirmed_transaction_round_trips_through_its_record() {
        let mut wallet_transaction = WalletTransaction::new(
            sample(),
            TransactionState::Confirmed {
                block_hash: BlockHash::from_hash(Hash256::from_bytes([9; 32])),
                block_height: 5,
                position_in_block: 2,
            },
            1_797_000_000,
        );
        wallet_transaction.order_position = 4;
        wallet_transaction.comment = Some("rent".to_owned());
        let read_back = WalletTransaction::from_stored(wallet_transaction.to_stored());
        assert_eq!(read_back.order_position, 4);
        assert_eq!(read_back.comment.as_deref(), Some("rent"));
        assert_eq!(
            read_back.state,
            TransactionState::Confirmed {
                block_hash: BlockHash::from_hash(Hash256::from_bytes([9; 32])),
                block_height: -1,
                position_in_block: 2,
            }
        );
    }

    #[test]
    fn breaking_an_unrecognized_state_reads_as_inactive() {
        assert_eq!(
            TransactionState::from_serialized([5; 32], -7),
            TransactionState::Inactive {
                is_abandoned: false
            }
        );
    }

    #[test]
    fn neutral_a_mempool_transaction_is_stored_as_unconfirmed() {
        let in_mempool = TransactionState::InMempool;
        assert_eq!(in_mempool.serialized_block_hash(), [0; 32]);
        assert_eq!(in_mempool.serialized_index(), 0);
    }

    #[test]
    fn inverse_an_abandoned_transaction_reads_back_abandoned() {
        let abandoned = TransactionState::Inactive { is_abandoned: true };
        let read_back = TransactionState::from_serialized(
            abandoned.serialized_block_hash(),
            abandoned.serialized_index(),
        );
        assert!(read_back.is_abandoned());
    }

    #[test]
    fn derived_the_replacement_link_is_written_in_display_order() {
        let mut wallet_transaction =
            WalletTransaction::new(sample(), TransactionState::InMempool, 1);
        let replacement = Txid::from_hash(Hash256::from_bytes([0xab; 32]));
        wallet_transaction.replaced_by_txid = Some(replacement);
        let stored = wallet_transaction.to_stored();
        let value = stored
            .string_values
            .iter()
            .find(|(name, _)| name == "replaced_by_txid")
            .map(|(_, value)| value.clone());
        assert_eq!(value, Some(replacement.as_hash().to_display_hex()));
        assert_eq!(parse_txid(&value.unwrap()), Some(replacement));
    }
}
