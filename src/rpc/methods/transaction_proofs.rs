//! `gettxoutproof` and `verifytxoutproof`: the proof that some transactions are in a block.

use bitcoin2050_primitives::{Block, BlockHash, Hash256, OutPoint, Txid};
use serde_json::Value;

use super::blockchain::read_block_bytes;
use super::mempool::display_txid;
use super::{chain_entry_of, warmup_of};
use crate::partial_merkle_tree::TransactionsProof;
use crate::rpc::answers::{hex, list, text};
use crate::rpc::json::{Json, hex_string};
use crate::rpc::methods::rawtransaction::find_in_index;
use crate::rpc::params::{ParamSpec, ParamType, parse_hash, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::seen_items::SeenItems;
use crate::services::chain_view::{ChainEntry, ChainPlace};
use crate::services::requests::{CoinLookup, LocalRequest};

/// The outputs of a transaction looked for at once, and the most a transaction of a block can have.
const OUTPUTS_PER_REQUEST: u32 = 256;
const MOST_OUTPUTS: u32 = 1_000_000 / 9;

const GETTXOUTPROOF_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "txids",
        ParamType::List(shared_params::HEXES),
        "The transactions, all of one block.",
    ),
    ParamSpec::optional(
        "blockhash",
        ParamType::Hex,
        "The block that has them, when it is known.",
    ),
];
const VERIFYTXOUTPROOF_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "proof",
    ParamType::Hex,
    "What gettxoutproof gave.",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "gettxoutproof",
        category: Category::Blockchain,
        params: &GETTXOUTPROOF_PARAMS,
        answers: &[text("", "The proof, in hexadecimal.")],
        summary: "Proves that a block holds some transactions, for who only has its header.",
        handler: gettxoutproof,
    },
    MethodSpec {
        name: "verifytxoutproof",
        category: Category::Blockchain,
        params: &VERIFYTXOUTPROOF_PARAMS,
        answers: &[list("", &[hex("", "")], "")],
        summary: "Verifies that a proof points to a transaction in a block, returning the transaction it commits to and throwing an RPC error if the block is not in our best chain.",
        handler: verifytxoutproof,
    },
];

fn gettxoutproof(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let proved = named_txids(scope)?;
    let entry = match scope.params.get(1) {
        Some(_) => chain_entry_of(scope, 1, "blockhash")?,
        None => block_holding(scope, &proved)?,
    };
    let block_bytes = read_block_bytes(scope, &entry)?;
    let block = Block::decode_exact(&block_bytes).map_err(|_damaged| {
        RpcError::new(RpcErrorCode::InternalError, "Can't read block from disk")
    })?;
    let txids: Vec<Txid> = block
        .transactions
        .iter()
        .map(bitcoin2050_primitives::Transaction::txid)
        .collect();
    if !proved.iter().all(|txid| txids.contains(txid)) {
        return Err(RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            "Not all transactions found in specified or retrieved block",
        ));
    }
    let proof = TransactionsProof::new(block.header, &txids, &proved);
    Ok(Json::String(hex_string(&proof.encode())))
}

fn named_txids(scope: &CallScope<'_>) -> Result<Vec<Txid>, RpcError> {
    let Some(Value::Array(named)) = scope.params.get(0) else {
        return Err(type_error(&Value::Null, "array"));
    };
    distinct_txids(named)
}

/// The txids that `named` writes, each once.
fn distinct_txids(named: &[Value]) -> Result<Vec<Txid>, RpcError> {
    let invalid = |message: &str| RpcError::new(RpcErrorCode::InvalidParameter, message);
    if named.is_empty() {
        return Err(invalid("Parameter 'txids' cannot be empty"));
    }
    let mut txids = Vec::with_capacity(named.len());
    let mut names_seen = SeenItems::new();
    for value in named {
        let Value::String(text) = value else {
            return Err(type_error(value, "string"));
        };
        let txid = Txid::from_hash(Hash256::from_bytes(parse_hash(text, "txid")?));
        if !names_seen.is_first(txid) {
            return Err(invalid(&format!(
                "Invalid parameter, duplicated txid: {text}"
            )));
        }
        txids.push(txid);
    }
    Ok(txids)
}

/// The block that holds one of `txids`: found by a coin it made that is still unspent, or by the
/// index of the transactions.
fn block_holding(scope: &CallScope<'_>, txids: &[Txid]) -> Result<ChainEntry, RpcError> {
    let mut in_order = txids.to_vec();
    in_order.sort_unstable_by(|left, right| {
        let (left, right) = (left.as_hash().as_bytes(), right.as_hash().as_bytes());
        left.cmp(right)
    });
    for txid in &in_order {
        let height = height_of_an_unspent_output(scope, txid)?;
        if let Some(entry) = height.and_then(|height| scope.context.chain.active_at(height)) {
            return Ok(entry);
        }
    }
    let indexed = match in_order.first() {
        Some(first) => find_in_index(scope, first)?,
        None => None,
    };
    indexed.map(|found| found.entry).ok_or_else(|| {
        RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            "Transaction not yet in block",
        )
    })
}

fn height_of_an_unspent_output(
    scope: &CallScope<'_>,
    txid: &Txid,
) -> Result<Option<u32>, RpcError> {
    let mut first_index = 0;
    while first_index < MOST_OUTPUTS {
        let end_index = first_index.saturating_add(OUTPUTS_PER_REQUEST);
        let outpoints = (first_index..end_index)
            .map(|output_index| OutPoint {
                txid: *txid,
                output_index,
            })
            .collect();
        let coins = scope
            .context
            .requests
            .ask(|reply| LocalRequest::CoinLookup(CoinLookup::Several { outpoints, reply }))
            .map_err(warmup_of)?;
        if let Some(coin) = coins.into_iter().flatten().next() {
            return Ok(Some(coin.height));
        }
        first_index = end_index;
    }
    Ok(None)
}

fn verifytxoutproof(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let proof_bytes = scope.params.hex(0, "proof")?;
    let proof = TransactionsProof::decode(&proof_bytes)
        .map_err(|error| RpcError::new(RpcErrorCode::MiscError, &error.to_string()))?;
    let nothing_proved = Ok(Json::Array(Vec::new()));
    let Ok(shown) = proof.proved_transactions() else {
        return nothing_proved;
    };
    if shown.merkle_root != *proof.header.merkle_root.as_hash() {
        return nothing_proved;
    }
    let block_hash: BlockHash = proof.header.block_hash();
    let entry = scope
        .context
        .chain
        .entry_of(&block_hash)
        .filter(|entry| entry.place == ChainPlace::Active && entry.transaction_count > 0)
        .ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                "Block not found in chain",
            )
        })?;
    if entry.transaction_count != proof.transaction_count {
        return nothing_proved;
    }
    Ok(Json::Array(shown.txids.iter().map(display_txid).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seen_items::check_each_is_looked_up;

    /// Every transaction of a full block may be named.
    #[test]
    fn derived_the_txids_named_are_not_compared_with_one_another() {
        const TXID_COUNT: usize = 500;
        let named: Vec<Value> = (0..TXID_COUNT)
            .map(|number| Value::String(format!("{number:064x}")))
            .collect();

        check_each_is_looked_up(TXID_COUNT, || {
            assert_eq!(distinct_txids(&named).unwrap().len(), TXID_COUNT);
        });
    }

    #[test]
    fn breaking_a_txid_named_twice_is_refused() {
        let named = ["aa", "bb", "aa"].map(|end| Value::String(format!("{end:0>64}")));

        let refused = distinct_txids(&named).unwrap_err();

        assert_eq!(refused.code, RpcErrorCode::InvalidParameter);
        let expected = format!("Invalid parameter, duplicated txid: {:0>64}", "aa");
        assert_eq!(refused.message, expected);
    }
}
