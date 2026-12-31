//! The `rawtransactions` methods: transactions decoded, found in the mempool or in a named block,
//! and handed to the node's mempool.

use std::time::Duration;

use bitcoin2050_primitives::{Block, Hash256, Transaction, TransactionEncoding, Txid};
use serde_json::Value;

use super::address_lookups::{coins_of_parents, find_by_address_index, has_every_block};
use super::private_payments::{carry_in_private, private_broadcast_of};
use super::submit_package::accepted_fees_json;
use super::{
    bring_block_back, chain_entry_of, no_mempool, require_tip, tell_the_wallets_of_a_payment,
};
use crate::hex_transaction::{TriedWritings, decode_hex_transaction};
use crate::mempool::accept::Rejection;
use crate::mempool::package::{
    MAX_PACKAGE_COUNT, PackageErrorClass, PackageTransaction, PackageTransactionResult,
};
use crate::mempool::reject::RejectClass;
use crate::mempool::service::{Announcement, BroadcastOutcome, ServiceError, TestAcceptOutcome};
use crate::rpc::amount::amount_from_value;
use crate::rpc::answers::{Answer, amount, boolean, hex, list, number, object, text};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{BooleanVerbosity, ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::{
    FEE_AND_BYTES, HEAD_OF_A_TRANSACTION, INPUTS, INPUTS_WITH_COINS, OUTPUTS,
    PLACE_OF_A_TRANSACTION, TRANSACTION,
};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::{
    TransactionDetail, push_transaction_hex, transaction_json, transaction_weight,
};
use crate::script_forms::{has_valid_operations, is_unspendable};
use crate::services::chain_view::{ChainEntry, ChainPlace};
use crate::transaction_in_block::{CoinsTaken, find_transaction_in_block};
use crate::transaction_index::{IndexedTransaction, TransactionIndex};

/// 0.10 BTC per 1,000 virtual bytes.
const DEFAULT_MAX_FEE_RATE_SATS_PER_KILO_VBYTE: i64 = 10_000_000;
/// The ceiling: one bitcoin per 1,000 virtual bytes, refused.
const MAX_ACCEPTED_FEE_RATE_SATS_PER_KILO_VBYTE: i64 = 100_000_000;
/// How long a call waits for the node's loop to judge a transaction.
pub(super) const MEMPOOL_ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

const GETRAWTRANSACTION_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("txid", ParamType::Hex, "The transaction id"),
    ParamSpec::optional(
        "verbosity|verbose",
        ParamType::Unchecked,
        "0 for the bytes in hexadecimal, 1 for the members, 2 to have the fee and the outputs spent too",
    )
    .or_value("0"),
    ParamSpec::optional(
        "blockhash",
        ParamType::Hex,
        "The block that has the transaction, when it is known.",
    ),
];
const DECODERAWTRANSACTION_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "hexstring",
        ParamType::Hex,
        "The transaction, in hexadecimal.",
    ),
    ParamSpec::optional(
        "iswitness",
        ParamType::Bool,
        "Whether the bytes are read with their witnesses, or without.",
    )
    .or_else_told("found by reading it both ways"),
];
const SENDRAWTRANSACTION_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "hexstring",
        ParamType::Hex,
        "The transaction, in hexadecimal.",
    ),
    ParamSpec::optional(
        "maxfeerate",
        ParamType::Amount,
        "Reject transactions whose fee rate is higher than the specified value, in BTC/kvB.",
    )
    .or_value("\"0.10\""),
    ParamSpec::optional(
        "maxburnamount",
        ParamType::Amount,
        "Reject transactions with provably unspendable outputs above this value, in BTC.",
    )
    .or_value("\"0.00\""),
];
const TESTMEMPOOLACCEPT_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "rawtxs",
        ParamType::List(shared_params::HEXES),
        "The transactions, in hexadecimal.",
    ),
    ParamSpec::optional(
        "maxfeerate",
        ParamType::Amount,
        "Reject transactions whose fee rate is higher than the specified value, in BTC/kvB.",
    )
    .or_value("\"0.10\""),
];

const GETRAWTRANSACTION_ANSWERS: &[Answer] = &[
    text("", "The transaction, in hexadecimal.").when("verbosity is 0"),
    object(
        "",
        &[
            &PLACE_OF_A_TRANSACTION,
            &HEAD_OF_A_TRANSACTION,
            &INPUTS,
            &OUTPUTS,
        ],
        "",
    )
    .when("verbosity is 1"),
    object(
        "",
        &[
            &PLACE_OF_A_TRANSACTION,
            &HEAD_OF_A_TRANSACTION,
            &INPUTS_WITH_COINS,
            &OUTPUTS,
            &FEE_AND_BYTES,
        ],
        "",
    )
    .when("verbosity is 2"),
];

const TESTMEMPOOLACCEPT_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            hex("txid", "The identifier of the transaction."),
            hex("wtxid", "The identifier with the witnesses."),
            text(
                "package-error",
                "What is wrong with the payments taken together.",
            )
            .if_any(),
            boolean("allowed", "Whether the mempool would take it.").if_any(),
            number(
                "vsize_adjusted",
                "The size that its fee rate is counted on.",
            )
            .if_any(),
            number("vsize", "(DEPRECATED) The same as vsize_adjusted.").if_any(),
            number("vsize_bip141", "Its size in virtual bytes (BIP141).").if_any(),
            object(
                "fees",
                &[&[
                    amount("base", "The fee, in BTC."),
                    amount(
                        "effective-feerate",
                        "The fee rate it was judged by, in BTC/kvB.",
                    ),
                    list(
                        "effective-includes",
                        &[hex("", "")],
                        "Those that it counts, by wtxid.",
                    ),
                ]],
                "Its fees.",
            )
            .if_any(),
            text("reject-reason", "Why it is not taken.").if_any(),
            text("reject-details", "More of the reason, when there is.").if_any(),
        ]],
        "",
    )],
    "",
)];

/// The methods of this category.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getrawtransaction",
        category: Category::RawTransactions,
        params: &GETRAWTRANSACTION_PARAMS,
        answers: GETRAWTRANSACTION_ANSWERS,
        summary: "Returns the raw transaction data, from the mempool or the block named.",
        handler: getrawtransaction,
    },
    MethodSpec {
        name: "decoderawtransaction",
        category: Category::RawTransactions,
        params: &DECODERAWTRANSACTION_PARAMS,
        answers: &[object("", TRANSACTION, "")],
        summary: "Reads a transaction.",
        handler: decoderawtransaction,
    },
    MethodSpec {
        name: "sendrawtransaction",
        category: Category::RawTransactions,
        params: &SENDRAWTRANSACTION_PARAMS,
        answers: &[hex("", "The identifier of the transaction.")],
        summary: "Submit a raw transaction to the local node and network.",
        handler: sendrawtransaction,
    },
    MethodSpec {
        name: "testmempoolaccept",
        category: Category::RawTransactions,
        params: &TESTMEMPOOLACCEPT_PARAMS,
        answers: TESTMEMPOOLACCEPT_ANSWERS,
        summary: "Returns result of mempool acceptance tests indicating if raw transactions would be accepted by mempool.",
        handler: testmempoolaccept,
    },
];

fn decoderawtransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let text = scope.params.string(0)?;
    let tried = if scope.params.get(1).is_none() {
        TriedWritings::Both
    } else if scope.params.bool_or(1, true)? {
        TriedWritings::WithWitness
    } else {
        TriedWritings::WithoutWitness
    };
    let (transaction, _bytes) = decode_hex_transaction(text, tried)
        .ok_or_else(|| RpcError::new(RpcErrorCode::DeserializationError, "TX decode failed"))?;
    let json = transaction_json(
        &transaction,
        None,
        TransactionDetail::Details,
        scope.context.chain_name(),
    );
    Ok(Json::Object(json))
}

/// Where `getrawtransaction` found the transaction.
enum FoundTransaction {
    Mempool {
        transaction: Transaction,
        vsize_vbytes: u64,
    },
    Block {
        transaction: Transaction,
        entry: ChainEntry,
        coins_taken: CoinsTaken,
    },
}

fn getrawtransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let txid = Txid::from_hash(Hash256::from_bytes(scope.params.hash(0, "parameter 1")?));
    let genesis_merkle_root = scope
        .context
        .chain_name()
        .p2p_network()
        .genesis_header()
        .merkle_root;
    if txid.as_hash() == genesis_merkle_root.as_hash() {
        return Err(RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved",
        ));
    }
    let verbosity = scope.params.verbosity(1, 0, BooleanVerbosity::Allowed)?;
    let named_block = match scope.params.get(2) {
        None => None,
        Some(_) => Some(named_block_of(scope)?),
    };
    let found = find_transaction(scope, &txid, named_block.as_ref())?;
    let transaction = match &found {
        FoundTransaction::Mempool { transaction, .. }
        | FoundTransaction::Block { transaction, .. } => transaction,
    };
    if verbosity <= 0 {
        return Ok(Json::String(hex_string(
            &transaction.encode(TransactionEncoding::WithWitness),
        )));
    }
    Ok(Json::Object(verbose_transaction(
        scope,
        &found,
        named_block.is_some(),
        verbosity,
    )))
}

fn named_block_of(scope: &CallScope<'_>) -> Result<ChainEntry, RpcError> {
    chain_entry_of(scope, 2, "parameter 3").map_err(|refusal| {
        // A hash that does not read keeps its own error.
        if refusal.code == RpcErrorCode::InvalidParameter {
            return refusal;
        }
        RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block hash not found")
    })
}

/// In the named block; or else in the mempool, then in the transaction index when kept, whose
/// readiness the node checks first.
fn find_transaction(
    scope: &CallScope<'_>,
    txid: &Txid,
    named_block: Option<&ChainEntry>,
) -> Result<FoundTransaction, RpcError> {
    if let Some(entry) = named_block {
        return find_in_named_block(scope, txid, entry);
    }
    let readiness = index_readiness(scope);
    if let Some(found) = find_in_mempool(scope, txid) {
        return Ok(found);
    }
    let Some(readiness) = readiness else {
        return Err(not_found(
            "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries",
        ));
    };
    if let Some(indexed) = find_in_index(scope, txid)? {
        return Ok(FoundTransaction::Block {
            transaction: indexed.transaction,
            entry: indexed.entry,
            coins_taken: indexed.coins_taken,
        });
    }
    let readiness = readiness_after_a_vain_search(scope, readiness);
    if let Some(left_behind) = find_off_the_chain(scope, txid)? {
        return Ok(left_behind);
    }
    match readiness {
        IndexReadiness::Synced => Err(not_found("No such mempool or blockchain transaction")),
        IndexReadiness::StillIndexing => Err(not_found(
            "No such mempool transaction. Blockchain transactions are still in the process of being indexed",
        )),
    }
}

/// The transaction in a block that left the chain, said with no confirmation.
fn find_off_the_chain(
    scope: &CallScope<'_>,
    txid: &Txid,
) -> Result<Option<FoundTransaction>, RpcError> {
    let Some(index) = scope.context.transaction_index.as_deref() else {
        return Ok(None);
    };
    let found = index
        .find_off_the_chain(txid, &scope.context.chain)
        .map_err(|error| RpcError::new(RpcErrorCode::DatabaseError, &error.to_string()))?;
    Ok(found.map(|indexed| FoundTransaction::Block {
        transaction: indexed.transaction,
        entry: indexed.entry,
        coins_taken: indexed.coins_taken,
    }))
}

/// `readiness`, read before the search, unless the transaction index fell back since: a run that it forgot during the
/// search hides transactions that exist.
fn readiness_after_a_vain_search(
    scope: &CallScope<'_>,
    readiness: IndexReadiness,
) -> IndexReadiness {
    let Some(index) = scope.context.transaction_index.as_deref() else {
        return readiness;
    };
    if index.summary().is_synced {
        readiness
    } else {
        IndexReadiness::StillIndexing
    }
}

/// The transaction of `txid` that the index of transactions or the mempool holds.
pub(super) fn indexed_or_waiting(scope: &CallScope<'_>, txid: &Txid) -> Option<Transaction> {
    if let Some(index) = scope.context.transaction_index.as_deref() {
        index_readiness(scope);
        // The caller fills in what it finds and leaves the rest as it was: an index that cannot answer fills in nothing,
        // and says why in the log.
        let indexed = find_in_transaction_index(scope, index, txid).unwrap_or_else(|refusal| {
            crate::log_error!("{}", refusal.message);
            None
        });
        if let Some(indexed) = indexed {
            return Some(indexed.transaction);
        }
    }
    match find_in_mempool(scope, txid)? {
        FoundTransaction::Mempool { transaction, .. }
        | FoundTransaction::Block { transaction, .. } => Some(transaction),
    }
}

/// The refusal of a transaction not found, with its advice on wallet transactions.
fn not_found(reason: &str) -> RpcError {
    RpcError::new(
        RpcErrorCode::InvalidAddressOrKey,
        &format!("{reason}. Use gettransaction for wallet transactions."),
    )
}

/// Whether the transaction index reached the tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexReadiness {
    /// It holds every block of the active chain.
    Synced,
    /// It is still catching up.
    StillIndexing,
}

/// How far the index that finds the transactions is: that of the transactions, or else that of the
/// addresses; `None` without either.
fn index_readiness(scope: &CallScope<'_>) -> Option<IndexReadiness> {
    let is_synced = match scope.context.transaction_index.as_deref() {
        Some(index) => {
            let tip = scope.context.chain.tip();
            tip.is_some_and(|tip| index.wait_until_synced_to(&tip))
        }
        None => has_every_block(scope.context)?,
    };
    if is_synced {
        Some(IndexReadiness::Synced)
    } else {
        Some(IndexReadiness::StillIndexing)
    }
}

/// The transaction in the block of `entry`.
fn find_in_named_block(
    scope: &CallScope<'_>,
    txid: &Txid,
    entry: &ChainEntry,
) -> Result<FoundTransaction, RpcError> {
    bring_block_back(scope.context, entry)?;
    let bytes = scope
        .context
        .chain
        .read_block(entry)
        .map_err(|_not_held| RpcError::new(RpcErrorCode::MiscError, "Block not available"))?;
    let found = find_transaction_in_block(&bytes, |_, view| view.txid() == *txid);
    match found {
        Some(found) => Ok(FoundTransaction::Block {
            transaction: found.transaction,
            entry: *entry,
            coins_taken: found.coins_taken,
        }),
        // A block that does not read says nothing of what it holds.
        None if Block::decode_exact(&bytes).is_err() => Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Block not available",
        )),
        None => Err(not_found("No such transaction found in the provided block")),
    }
}

fn find_in_mempool(scope: &CallScope<'_>, txid: &Txid) -> Option<FoundTransaction> {
    let client = scope.context.mempool.as_ref()?;
    let mempool = client.shared().read();
    let entry = mempool.entry(txid)?;
    Some(FoundTransaction::Mempool {
        transaction: Transaction::clone(&entry.transaction),
        vsize_vbytes: entry.vsize_vbytes,
    })
}

/// The transaction in the index, when the node keeps one. Without it, the address index says in which block
/// it is.
///
/// # Errors
///
/// [`RpcError`]: the block found by the address index cannot be had.
pub(super) fn find_in_index(
    scope: &CallScope<'_>,
    txid: &Txid,
) -> Result<Option<IndexedTransaction>, RpcError> {
    let Some(index) = scope.context.transaction_index.as_deref() else {
        return find_by_address_index(scope.context, txid);
    };
    find_in_transaction_index(scope, index, txid)
}

/// The transaction in `index`.
///
/// # Errors
///
/// [`RpcError`]: the index cannot be read, or the disk changed it. This is never said as a transaction that does not
/// exist.
fn find_in_transaction_index(
    scope: &CallScope<'_>,
    index: &TransactionIndex,
    txid: &Txid,
) -> Result<Option<IndexedTransaction>, RpcError> {
    index
        .find(txid, &scope.context.chain)
        .map_err(|error| RpcError::new(RpcErrorCode::DatabaseError, &error.to_string()))
}

/// `getrawtransaction` with verbosity 1 or 2.
fn verbose_transaction(
    scope: &CallScope<'_>,
    found: &FoundTransaction,
    is_block_named: bool,
    verbosity: i64,
) -> JsonObject {
    let chain = scope.context.chain_name();
    match found {
        FoundTransaction::Mempool {
            transaction,
            vsize_vbytes,
        } => {
            let mut object = JsonObject::new();
            object.push("vsize_adjusted", Json::unsigned(*vsize_vbytes));
            object.push_all(transaction_json(
                transaction,
                None,
                TransactionDetail::Details,
                chain,
            ));
            push_transaction_hex(&mut object, transaction);
            object
        }
        FoundTransaction::Block {
            transaction,
            entry,
            coins_taken,
        } => {
            let mut object = JsonObject::new();
            if is_block_named {
                object.push(
                    "in_active_chain",
                    Json::Bool(entry.place == ChainPlace::Active),
                );
            }
            let spent = if verbosity >= 2 {
                spent_coins_of(scope, entry, *coins_taken, transaction)
            } else {
                None
            };
            let detail = if spent.is_some() {
                TransactionDetail::DetailsAndPrevout
            } else {
                TransactionDetail::Details
            };
            object.push_all(transaction_json(
                transaction,
                spent.as_deref(),
                detail,
                chain,
            ));
            push_transaction_hex(&mut object, transaction);
            push_block_context(scope, &mut object, entry);
            object
        }
    }
}

/// The coins the transaction spent, from its block's undo data, or from the transactions that made them,
/// for verbosity 2.
fn spent_coins_of(
    scope: &CallScope<'_>,
    entry: &ChainEntry,
    coins_taken: CoinsTaken,
    transaction: &Transaction,
) -> Option<Vec<bitcoin2050_utxo_store::Coin>> {
    if transaction.is_coinbase() {
        return None;
    }
    let Ok(undo) = scope.context.chain.read_undo(entry) else {
        return coins_of_parents(scope.context, transaction);
    };
    coins_taken.among(&undo.spent_coins).map(<[_]>::to_vec)
}

/// `blockhash`, then `confirmations`, `time` and `blocktime` on the active chain, or no
/// confirmation off it.
fn push_block_context(scope: &CallScope<'_>, object: &mut JsonObject, entry: &ChainEntry) {
    object.push(
        "blockhash",
        Json::String(entry.block_hash.as_hash().to_display_hex()),
    );
    if entry.place != ChainPlace::Active {
        object.push("confirmations", Json::unsigned(0));
        return;
    }
    let tip_height = require_tip(scope.context).map_or(entry.height, |tip| tip.height);
    object.push(
        "confirmations",
        Json::unsigned(u64::from(tip_height.saturating_sub(entry.height)).saturating_add(1)),
    );
    object.push("time", Json::unsigned(u64::from(entry.header.time)));
    object.push("blocktime", Json::unsigned(u64::from(entry.header.time)));
}

/// An amount per 1,000 virtual bytes, below one bitcoin.
pub(super) fn fee_rate_of(value: Option<&Value>) -> Result<i64, RpcError> {
    let Some(value) = value else {
        return Ok(DEFAULT_MAX_FEE_RATE_SATS_PER_KILO_VBYTE);
    };
    let rate = amount_from_value(value)?;
    if rate >= MAX_ACCEPTED_FEE_RATE_SATS_PER_KILO_VBYTE {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Fee rates larger than or equal to 1BTC/kvB are not accepted",
        ));
    }
    Ok(rate)
}

/// The fee for `size_vbytes` at `rate`, rounded up.
fn fee_for(rate_sats_per_kilo_vbyte: i64, size_vbytes: i64) -> i64 {
    let product = i128::from(rate_sats_per_kilo_vbyte) * i128::from(size_vbytes);
    let rounded_up = (product + 999) / 1_000;
    i64::try_from(rounded_up).unwrap_or(i64::MAX)
}

/// The virtual size of a transaction alone (no signature operations).
pub(crate) fn virtual_size_of(transaction: &Transaction) -> i64 {
    let weight = transaction_weight(transaction);
    i64::try_from(weight.saturating_add(3) / 4).unwrap_or(i64::MAX)
}

/// The size that counts for the fees of `transaction`, `adjusted_vbytes`, under its two names, and the one of BIP141.
pub(super) fn push_virtual_sizes(
    object: &mut JsonObject,
    adjusted_vbytes: u64,
    transaction: &Transaction,
) {
    object.push("vsize_adjusted", Json::unsigned(adjusted_vbytes));
    object.push("vsize", Json::unsigned(adjusted_vbytes));
    object.push("vsize_bip141", Json::signed(virtual_size_of(transaction)));
}

/// Why a transaction that burns more than `max_burn_sats` in one of its outputs is not sent.
pub(super) fn burnt_output_refusal(
    transaction: &Transaction,
    max_burn_sats: i64,
) -> Option<RpcError> {
    let burns_too_much = transaction.outputs.iter().any(|output| {
        let is_burnt =
            is_unspendable(&output.script_pubkey) || !has_valid_operations(&output.script_pubkey);
        is_burnt && output.value.0 > max_burn_sats
    });
    burns_too_much.then(|| {
        RpcError::new(
            RpcErrorCode::VerifyError,
            "Unspendable output exceeds maximum configured by user (maxburnamount)",
        )
    })
}

/// One transaction of a list, from its hex.
pub(super) fn given_transaction(value: &Value) -> Result<PackageTransaction, RpcError> {
    let Value::String(text) = value else {
        return Err(type_error(value, "string"));
    };
    let (transaction, raw_bytes) = decode_hex_transaction(text, TriedWritings::WithWitness)
        .ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::DeserializationError,
                &format!("TX decode failed: {text} Make sure the tx has at least one input."),
            )
        })?;
    Ok(PackageTransaction {
        transaction,
        raw_bytes,
    })
}

fn sendrawtransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let given = payment_to_send(scope)?;
    let txid = given.transaction.txid();
    let max_fee_rate = fee_rate_of(scope.params.get(1))?;
    let max_fee_sats = fee_for(max_fee_rate, virtual_size_of(&given.transaction));
    if let Some(broadcast) = private_broadcast_of(scope.context)? {
        send(scope, given.clone(), max_fee_sats, Announcement::InPrivate)?;
        carry_in_private(broadcast, given)?;
    } else {
        send(scope, given, max_fee_sats, Announcement::ToEveryPeer)?;
        tell_the_wallets_of_a_payment(scope.context);
    }
    Ok(Json::String(txid.as_hash().to_display_hex()))
}

/// The payment of the first parameter, unless it burns more than the third one lets it.
fn payment_to_send(scope: &CallScope<'_>) -> Result<PackageTransaction, RpcError> {
    let max_burn_sats = match scope.params.get(2) {
        Some(value) => amount_from_value(value)?,
        None => 0,
    };
    let text = scope.params.string(0)?;
    let (transaction, raw_bytes) = decode_hex_transaction(text, TriedWritings::WithWitness)
        .ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::DeserializationError,
                "TX decode failed. Make sure the tx has at least one input.",
            )
        })?;
    if let Some(refusal) = burnt_output_refusal(&transaction, max_burn_sats) {
        return Err(refusal);
    }
    Ok(PackageTransaction {
        transaction,
        raw_bytes,
    })
}

/// Gives `payment` to the mempool, which judges it, then does as `announcement` says.
fn send(
    scope: &CallScope<'_>,
    payment: PackageTransaction,
    max_fee_sats: i64,
    announcement: Announcement,
) -> Result<(), RpcError> {
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let answer = client.submit(
        payment,
        Some(max_fee_sats),
        announcement,
        MEMPOOL_ANSWER_TIMEOUT,
    );
    let outcome = answer.map_err(service_error)?.map_err(|fault| {
        RpcError::new(
            RpcErrorCode::VerifyError,
            &format!("Mempool internal error: {fault}"),
        )
    })?;
    match outcome {
        BroadcastOutcome::Accepted { .. } => Ok(()),
        BroadcastOutcome::AlreadyInUtxoSet => Err(RpcError::new(
            RpcErrorCode::VerifyAlreadyInUtxoSet,
            "Transaction outputs already in utxo set",
        )),
        BroadcastOutcome::MaxFeeExceeded => Err(RpcError::new(
            RpcErrorCode::VerifyError,
            "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
        )),
        BroadcastOutcome::Rejected(rejection) => Err(broadcast_rejection(&rejection)),
    }
}

/// The refusal's text, missing inputs told apart.
fn broadcast_rejection(rejection: &Rejection) -> RpcError {
    let text = state_text(rejection);
    let code = match rejection.reason.class() {
        RejectClass::MissingInputs => RpcErrorCode::VerifyError,
        RejectClass::Consensus
        | RejectClass::InputsNotStandard
        | RejectClass::NotStandard
        | RejectClass::PrematureSpend
        | RejectClass::WitnessMutated
        | RejectClass::WitnessStripped
        | RejectClass::Conflict
        | RejectClass::MempoolPolicy
        | RejectClass::Reconsiderable => RpcErrorCode::VerifyRejected,
    };
    RpcError::new(code, &text)
}

/// The reason, then `, ` and the details when any.
pub(super) fn state_text(rejection: &Rejection) -> String {
    let reason = rejection.reason.reason();
    match rejection.reason.debug_message() {
        Some(details) if !details.is_empty() => format!("{reason}, {details}"),
        Some(_) | None => reason,
    }
}

pub(super) fn service_error(error: ServiceError) -> RpcError {
    match error {
        ServiceError::NodeStopped => {
            RpcError::new(RpcErrorCode::ClientNotConnected, "Shutting down")
        }
        ServiceError::TimedOut => RpcError::new(
            RpcErrorCode::MiscError,
            "The node did not judge the transaction in time",
        ),
    }
}

fn testmempoolaccept(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let Some(Value::Array(raw_transactions)) = scope.params.get(0) else {
        return Err(type_error(
            scope.params.get(0).unwrap_or(&Value::Null),
            "array",
        ));
    };
    if raw_transactions.is_empty() || raw_transactions.len() > MAX_PACKAGE_COUNT {
        let message = format!("Array must contain between 1 and {MAX_PACKAGE_COUNT} transactions.");
        return Err(RpcError::new(RpcErrorCode::InvalidParameter, &message));
    }
    let max_fee_rate = fee_rate_of(scope.params.get(1))?;
    let mut package = Vec::with_capacity(raw_transactions.len());
    for raw in raw_transactions {
        package.push(given_transaction(raw)?);
    }
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let outcome = client
        .test_accept(package.clone(), MEMPOOL_ANSWER_TIMEOUT)
        .map_err(service_error)?
        .map_err(|fault| {
            RpcError::new(
                RpcErrorCode::MiscError,
                &format!("Mempool internal error: {fault}"),
            )
        })?;
    Ok(Json::Array(test_results(&package, &outcome, max_fee_rate)))
}

/// One result per transaction, in order; past a fee above the maximum, only ids.
fn test_results(
    package: &[PackageTransaction],
    outcome: &TestAcceptOutcome,
    max_fee_rate: i64,
) -> Vec<Json> {
    let mut results = Vec::with_capacity(package.len());
    let mut exits_early = false;
    for member in package {
        let identifiers = member.transaction.identifiers();
        let mut object = JsonObject::new();
        object.push(
            "txid",
            Json::String(identifiers.txid.as_hash().to_display_hex()),
        );
        object.push(
            "wtxid",
            Json::String(identifiers.wtxid.as_hash().to_display_hex()),
        );
        let result = match outcome {
            TestAcceptOutcome::Single(single) => Some(single.clone().map_err(Box::new)),
            TestAcceptOutcome::Package(package_result) => {
                // The node shows a policy refusal only, with its debug message.
                if let Some(error) = &package_result.package_error
                    && error.class() == PackageErrorClass::Policy
                {
                    object.push("package-error", Json::String(error.state_text()));
                }
                package_result
                    .results
                    .get(&identifiers.wtxid)
                    .and_then(package_member_result)
            }
        };
        match result {
            Some(result) if !exits_early => {
                exits_early =
                    push_test_result(&mut object, result, &member.transaction, max_fee_rate);
            }
            Some(_) | None => {}
        }
        results.push(Json::Object(object));
    }
    results
}

type MemberResult = Result<crate::mempool::accept::Accepted, Box<Rejection>>;

fn package_member_result(result: &PackageTransactionResult) -> Option<MemberResult> {
    match result {
        PackageTransactionResult::Accepted(accepted) => Some(Ok(accepted.clone())),
        PackageTransactionResult::Rejected(rejection) => Some(Err(Box::new(rejection.clone()))),
        PackageTransactionResult::AlreadyInMempool { .. }
        | PackageTransactionResult::DifferentWitnessInMempool { .. } => None,
    }
}

/// Fills one result; whether the fee was above the maximum (the rest is then left out).
fn push_test_result(
    object: &mut JsonObject,
    result: MemberResult,
    transaction: &Transaction,
    max_fee_rate: i64,
) -> bool {
    let accepted = match result {
        Ok(accepted) => accepted,
        Err(rejection) => {
            object.push("allowed", Json::Bool(false));
            if rejection.reason.class() == RejectClass::MissingInputs {
                object.push("reject-reason", Json::string("missing-inputs"));
            } else {
                object.push("reject-reason", Json::String(rejection.reason.reason()));
                object.push("reject-details", Json::String(state_text(&rejection)));
            }
            return false;
        }
    };
    let virtual_size = i64::try_from(accepted.vsize_vbytes).unwrap_or(i64::MAX);
    let max_fee_sats = fee_for(max_fee_rate, virtual_size);
    if max_fee_sats > 0 && accepted.fee_sats > max_fee_sats {
        object.push("allowed", Json::Bool(false));
        object.push("reject-reason", Json::string("max-fee-exceeded"));
        return true;
    }
    object.push("allowed", Json::Bool(true));
    push_virtual_sizes(object, accepted.vsize_vbytes, transaction);
    object.push("fees", Json::Object(accepted_fees_json(&accepted)));
    false
}

#[cfg(test)]
mod tests {
    use crate::rpc::json::decode_hex;
    use serde_json::json;

    use super::*;
    use crate::rpc::amount::MAX_MONEY_SATS;
    use crate::rpc::context::RpcContext;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;

    fn call(context: &RpcContext, method: &str, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    /// A one-input, one-output transaction, version 2, spending `[0x11; 32]:0`.
    const SPEND_HEX: &str = "02000000011111111111111111111111111111111111111111111111111111111111111111000000000151fdffffff01e803000000000000015100000000";

    #[test]
    fn passing_a_transaction_decodes_with_the_fields() {
        let context = RpcContext::for_tests();
        let decoded = call(&context, "decoderawtransaction", json!([SPEND_HEX]))
            .unwrap()
            .to_compact_string();
        assert!(decoded.starts_with("{\"txid\":"));
        assert!(decoded.contains("\"version\":2,\"size\":"));
        assert!(
            decoded.contains("\"vout\":0,\"scriptSig\":{\"asm\":\"OP_TRUE\"")
                || decoded.contains("\"vout\":0,\"scriptSig\":{\"asm\":\"1\"")
        );
        assert!(decoded.contains("\"value\":0.00001000,\"n\":0"));
        assert!(!decoded.contains("\"hex\":\"0200"));
    }

    #[test]
    fn breaking_bytes_that_are_no_transaction_are_refused() {
        let context = RpcContext::for_tests();
        let error = call(&context, "decoderawtransaction", json!(["00"])).unwrap_err();
        assert_eq!(
            error,
            RpcError::new(RpcErrorCode::DeserializationError, "TX decode failed")
        );
        let genesis = crate::chain::ChainName::Regtest
            .p2p_network()
            .genesis_header();
        let genesis_coinbase = genesis.merkle_root.as_hash().to_display_hex();
        let refused = call(&context, "getrawtransaction", json!([genesis_coinbase])).unwrap_err();
        assert_eq!(
            refused.message,
            "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved"
        );
        assert_eq!(
            amount_from_value(&json!("1.123456789")),
            Err(RpcError::new(RpcErrorCode::TypeError, "Invalid amount"))
        );
    }

    #[test]
    fn neutral_a_transaction_not_in_the_mempool_names_txindex() {
        let context = RpcContext::for_tests();
        let error = call(&context, "getrawtransaction", json!(["22".repeat(32)])).unwrap_err();
        assert!(
            error
                .message
                .starts_with("No such mempool transaction. Use -txindex")
        );
        let unknown_block = call(
            &context,
            "getrawtransaction",
            json!(["22".repeat(32), 1, "33".repeat(32)]),
        )
        .unwrap_err();
        assert_eq!(
            unknown_block,
            RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block hash not found")
        );
        // A hash that does not read is told as such.
        let unreadable_block = call(
            &context,
            "getrawtransaction",
            json!(["22".repeat(32), 1, "33"]),
        )
        .unwrap_err();
        assert_eq!(
            unreadable_block,
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "parameter 3 must be of length 64 (not 2, for '33')"
            )
        );
    }

    #[test]
    fn inverse_amounts_read_back_as_satoshis() {
        assert_eq!(amount_from_value(&json!(0.1)), Ok(10_000_000));
        assert_eq!(amount_from_value(&json!("21000000")), Ok(MAX_MONEY_SATS));
        assert_eq!(
            fee_rate_of(Some(&json!(1))).unwrap_err().code,
            RpcErrorCode::InvalidParameter
        );
        assert_eq!(fee_for(1_000, 141), 141);
        assert_eq!(fee_for(1, 141), 1);
    }

    #[test]
    fn derived_testmempoolaccept_bounds_its_array() {
        let context = RpcContext::for_tests();
        let empty = call(&context, "testmempoolaccept", json!([[]])).unwrap_err();
        assert_eq!(
            empty.message,
            "Array must contain between 1 and 25 transactions."
        );
        let decoded = decode_hex(SPEND_HEX).unwrap();
        assert_eq!(hex_string(&decoded), SPEND_HEX);
    }
}
