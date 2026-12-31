//! The payments that `sendrawtransaction` sends without saying where they come from ([`crate::private_broadcast`]):
//! `getprivatebroadcastinfo` and `abortprivatebroadcast`.

use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin2050_primitives::Hash256;

use crate::clock;
use crate::mempool::package::PackageTransaction;
use crate::private_broadcast::{
    Addition, PaymentProgress, PrivateBroadcast, PrivatePayment, Recipient,
};
use crate::rpc::answers::{Answer, hex, list, number, object, text, time};
use crate::rpc::context::RpcContext;
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};

const ABORT_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "id",
    ParamType::Hex,
    "The transaction, by its txid or its wtxid.",
)];

const GETPRIVATEBROADCASTINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[list(
        "transactions",
        &[object(
            "",
            &[&[
                hex("txid", "The identifier of the transaction."),
                hex("wtxid", "The identifier with the witnesses."),
                hex("hex", "The bytes, in hexadecimal."),
                time("time_added", "When it was given to the node."),
                number(
                    "attempts_remaining",
                    "How many more peers it will be sent to.",
                ),
                list(
                    "peers",
                    &[object(
                        "",
                        &[&[
                            text("address", "The peer."),
                            time("sent", "When it was sent to it."),
                            time("received", "When the peer said that it has it.").if_any(),
                        ]],
                        "",
                    )],
                    "The peers it was sent to.",
                ),
            ]],
            "",
        )],
        "The transactions.",
    )]],
    "",
)];

const ABORTPRIVATEBROADCAST_ANSWERS: &[Answer] = &[object(
    "",
    &[&[list(
        "removed_transactions",
        &[object(
            "",
            &[&[
                hex("txid", "The identifier of the transaction."),
                hex("wtxid", "The identifier with the witnesses."),
                hex("hex", "The bytes, in hexadecimal."),
            ]],
            "",
        )],
        "The payments that are no longer sent.",
    )]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getprivatebroadcastinfo",
        category: Category::RawTransactions,
        params: &[],
        answers: GETPRIVATEBROADCASTINFO_ANSWERS,
        summary: "Tells how far the payments sent privately are.\nOne tried as often as may be stays there, with attempts_remaining at 0.\nIt needs -privatebroadcast.",
        handler: getprivatebroadcastinfo,
    },
    MethodSpec {
        name: "abortprivatebroadcast",
        category: Category::RawTransactions,
        params: &ABORT_PARAMS,
        answers: ABORTPRIVATEBROADCAST_ANSWERS,
        summary: "Stops sending a payment privately, and forgets it.\nIt needs -privatebroadcast.",
        handler: abortprivatebroadcast,
    },
];

/// Where the payments sent in private go, when the operator wants them so.
///
/// # Errors
///
/// [`RpcErrorCode::MiscError`]: Tor cannot be reached, and nothing else would hide where a payment comes from.
pub(super) fn private_broadcast_of(
    context: &RpcContext,
) -> Result<Option<&PrivateBroadcast>, RpcError> {
    let Some(broadcast) = &context.private_broadcast else {
        return Ok(None);
    };
    if broadcast.is_hidden_way_there() {
        return Ok(Some(broadcast));
    }
    Err(RpcError::new(
        RpcErrorCode::MiscError,
        "-privatebroadcast is enabled, but none of the Tor or I2P networks is reachable. Maybe the location of the Tor proxy couldn't be retrieved from the Tor daemon at startup. Check whether the Tor daemon is running and that -torcontrol and -torpassword are configured properly.",
    ))
}

/// Has `payment` carried to a few peers.
///
/// # Errors
///
/// [`RpcErrorCode::LimitExceeded`]: as many payments as may be are on their way.
pub(super) fn carry_in_private(
    broadcast: &PrivateBroadcast,
    payment: PackageTransaction,
) -> Result<(), RpcError> {
    match broadcast.add(PrivatePayment::new(payment), clock::now()) {
        Addition::Added | Addition::AlreadyThere => Ok(()),
        Addition::NoRoom => Err(RpcError::new(
            RpcErrorCode::LimitExceeded,
            "Private broadcast queue is full",
        )),
    }
}

fn enabled(context: &RpcContext) -> Result<&PrivateBroadcast, RpcError> {
    context.private_broadcast.as_ref().ok_or_else(|| {
        RpcError::new(
            RpcErrorCode::MethodNotFound,
            "Private broadcast is not enabled. Ensure you're running the node with -privatebroadcast=1.",
        )
    })
}

fn getprivatebroadcastinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let progress = enabled(scope.context)?.progress();
    let mut transactions = Vec::with_capacity(progress.len());
    for payment in &progress {
        transactions.push(Json::Object(progress_json(payment)));
    }
    let mut object = JsonObject::new();
    object.push("transactions", Json::Array(transactions));
    Ok(Json::Object(object))
}

fn abortprivatebroadcast(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let broadcast = enabled(scope.context)?;
    let hash = Hash256::from_bytes(scope.params.hash(0, "id")?);
    let stopped = broadcast.abort(&hash);
    if stopped.is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            "Transaction not in private broadcast queue. Check getprivatebroadcastinfo.",
        ));
    }
    let mut removed = Vec::with_capacity(stopped.len());
    for payment in &stopped {
        removed.push(Json::Object(payment_json(payment)));
    }
    let mut object = JsonObject::new();
    object.push("removed_transactions", Json::Array(removed));
    Ok(Json::Object(object))
}

fn payment_json(payment: &PrivatePayment) -> JsonObject {
    let mut object = JsonObject::new();
    object.push("txid", Json::string(&payment.txid.to_string()));
    object.push("wtxid", Json::string(&payment.wtxid.to_string()));
    object.push("hex", Json::String(hex_string(&payment.payment.raw_bytes)));
    object
}

fn progress_json(progress: &PaymentProgress) -> JsonObject {
    let mut object = payment_json(&progress.payment);
    object.push("time_added", seconds_json(progress.added_at));
    let attempts_left = u64::try_from(progress.attempts_left()).unwrap_or(u64::MAX);
    object.push("attempts_remaining", Json::unsigned(attempts_left));
    let mut peers = Vec::with_capacity(progress.recipients.len());
    for recipient in &progress.recipients {
        peers.push(Json::Object(recipient_json(recipient)));
    }
    object.push("peers", Json::Array(peers));
    object
}

fn recipient_json(recipient: &Recipient) -> JsonObject {
    let mut object = JsonObject::new();
    object.push("address", Json::string(&recipient.address.to_string()));
    object.push("sent", seconds_json(recipient.told_at));
    if let Some(taken_at) = recipient.taken_at {
        object.push("received", seconds_json(taken_at));
    }
    object
}

fn seconds_json(time: SystemTime) -> Json {
    let since_1970 = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    Json::unsigned(since_1970.as_secs())
}
