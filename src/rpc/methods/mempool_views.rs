//! What waits beside a block: `getmempoolfeeratediagram`, `getorphantxs`; and
//! `syncwithvalidationinterfacequeue`, which waits for what is told of it.

use super::rawtransaction::virtual_size_of;
use super::{no_mempool, wait_for_the_subscribers, warmup_of};
use crate::rpc::answers::{Answer, NOTHING, amount, hex, list, number, object};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{BooleanVerbosity, ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::ORPHAN;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::{FollowerQuestion, LocalRequest};
use crate::tx_relay::orphanage::AnnouncedOrphan;

const ORPHAN_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "verbosity",
    ParamType::Unchecked,
    "0 for the txids, some of which may come twice, 1 for what is known of each, 2 to have the transactions in hexadecimal too.",
).or_value("0")];

const GETMEMPOOLFEERATEDIAGRAM_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            number("weight", "The weight."),
            amount("fee", "The fee, in BTC."),
        ]],
        "",
    )],
    "",
)];

const GETORPHANTXS_ANSWERS: &[Answer] = &[
    list("", &[hex("", "")], "").when("verbosity is 0"),
    list("", &[object("", &[&ORPHAN], "")], "").when("verbosity is 1"),
    list(
        "",
        &[object(
            "",
            &[&ORPHAN, &[hex("hex", "The bytes, in hexadecimal.")]],
            "",
        )],
        "",
    )
    .when("verbosity is 2"),
];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getmempoolfeeratediagram",
        category: Category::Hidden,
        params: &[],
        answers: GETMEMPOOLFEERATEDIAGRAM_ANSWERS,
        summary: "Gives the fees and the weight of the mempool, group after group, as a miner would take them.",
        handler: getmempoolfeeratediagram,
    },
    MethodSpec {
        name: "getorphantxs",
        category: Category::Hidden,
        params: &ORPHAN_PARAMS,
        answers: GETORPHANTXS_ANSWERS,
        summary: "Shows the transactions that spend an output not known yet.\n\nEXPERIMENTAL: this answer may change.",
        handler: getorphantxs,
    },
    MethodSpec {
        name: "syncwithvalidationinterfacequeue",
        category: Category::Hidden,
        params: &[],
        answers: &[NOTHING],
        summary: "Waits until the rest of the node has been told of all that came before this call.",
        handler: syncwithvalidationinterfacequeue,
    },
];

/// The fees a miner has gathered after each chunk of the mempool, the best first.
fn getmempoolfeeratediagram(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let mempool = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let chunks = mempool.shared().read().chunks_in_mining_order();
    let (mut weight, mut fee_sats) = (0_i64, 0_i64);
    let mut points = vec![diagram_point(weight, fee_sats)];
    for chunk in &chunks {
        weight = weight.saturating_add(chunk.adjusted_weight_units);
        fee_sats = fee_sats.saturating_add(chunk.fee_sats);
        points.push(diagram_point(weight, fee_sats));
    }
    Ok(Json::Array(points))
}

fn diagram_point(weight: i64, fee_sats: i64) -> Json {
    let mut point = JsonObject::new();
    point.push("weight", Json::signed(weight));
    point.push("fee", Json::amount(fee_sats));
    Json::Object(point)
}

fn getorphantxs(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let orphans = scope
        .context
        .requests
        .ask(|reply| LocalRequest::Question(FollowerQuestion::Orphans { reply }))
        .map_err(warmup_of)?;
    let verbosity = scope.params.verbosity(0, 0, BooleanVerbosity::Refused)?;
    let shown: fn(&AnnouncedOrphan) -> Json = match verbosity {
        0 => |orphan| Json::string(&orphan.orphan.txid.as_hash().to_display_hex()),
        1 => |orphan| Json::Object(orphan_details(orphan)),
        2 => |orphan| {
            let mut details = orphan_details(orphan);
            details.push("hex", Json::String(hex_string(&orphan.orphan.raw_bytes)));
            Json::Object(details)
        },
        other => {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                &format!("Invalid verbosity value {other}"),
            ));
        }
    };
    Ok(Json::Array(orphans.iter().map(shown).collect()))
}

fn orphan_details(announced: &AnnouncedOrphan) -> JsonObject {
    let orphan = &announced.orphan;
    let virtual_size = virtual_size_of(&orphan.transaction);
    let mut details = JsonObject::new();
    details.push(
        "txid",
        Json::string(&orphan.txid.as_hash().to_display_hex()),
    );
    details.push(
        "wtxid",
        Json::string(&orphan.wtxid.as_hash().to_display_hex()),
    );
    let byte_count = u64::try_from(orphan.raw_bytes.len()).unwrap_or(u64::MAX);
    details.push("bytes", Json::unsigned(byte_count));
    details.push("vsize", Json::signed(virtual_size));
    details.push("vsize_bip141", Json::signed(virtual_size));
    details.push("weight", Json::unsigned(orphan.weight_units()));
    let announcers = announced.announcers.iter();
    let announcers = announcers
        .map(|peer| Json::unsigned(peer.number()))
        .collect();
    details.push("from", Json::Array(announcers));
    details
}

fn syncwithvalidationinterfacequeue(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    wait_for_the_subscribers(scope.context).map(|()| Json::Null)
}
