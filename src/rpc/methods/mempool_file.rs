//! The file of the mempool, written and read on request: `savemempool`, `importmempool`; and the fees
//! changed by hand: `prioritisetransaction`, `getprioritisedtransactions`.

use std::path::Path;

use bitcoin2050_primitives::{Hash256, Txid};

use super::no_mempool;
use super::rawtransaction::{MEMPOOL_ANSWER_TIMEOUT, service_error};
use crate::mempool::persistence::read_mempool_file;
use crate::mempool::restoring::{RestoreRules, RestoredPriorities, RestoredTimes};
use crate::mempool::service::{MempoolClient, PriorityRefusal};
use crate::rpc::answers::{Answer, boolean, map, number, object, text};
use crate::rpc::call_options::CallOptions;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, Standing};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};

const IMPORT_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("filepath", ParamType::String, "The mempool file"),
    ParamSpec::optional(
        "options",
        ParamType::Options(&[
            ParamSpec::optional(
                "use_current_time",
                ParamType::Bool,
                "Take the time of now for that of each entry, rather than the time that the file says.",
            ).or_value("true"),
            ParamSpec::optional(
                "apply_fee_delta_priority",
                ParamType::Bool,
                "Add the fees that the file says were changed by hand.",
            ).or_value("false"),
            ParamSpec::optional(
                "apply_unbroadcast_set",
                ParamType::Bool,
                "Announce again what the file says no peer has.",
            ).or_value("false"),
        ]),
        "\"use_current_time\": whether to use the current system time (the default) or the entry times of the file; \"apply_fee_delta_priority\": whether to add the fees that the file says were changed by hand; \"apply_unbroadcast_set\": whether to announce again what the file says no peer has. A file from someone else may lie about all three.",
    ),
];
const PRIORITISE_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("txid", ParamType::Hex, "The transaction id."),
    ParamSpec::optional("dummy", ParamType::Number, "No longer used: 0, or nothing.")
        .standing(Standing::Placeholder),
    ParamSpec::required(
        "fee_delta",
        ParamType::Number,
        "By how many satoshis its fee counts for more, or for less when negative.\nIt is an amount, not a rate.\nNobody pays it: it only changes the place of the transaction when the node makes a block.",
    ),
];

const GETPRIORITISEDTRANSACTIONS_ANSWERS: &[Answer] = &[map(
    "",
    &object(
        "",
        &[&[
            number("fee_delta", "What was added to its fee, in satoshis."),
            boolean("in_mempool", "Whether it is in the mempool now."),
            number(
                "modified_fee",
                "Its fee with what was added, in satoshis, when it is in the mempool.",
            )
            .if_any(),
        ]],
        "",
    ),
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "savemempool",
        category: Category::Blockchain,
        params: &[],
        answers: &[object(
            "",
            &[&[text("filename", "Where the mempool was written.")]],
            "",
        )],
        summary: "Writes the mempool to the disk. It is refused until the file of the last run has been read.",
        handler: savemempool,
    },
    MethodSpec {
        name: "importmempool",
        category: Category::Blockchain,
        params: &IMPORT_PARAMS,
        answers: &[object("", &[], "")],
        summary: "Reads a mempool.dat file, and tries to take what it holds.\nWarning: the file of somebody else may do harm, above all with what it says beside the transactions.",
        handler: importmempool,
    },
    MethodSpec {
        name: "prioritisetransaction",
        category: Category::Mining,
        params: &PRIORITISE_PARAMS,
        answers: &[boolean("", "Always true.")],
        summary: "Makes a transaction count for more, or for less, when the node makes a block.",
        handler: prioritisetransaction,
    },
    MethodSpec {
        name: "getprioritisedtransactions",
        category: Category::Mining,
        params: &[],
        answers: GETPRIORITISEDTRANSACTIONS_ANSWERS,
        summary: "Gives what prioritisetransaction changed: the amount for each txid, and whether the transaction waits here.",
        handler: getprioritisedtransactions,
    },
];

fn client<'scope>(scope: &CallScope<'scope>) -> Result<&'scope MempoolClient, RpcError> {
    scope.context.mempool.as_ref().ok_or_else(no_mempool)
}

fn misc_error(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::MiscError, message)
}

fn savemempool(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let client = client(scope)?;
    if !client.is_served_with_the_last_run() {
        return Err(misc_error("The mempool was not loaded yet"));
    }
    let unwritten = || misc_error("Unable to dump mempool to disk");
    let file = scope.context.mempool_file.as_ref().ok_or_else(unwritten)?;
    client.shared().write_file(file).map_err(|error| {
        crate::log_warning!("mempool: {} not written: {error}", file.display());
        unwritten()
    })?;
    let mut answer = JsonObject::new();
    answer.push("filename", Json::String(file.display().to_string()));
    Ok(Json::Object(answer))
}

fn importmempool(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let client = client(scope)?;
    let tip = scope.context.chain.tip();
    if tip.is_none_or(|tip| scope.context.chain.is_catching_up(&tip)) {
        return Err(RpcError::new(
            RpcErrorCode::ClientInInitialDownload,
            "Can only import the mempool after the block download and sync is done.",
        ));
    }
    let file = Path::new(scope.params.string(0)?);
    let options = CallOptions::from_param(scope, 1)?;
    let is_true = |name: &str, otherwise: bool| Ok(options.bool(name)?.unwrap_or(otherwise));
    let rules = RestoreRules {
        times: if is_true("use_current_time", true)? {
            RestoredTimes::Now
        } else {
            RestoredTimes::AsWritten
        },
        priorities: if is_true("apply_fee_delta_priority", false)? {
            RestoredPriorities::Added
        } else {
            RestoredPriorities::Ignored
        },
    };
    let announces_again = is_true("apply_unbroadcast_set", false)?;
    let unread = || misc_error("Unable to import mempool file, see debug log for details.");
    let mut stored = match read_mempool_file(file) {
        Ok(Some(stored)) => stored,
        Ok(None) => {
            crate::log_warning!("mempool: {} is not there", file.display());
            return Err(unread());
        }
        Err(error) => {
            crate::log_warning!("mempool: {} not read: {error}", file.display());
            return Err(unread());
        }
    };
    if !announces_again {
        stored.unbroadcast.clear();
    }
    let load = client
        .restore(stored, rules, MEMPOOL_ANSWER_TIMEOUT)
        .map_err(service_error)?;
    crate::log_info!(
        "Imported mempool transactions from {}: {} succeeded, {} failed, {} expired, {} already there",
        file.display(),
        load.accepted,
        load.failed,
        load.expired,
        load.already_there
    );
    Ok(Json::Object(JsonObject::new()))
}

fn prioritisetransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let client = client(scope)?;
    let txid = Txid::from_hash(Hash256::from_bytes(scope.params.hash(0, "txid")?));
    let is_dummy_given = scope.params.get(1).and_then(serde_json::Value::as_f64);
    let fee_delta_sats = scope.params.wide_integer_or(2, 0)?;
    let refused = |message: &str| RpcError::new(RpcErrorCode::InvalidParameter, message);
    if is_dummy_given.is_some_and(|dummy| dummy != 0.0) {
        return Err(refused(
            "Priority is no longer supported, dummy argument to prioritisetransaction must be 0.",
        ));
    }
    let done = client
        .prioritise(txid, fee_delta_sats, MEMPOOL_ANSWER_TIMEOUT)
        .map_err(service_error)?;
    done.map_err(|refusal| match refusal {
        PriorityRefusal::HasDust => {
            refused("Priority is not supported for transactions with dust outputs.")
        }
        PriorityRefusal::Fault(fault) => {
            RpcError::new(RpcErrorCode::InternalError, &fault.to_string())
        }
    })?;
    Ok(Json::Bool(true))
}

fn getprioritisedtransactions(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let client = client(scope)?;
    let mut answer = JsonObject::new();
    let priorities = client.shared().read().priorities();
    for priority in priorities {
        let mut entry = JsonObject::new();
        entry.push("fee_delta", Json::signed(priority.fee_delta_sats));
        entry.push(
            "in_mempool",
            Json::Bool(priority.counted_fee_sats.is_some()),
        );
        if let Some(counted_fee_sats) = priority.counted_fee_sats {
            entry.push("modified_fee", Json::signed(counted_fee_sats));
        }
        answer.push(
            &priority.txid.as_hash().to_display_hex(),
            Json::Object(entry),
        );
    }
    Ok(Json::Object(answer))
}
