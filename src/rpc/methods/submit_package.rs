//! `submitpackage`: a child and the parents it pays for, given to the mempool together.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{Transaction, Txid};
use serde_json::Value;

use super::rawtransaction::{
    MEMPOOL_ANSWER_TIMEOUT, burnt_output_refusal, fee_rate_of, given_transaction,
    push_virtual_sizes, service_error, state_text,
};
use super::{no_mempool, tell_the_wallets_of_a_payment};
use crate::mempool::accept::Accepted;
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::package::{
    MAX_PACKAGE_COUNT, PackageErrorClass, PackageResult, PackageTransaction,
    PackageTransactionResult, is_child_with_independent_parents,
};
use crate::rpc::amount::amount_from_value;
use crate::rpc::answers::{Answer, amount, hex, list, map, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};

const SUBMIT_PACKAGE_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "package",
        ParamType::List(shared_params::HEXES),
        "An array of raw transactions, each parent before the child that spends it, which comes last.",
    ),
    ParamSpec::optional(
        "maxfeerate",
        ParamType::Amount,
        "Reject transactions whose fee rate is higher than the specified value, in BTC/kvB; 0 accepts any.",
    ).or_value("\"0.10\""),
    ParamSpec::optional(
        "maxburnamount",
        ParamType::Amount,
        "Reject transactions with provably unspendable outputs above this value, in BTC.",
    ).or_value("\"0.00\""),
];

const SUBMITPACKAGE_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text(
            "package_msg",
            "What became of the package: \"success\", or what is wrong.",
        ),
        map(
            "tx-results",
            &object(
                "",
                &[&[
                    hex("txid", "The identifier of the transaction."),
                    hex(
                        "other-wtxid",
                        "The one of the same txid that waits already.",
                    )
                    .if_any(),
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
                            )
                            .if_any(),
                            list(
                                "effective-includes",
                                &[hex("", "")],
                                "Those that it counts, by wtxid.",
                            )
                            .if_any(),
                        ]],
                        "Its fees.",
                    )
                    .if_any(),
                    text("error", "What went wrong.").if_any(),
                ]],
                "",
            ),
            "What became of each payment, by wtxid.",
        ),
        list(
            "replaced-transactions",
            &[hex("", "")],
            "The payments that these took the place of.",
        )
        .if_any(),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "submitpackage",
    category: Category::RawTransactions,
    params: &SUBMIT_PACKAGE_PARAMS,
    answers: SUBMITPACKAGE_ANSWERS,
    summary: "Submit a package of raw transactions to the local node: a child may pay for its parents.",
    handler: submitpackage,
}];

const SUCCESS: &str = "success";
/// What a transaction of the package that was never judged answers.
const NOT_VALIDATED: &str = "package-not-validated";

fn submitpackage(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let package = given_package(scope)?;
    let max_fee_rate = match fee_rate_of(scope.params.get(1))? {
        0 => None,
        sats_per_kilo_vbyte => Some(FeeRate::per_kilo_vbyte(sats_per_kilo_vbyte)),
    };
    if package.len() > 1 && !is_child_with_independent_parents(&package) {
        return Err(RpcError::new(
            RpcErrorCode::VerifyError,
            "package topology disallowed. not child-with-parents or parents depend on each other.",
        ));
    }
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let result = client
        .submit_package(package.clone(), max_fee_rate, MEMPOOL_ANSWER_TIMEOUT)
        .map_err(service_error)?
        .map_err(|fault| mempool_error(&fault.to_string()))?;
    let message = match &result.package_error {
        None => SUCCESS.to_owned(),
        Some(error) if error.class() == PackageErrorClass::MempoolError => {
            return Err(mempool_error(&error.state_text()));
        }
        Some(error) => error.state_text(),
    };
    tell_the_wallets_of_a_payment(scope.context);
    let mut answer = JsonObject::new();
    answer.push("package_msg", Json::String(message));
    answer.push("tx-results", Json::Object(results_json(&package, &result)));
    answer.push("replaced-transactions", replaced_json(&result));
    Ok(Json::Object(answer))
}

fn mempool_error(detail: &str) -> RpcError {
    RpcError::new(
        RpcErrorCode::VerifyError,
        &format!("Mempool internal error: {detail}"),
    )
}

/// The transactions given, each decoded and burning no more than allowed.
fn given_package(scope: &CallScope<'_>) -> Result<Vec<PackageTransaction>, RpcError> {
    let Some(Value::Array(given)) = scope.params.get(0) else {
        let value = scope.params.get(0).unwrap_or(&Value::Null);
        return Err(type_error(value, "array"));
    };
    if given.is_empty() || given.len() > MAX_PACKAGE_COUNT {
        let message = format!("Array must contain between 1 and {MAX_PACKAGE_COUNT} transactions.");
        return Err(RpcError::new(RpcErrorCode::InvalidParameter, &message));
    }
    let max_burn_sats = match scope.params.get(2) {
        Some(value) => amount_from_value(value)?,
        None => 0,
    };
    let mut package = Vec::with_capacity(given.len());
    for value in given {
        let member = given_transaction(value)?;
        if let Some(refusal) = burnt_output_refusal(&member.transaction, max_burn_sats) {
            return Err(refusal);
        }
        package.push(member);
    }
    Ok(package)
}

/// What became of each transaction, by wtxid, in the order given.
fn results_json(package: &[PackageTransaction], result: &PackageResult) -> JsonObject {
    let mut results = JsonObject::new();
    for member in package {
        let identifiers = member.transaction.identifiers();
        let mut object = JsonObject::new();
        object.push("txid", display_of(&identifiers.txid));
        let member_result = result.results.get(&identifiers.wtxid);
        push_member_result(&mut object, &member.transaction, member_result);
        results.push(
            &identifiers.wtxid.as_hash().to_display_hex(),
            Json::Object(object),
        );
    }
    results
}

fn push_member_result(
    object: &mut JsonObject,
    transaction: &Transaction,
    result: Option<&PackageTransactionResult>,
) {
    match result {
        None => object.push("error", Json::string(NOT_VALIDATED)),
        Some(PackageTransactionResult::Rejected(rejection)) => {
            object.push("error", Json::String(state_text(rejection)));
        }
        Some(PackageTransactionResult::DifferentWitnessInMempool { held_wtxid }) => {
            let held = held_wtxid.as_hash().to_display_hex();
            object.push("other-wtxid", Json::String(held));
        }
        Some(PackageTransactionResult::AlreadyInMempool {
            vsize_vbytes,
            fee_sats,
        }) => {
            push_virtual_sizes(object, *vsize_vbytes, transaction);
            let mut fees = JsonObject::new();
            fees.push("base", Json::amount(*fee_sats));
            object.push("fees", Json::Object(fees));
        }
        Some(PackageTransactionResult::Accepted(accepted)) => {
            push_virtual_sizes(object, accepted.vsize_vbytes, transaction);
            object.push("fees", Json::Object(accepted_fees_json(accepted)));
        }
    }
}

/// The fee of an accepted transaction, and the rate it was judged at with those it was judged with.
pub(super) fn accepted_fees_json(accepted: &Accepted) -> JsonObject {
    let mut fees = JsonObject::new();
    fees.push("base", Json::amount(accepted.fee_sats));
    fees.push(
        "effective-feerate",
        Json::amount(accepted.effective_fee_rate.sats_per_kilo_vbyte()),
    );
    let includes = accepted
        .effective_wtxids
        .iter()
        .map(|wtxid| Json::String(wtxid.as_hash().to_display_hex()))
        .collect();
    fees.push("effective-includes", Json::Array(includes));
    fees
}

/// The transactions of the mempool the package took the place of, each once.
fn replaced_json(result: &PackageResult) -> Json {
    let mut replaced = BTreeSet::new();
    for member in result.results.values() {
        if let PackageTransactionResult::Accepted(accepted) = member {
            replaced.extend(accepted.replaced.iter().map(|entry| entry.txid));
        }
    }
    Json::Array(replaced.iter().map(display_of).collect())
}

fn display_of(txid: &Txid) -> Json {
    Json::String(txid.as_hash().to_display_hex())
}
