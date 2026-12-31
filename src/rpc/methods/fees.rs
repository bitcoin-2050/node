//! `estimatesmartfee` and `estimaterawfee`.1 answers them, on the node's fee estimators
//! ([`crate::fee_estimation`]): the same numbers the wallet reads.

use serde_json::Value;

use crate::fee_estimation::block_policy::{DOUBLE_SUCCESS_PERCENT, EstimateMode, Horizon};
use crate::fee_estimation::confirm_stats::{EstimationResult, EstimatorBucket};
use crate::fee_estimation::{FeeRateEstimatorKind, SharedFeeEstimator};
use crate::mempool::fee_rate::FeeRate;
use crate::rpc::answers::{Answer, list, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::HORIZON;
use crate::rpc::strict_object::{Nulls, check_members};
use crate::rpc::table::{CallScope, Category, MethodSpec};

const ESTIMATE_MODES: [&str; 3] = ["unset", "economical", "conservative"];
/// The default mode (`RPCArg::Default{"economical"}`).
const DEFAULT_ESTIMATE_MODE: &str = "economical";
/// The keys `options` may carry (`RPCTypeCheckObj`, strict).
const FEE_RATE_ESTIMATOR_KEY: &str = "fee_rate_estimator";
const VERBOSITY_KEY: &str = "verbosity";
/// The verbosity from which the mempool estimator's window is shown.
const HEALTH_STATISTICS_VERBOSITY: i64 = 2;
/// `estimaterawfee`'s error for a horizon without an estimate.
const RAW_FEE_NOT_FOUND: &str = "Insufficient data or no feerate found which meets threshold";

const ESTIMATESMARTFEE_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "conf_target",
        ParamType::Number,
        "In how many blocks the payment is to be confirmed, from 1 to 1008.",
    ),
    ParamSpec::optional(
        "estimate_mode",
        ParamType::String,
        "How careful the estimate is: unset, economical or conservative.",
    )
    .or_value("\"economical\""),
    ParamSpec::optional(
        "options",
        ParamType::Object(&[
            ParamSpec::optional(FEE_RATE_ESTIMATOR_KEY, ParamType::String, "Who estimates: \"block_policy\" from the blocks, \"mempool_policy\" from what waits, or \"auto\" for the lower of the two.").or_value("\"auto\""),
            ParamSpec::optional(VERBOSITY_KEY, ParamType::Number, "2 to have the state of the mempool too.").or_value("1"),
        ]),
        "fee_rate_estimator and verbosity",
    ),
];
const ESTIMATERAWFEE_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "conf_target",
        ParamType::Number,
        "In how many blocks the payment is to be confirmed, from 1 to 1008.",
    ),
    ParamSpec::optional(
        "threshold",
        ParamType::Number,
        "The proportion of transactions in a given feerate range that must have been confirmed within conf_target",
    ).or_value("0.95"),
];

const ESTIMATESMARTFEE_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("feerate", "The fee rate, in BTC/kvB.").if_any(),
        text(
            "estimator",
            "Which of the ways of estimating gave the answer.",
        )
        .if_any(),
        list("errors", &[text("", "")], "What went wrong.").if_any(),
        number("blocks", "The height of the chain."),
        list(
            "mempool_health_statistics",
            &[object(
                "",
                &[&[
                    number("block_height", "Its height in the chain."),
                    number(
                        "block_weight",
                        "The weight of its transactions, without the coinbase.",
                    ),
                    number(
                        "mempool_txs_weight",
                        "The weight that the block took from the mempool.",
                    ),
                ]],
                "",
            )],
            "How well the mempool foretold the last blocks.",
        )
        .if_any(),
    ]],
    "",
)];

const ESTIMATERAWFEE_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        object("short", &[&HORIZON], "Over the last hours.").if_any(),
        object("medium", &[&HORIZON], "Over the last days.").if_any(),
        object("long", &[&HORIZON], "Over the last weeks.").if_any(),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "estimatesmartfee",
        category: Category::Util,
        params: &ESTIMATESMARTFEE_PARAMS,
        answers: ESTIMATESMARTFEE_ANSWERS,
        summary: "Estimates the approximate fee per kilobyte needed for a transaction to begin confirmation within conf_target blocks.",
        handler: estimatesmartfee,
    },
    MethodSpec {
        name: "estimaterawfee",
        category: Category::Hidden,
        params: &ESTIMATERAWFEE_PARAMS,
        answers: ESTIMATERAWFEE_ANSWERS,
        summary: "WARNING: for who studies the estimates; its form may change. Gives the fee rate that had payments confirmed within conf_target blocks, and what it was found from.",
        handler: estimaterawfee,
    },
];

fn fee_estimator_of<'context>(
    scope: &CallScope<'context>,
) -> Result<&'context SharedFeeEstimator, RpcError> {
    scope
        .context
        .fee_estimator
        .as_ref()
        .ok_or_else(|| RpcError::new(RpcErrorCode::InternalError, "Fee estimation disabled"))
}

fn confirmation_target(scope: &CallScope<'_>, maximum: u32) -> Result<u32, RpcError> {
    let target = scope.params.integer_or(0, 0)?;
    let refusal = || {
        RpcError::new(
            RpcErrorCode::InvalidParameter,
            &format!("Invalid conf_target, must be between 1 and {maximum}"),
        )
    };
    let target = u32::try_from(target).map_err(|_negative| refusal())?;
    if target < 1 || target > maximum {
        return Err(refusal());
    }
    Ok(target)
}

/// The mode named, case ignored.
fn estimate_mode_of(scope: &CallScope<'_>) -> Result<EstimateMode, RpcError> {
    let mode = match scope.params.get(1) {
        Some(_) => scope.params.string(1)?,
        None => DEFAULT_ESTIMATE_MODE,
    };
    let known = ESTIMATE_MODES
        .iter()
        .find(|known| known.eq_ignore_ascii_case(mode));
    match known {
        Some(&"conservative") => Ok(EstimateMode::Conservative),
        Some(_) => Ok(EstimateMode::Economical),
        None => Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            &format!(
                "Invalid estimate_mode parameter, must be one of: \"{}\"",
                ESTIMATE_MODES.join("\", \"")
            ),
        )),
    }
}

/// `estimatesmartfee`'s `options`, as `RPCTypeCheckObj` (strict, nulls allowed) and the two parsers
/// read them.
struct SmartFeeOptions {
    estimator: FeeRateEstimatorKind,
    verbosity: i64,
}

fn smart_fee_options(scope: &CallScope<'_>) -> Result<SmartFeeOptions, RpcError> {
    let empty = serde_json::Map::new();
    let options = match scope.params.get(2) {
        Some(Value::Object(options)) => options,
        Some(_) | None => &empty,
    };
    let known = [
        (FEE_RATE_ESTIMATOR_KEY, "string"),
        (VERBOSITY_KEY, "number"),
    ];
    check_members(options, &known, Nulls::Allowed)?;
    let estimator = match options.get(FEE_RATE_ESTIMATOR_KEY) {
        Some(Value::String(name)) => FeeRateEstimatorKind::from_name(name).ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Invalid fee_rate_estimator parameter, must be one of: \"auto\", \"block_policy\", \"mempool_policy\"",
            )
        })?,
        Some(_) | None => FeeRateEstimatorKind::Auto,
    };
    let verbosity = match options.get(VERBOSITY_KEY) {
        Some(value) if !value.is_null() => crate::rpc::params::int_of(value)?,
        Some(_) | None => 1,
    };
    Ok(SmartFeeOptions {
        estimator,
        verbosity,
    })
}

fn estimatesmartfee(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let estimator = fee_estimator_of(scope)?;
    let target = confirmation_target(scope, estimator.maximum_target_blocks())?;
    let mode = estimate_mode_of(scope)?;
    let options = smart_fee_options(scope)?;
    let mut object = JsonObject::new();
    let estimate = estimator.fee_rate_estimate_from(options.estimator, target, mode);
    let returned_target = match &estimate {
        Ok(estimation) => {
            // Without a mempool, a zero rate per 1,000 virtual bytes, never the empty rate, which
            // compares equal to every rate.
            let floor = estimator
                .minimum_fee_rate()
                .unwrap_or(FeeRate::per_kilo_vbyte(0));
            let fee_rate = estimation.fee_rate.max(floor);
            object.push("feerate", Json::amount(fee_rate.sats_per_kilo_vbyte()));
            if options.estimator == FeeRateEstimatorKind::Auto {
                object.push("estimator", Json::string(estimation.estimator.name()));
            }
            estimation.returned_target_blocks
        }
        Err(failure) => {
            object.push("errors", Json::Array(vec![Json::string(&failure.reason)]));
            failure.estimation.returned_target_blocks
        }
    };
    object.push("blocks", Json::unsigned(u64::from(returned_target)));
    if options.verbosity >= HEALTH_STATISTICS_VERBOSITY {
        object.push("mempool_health_statistics", health_statistics(estimator));
    }
    Ok(Json::Object(object))
}

/// The mempool estimator's window, newest first.
fn health_statistics(estimator: &SharedFeeEstimator) -> Json {
    let mut entries = Vec::new();
    for block in estimator.mined_blocks().iter().rev() {
        let mut entry = JsonObject::new();
        entry.push("block_height", Json::unsigned(block.height));
        entry.push("block_weight", Json::unsigned(block.block_weight_units));
        entry.push(
            "mempool_txs_weight",
            Json::unsigned(block.removed_weight_units),
        );
        entries.push(Json::Object(entry));
    }
    Json::Array(entries)
}

fn estimaterawfee(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let estimator = fee_estimator_of(scope)?;
    let target = confirmation_target(scope, estimator.maximum_target_blocks())?;
    let threshold = match scope.params.get(1) {
        Some(Value::Number(number)) => number.as_f64().unwrap_or(f64::NAN),
        Some(other) => return Err(crate::rpc::params::type_error(other, "number")),
        None => DOUBLE_SUCCESS_PERCENT,
    };
    if !(0.0..=1.0).contains(&threshold) {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid threshold",
        ));
    }
    let mut object = JsonObject::new();
    for horizon in Horizon::ALL {
        if target > estimator.highest_target_tracked(horizon) {
            continue;
        }
        let (per_kilo_vbyte, result) = estimator.estimate_raw_fee(target, threshold, horizon);
        object.push(horizon.name(), raw_horizon_result(per_kilo_vbyte, &result));
    }
    Ok(Json::Object(object))
}

/// One horizon of `estimaterawfee`.
fn raw_horizon_result(per_kilo_vbyte: i64, result: &EstimationResult) -> Json {
    let mut horizon = JsonObject::new();
    if per_kilo_vbyte != 0 {
        horizon.push("feerate", Json::amount(per_kilo_vbyte));
        horizon.push("decay", Json::real(result.decay));
        horizon.push("scale", Json::unsigned(u64::from(result.scale)));
        horizon.push("pass", bucket_json(&result.pass));
        #[expect(
            clippy::float_cmp,
            reason = "-1 is an exact sentinel (`buckets.fail.start != -1`)"
        )]
        let has_failed_range = result.fail.start != -1.0;
        if has_failed_range {
            horizon.push("fail", bucket_json(&result.fail));
        }
        return Json::Object(horizon);
    }
    horizon.push("decay", Json::real(result.decay));
    horizon.push("scale", Json::unsigned(u64::from(result.scale)));
    horizon.push("fail", bucket_json(&result.fail));
    horizon.push("errors", Json::Array(vec![Json::string(RAW_FEE_NOT_FOUND)]));
    Json::Object(horizon)
}

/// A bucket range, its bounds rounded, its counts to two decimals.
fn bucket_json(bucket: &EstimatorBucket) -> Json {
    let to_hundredths = |value: f64| (value * 100.0).round() / 100.0;
    let mut object = JsonObject::new();
    object.push("startrange", Json::real(bucket.start.round()));
    object.push("endrange", Json::real(bucket.end.round()));
    object.push(
        "withintarget",
        Json::real(to_hundredths(bucket.within_target)),
    );
    object.push(
        "totalconfirmed",
        Json::real(to_hundredths(bucket.total_confirmed)),
    );
    object.push("inmempool", Json::real(to_hundredths(bucket.in_mempool)));
    object.push(
        "leftmempool",
        Json::real(to_hundredths(bucket.left_mempool)),
    );
    Json::Object(object)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::fee_estimation::SharedFeeEstimator;
    use crate::fee_estimation::tests_support::{connect, tracked_transaction};
    use crate::rpc::context::RpcContext;
    use crate::rpc::json::Json;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall, RpcError, RpcErrorCode};
    use crate::rpc::table::MethodTable;

    fn call(
        context: &RpcContext,
        method: &str,
        params: serde_json::Value,
    ) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    /// Ten blocks, each confirming at the next height ten transactions of 10 sat/vB.
    fn context_with_data() -> RpcContext {
        let estimator = SharedFeeEstimator::in_memory(None);
        let mut byte: u8 = 0;
        for height in 1..=10_u32 {
            let mut entered = Vec::new();
            for _ in 0..10 {
                byte = byte.wrapping_add(1);
                let mut transaction = tracked_transaction(byte, 2_000, height - 1);
                transaction.txid = bitcoin2050_primitives::Txid::from_hash(
                    bitcoin2050_primitives::Hash256::from_bytes([
                        byte,
                        u8::try_from(height).unwrap(),
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                        1,
                    ]),
                );
                estimator.transaction_added(&transaction);
                entered.push(transaction);
            }
            connect(&estimator, height, &entered);
        }
        let mut context = RpcContext::for_tests();
        context.fee_estimator = Some(estimator);
        context
    }

    #[test]
    fn passing_an_estimate_names_its_rate_estimator_and_target() {
        let context = context_with_data();
        let text = call(&context, "estimatesmartfee", json!([2]))
            .unwrap()
            .to_compact_string();
        assert_eq!(
            text,
            "{\"feerate\":0.00010000,\"estimator\":\"block_policy\",\"blocks\":2}"
        );
        let named = call(
            &context,
            "estimatesmartfee",
            json!([2, "economical", {"fee_rate_estimator": "block_policy"}]),
        )
        .unwrap()
        .to_compact_string();
        assert_eq!(named, "{\"feerate\":0.00010000,\"blocks\":2}");
    }

    #[test]
    fn breaking_options_are_refused_with_the_codes_and_messages() {
        let context = context_with_data();
        let estimator = call(
            &context,
            "estimatesmartfee",
            json!([2, "economical", {"fee_rate_estimator": "fastest"}]),
        )
        .unwrap_err();
        assert_eq!(
            estimator,
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Invalid fee_rate_estimator parameter, must be one of: \"auto\", \"block_policy\", \"mempool_policy\""
            )
        );
        let unexpected = call(
            &context,
            "estimatesmartfee",
            json!([2, "economical", {"speed": 1}]),
        )
        .unwrap_err();
        assert_eq!(
            unexpected,
            RpcError::new(RpcErrorCode::TypeError, "Unexpected key speed")
        );
        let boolean = call(
            &context,
            "estimatesmartfee",
            json!([2, "economical", {"verbosity": true}]),
        )
        .unwrap_err();
        assert_eq!(
            boolean,
            RpcError::new(
                RpcErrorCode::TypeError,
                "JSON value of type bool for field verbosity is not of expected type number"
            )
        );
        let threshold = call(&context, "estimaterawfee", json!([2, 1.5])).unwrap_err();
        assert_eq!(
            threshold,
            RpcError::new(RpcErrorCode::InvalidParameter, "Invalid threshold")
        );
        let mut disabled = RpcContext::for_tests();
        disabled.fee_estimator = None;
        let no_estimator = call(&disabled, "estimatesmartfee", json!([2])).unwrap_err();
        assert_eq!(
            no_estimator,
            RpcError::new(RpcErrorCode::InternalError, "Fee estimation disabled")
        );
    }

    #[test]
    fn neutral_the_mode_and_its_case_do_not_change_an_estimate_from_one_horizon() {
        let context = context_with_data();
        let economical = call(&context, "estimatesmartfee", json!([2, "ECONOMICAL"])).unwrap();
        let unset = call(&context, "estimatesmartfee", json!([2, "unset"])).unwrap();
        assert_eq!(economical.to_compact_string(), unset.to_compact_string());
    }

    #[test]
    fn inverse_estimaterawfee_lists_only_the_horizons_that_track_the_target() {
        let context = context_with_data();
        let short_target = call(&context, "estimaterawfee", json!([1]))
            .unwrap()
            .to_compact_string();
        assert!(short_target.starts_with(
            "{\"short\":{\"feerate\":0.00010000,\"decay\":0.962,\"scale\":1,\"pass\":"
        ));
        assert!(short_target.contains("\"long\":{\"decay\":0.99931,\"scale\":24,\"fail\":"));
        let long_target = call(&context, "estimaterawfee", json!([100]))
            .unwrap()
            .to_compact_string();
        assert!(long_target.starts_with("{\"long\":"));
        assert!(!long_target.contains("\"short\""));
    }

    #[test]
    fn derived_verbosity_two_adds_the_mempool_window_newest_first() {
        let context = context_with_data();
        let text = call(
            &context,
            "estimatesmartfee",
            json!([2, "economical", {"verbosity": 2}]),
        )
        .unwrap()
        .to_compact_string();
        assert!(text.contains("\"mempool_health_statistics\":[{\"block_height\":10,\"block_weight\":800,\"mempool_txs_weight\":8000},{\"block_height\":9,"));
    }
}
