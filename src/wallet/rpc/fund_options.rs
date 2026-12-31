//! What the commands that fund a transaction share: the fee given as parameters or as options, and
//! the options whose names changed.

use serde_json::Value;

use super::spend::FeeChoice;
use crate::rpc::call_options::CallOptions;
use crate::rpc::protocol::RpcError;
use crate::rpc::raw_transaction::invalid_parameter;
use crate::rpc::table::CallScope;

/// The options that took another name, and their name now.
const RENAMED_OPTIONS: [(&str, &str); 5] = [
    ("feeRate", "Use fee_rate (sat/vB) instead of feeRate"),
    (
        "changeAddress",
        "Use change_address instead of changeAddress",
    ),
    (
        "changePosition",
        "Use change_position instead of changePosition",
    ),
    ("lockUnspents", "Use lock_unspents instead of lockUnspents"),
    (
        "subtractFeeFromOutputs",
        "Use subtract_fee_from_outputs instead of subtractFeeFromOutputs",
    ),
];

/// Where a command takes its fee from, when not from its options.
#[derive(Debug, Clone, Copy)]
pub(super) struct FeePositions {
    pub(super) conf_target: usize,
    pub(super) estimate_mode: usize,
    pub(super) fee_rate: usize,
}

/// The options, with the fee given as parameters among them: it is given once, in one way.
///
/// # Errors
///
/// A fee given twice, or a target without its mode.
pub(super) fn options_with_fee(
    scope: &CallScope<'_>,
    options_position: usize,
    positions: FeePositions,
) -> Result<CallOptions, RpcError> {
    let mut options = CallOptions::from_param(scope, options_position)?;
    let conf_target = scope.params.get(positions.conf_target);
    let estimate_mode = scope.params.get(positions.estimate_mode);
    let fee_rate = scope.params.get(positions.fee_rate);
    let or_null = |value: Option<&Value>| value.cloned().unwrap_or(Value::Null);
    if options.has("conf_target") || options.has("estimate_mode") {
        if conf_target.is_some() || estimate_mode.is_some() {
            return Err(invalid_parameter(
                "Pass conf_target and estimate_mode either as arguments or in the options object, but not both",
            ));
        }
    } else {
        options.set("conf_target", or_null(conf_target));
        options.set("estimate_mode", or_null(estimate_mode));
    }
    if !options.has("fee_rate") {
        options.set("fee_rate", or_null(fee_rate));
    } else if fee_rate.is_some() {
        return Err(invalid_parameter(
            "Pass the fee_rate either as an argument, or in the options object, but not both",
        ));
    }
    let has_mode = options
        .get("estimate_mode")
        .is_some_and(|mode| mode.as_str() != Some("unset"));
    if options.get("conf_target").is_some() && !has_mode {
        return Err(invalid_parameter("Specify estimate_mode"));
    }
    refuse_renamed_options(&options)?;
    Ok(options)
}

fn refuse_renamed_options(options: &CallOptions) -> Result<(), RpcError> {
    match RENAMED_OPTIONS.iter().find(|(name, _)| options.has(name)) {
        Some((_, advice)) => Err(invalid_parameter(advice)),
        None => Ok(()),
    }
}

/// The fee the options ask.
pub(super) fn fee_choice_of(options: &CallOptions) -> FeeChoice<'_> {
    FeeChoice {
        conf_target: options.get("conf_target"),
        estimate_mode: options.get("estimate_mode"),
        fee_rate: options.get("fee_rate"),
    }
}
