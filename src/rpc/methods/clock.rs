//! `setmocktime`: the time of the day, set by hand on regtest.

use std::time::Duration;

use crate::clock;
use crate::rpc::answers::NOTHING;
use crate::rpc::json::Json;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::{LocalRequest, RequestFailure};

const SET_MOCK_TIME_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "timestamp",
    ParamType::Number,
    "The time in seconds since 1970, or 0 to go back to the time of the system.",
)];

/// `setmocktime`.
pub const SET_MOCK_TIME: MethodSpec = MethodSpec {
    name: "setmocktime",
    category: Category::Hidden,
    params: &SET_MOCK_TIME_PARAMS,
    answers: &[NOTHING],
    summary: "Gives the node another time than that of the machine (regtest only).",
    handler: setmocktime,
};

const MOCK_SCHEDULER_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "delta_time",
    ParamType::Number,
    "By how many seconds.",
)];
/// The longest a call has the delays pass, in seconds.
const LONGEST_FORWARD_SECONDS: i64 = 3_600;

/// `mockscheduler`.
pub const MOCK_SCHEDULER: MethodSpec = MethodSpec {
    name: "mockscheduler",
    category: Category::Hidden,
    params: &MOCK_SCHEDULER_PARAMS,
    answers: &[NOTHING],
    summary: "Runs now what the node planned for later (regtest only).",
    handler: mockscheduler,
};

/// What the node does from time to time is done as if so many seconds had passed.
fn mockscheduler(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    if !scope.context.chain_name().is_regtest() {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "mockscheduler is for regression testing (-regtest mode) only",
        ));
    }
    let seconds = scope.params.wide_integer_or(0, 0)?;
    let allowed = 1..=LONGEST_FORWARD_SECONDS;
    let Some(seconds) = u64::try_from(seconds)
        .ok()
        .filter(|_| allowed.contains(&seconds))
    else {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "delta_time must be between 1 and 3600 seconds (1 hr)",
        ));
    };
    clock::pass_over(Duration::from_secs(seconds));
    wake_the_node(scope);
    Ok(Json::Null)
}

/// What the node was waiting for may be due: it looks now rather than at the end of its wait, and has done it all once
/// the call is answered. Without a follower, it waits for a peer and nothing else.
fn wake_the_node(scope: &CallScope<'_>) {
    let requests = &scope.context.requests;
    let is_told = requests.send(LocalRequest::ClockMoved);
    // Any question will do: it is answered after the turn that the clock moved by hand began.
    let answered = is_told.and_then(|()| {
        requests
            .ask_at_once(|reply| LocalRequest::LocalServices { reply })
            .map(drop)
    });
    match answered {
        Ok(()) | Err(RequestFailure::WarmingUp | RequestFailure::ShutDown) => {}
    }
}

/// Every other chain refuses: its blocks are judged by the time they say, and a clock set by hand
/// would make the node refuse those of today or take those of tomorrow.
fn setmocktime(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    if !scope.context.chain_name().is_regtest() {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "setmocktime is for regression testing (-regtest mode) only",
        ));
    }
    let given = scope
        .params
        .wide_integer_or(0, i64::from(clock::FOLLOWS_THE_SYSTEM))?;
    // A block writes its time in 32 bits.
    let seconds = u32::try_from(given).map_err(|_| {
        RpcError::new(
            RpcErrorCode::InvalidParameter,
            &format!(
                "Mocktime must be in the range [0, {}], not {given}.",
                u32::MAX
            ),
        )
    })?;
    clock::set_by_hand(seconds);
    wake_the_node(scope);
    Ok(Json::Null)
}
