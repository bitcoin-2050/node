//! `logging`: the debug categories, turned on and off while the node runs.

use serde_json::Value;

use crate::logging::{CategorySwitch, LogCategory, enabled_categories, turn_category};
use crate::rpc::answers::{boolean, map};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};

/// The words that name every category at once.
const EVERY_CATEGORY: [&str; 3] = ["", "1", "all"];

const LOGGING_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "include",
        ParamType::List(shared_params::TEXTS),
        "The categories to turn on.",
    ),
    ParamSpec::optional(
        "exclude",
        ParamType::List(shared_params::TEXTS),
        "The categories to turn off.",
    ),
];

/// `logging`.
pub const LOGGING: MethodSpec = MethodSpec {
    name: "logging",
    category: Category::Control,
    params: &LOGGING_PARAMS,
    answers: &[map("", &boolean("", ""), "")],
    summary: "Tells which categories the log follows, and turns some on or off.\nWith nothing given, nothing changes.\nWhat \"include\" turns on, \"exclude\" may turn off after it.\n\"all\" and \"1\" are every category.",
    handler: logging,
};

fn logging(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    turn_those_of(scope, 0, CategorySwitch::Enable)?;
    turn_those_of(scope, 1, CategorySwitch::Silence)?;
    let enabled = enabled_categories();
    let mut answer = JsonObject::new();
    for category in LogCategory::in_alphabetical_order() {
        answer.push(category.name(), Json::Bool(enabled.contains(category)));
    }
    Ok(Json::Object(answer))
}

/// Turns the categories of the list at `position`, one after the other: those before a word that names
/// none stay turned.
fn turn_those_of(
    scope: &CallScope<'_>,
    position: usize,
    switch: CategorySwitch,
) -> Result<(), RpcError> {
    let Some(Value::Array(names)) = scope.params.get(position) else {
        return Ok(());
    };
    for given in names {
        let name = given.as_str().ok_or_else(|| type_error(given, "string"))?;
        if EVERY_CATEGORY.contains(&name) {
            for category in LogCategory::ALL {
                turn_category(category, switch);
            }
            continue;
        }
        let category = LogCategory::from_name(name).ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                &format!("unknown logging category {name}"),
            )
        })?;
        turn_category(category, switch);
    }
    Ok(())
}
