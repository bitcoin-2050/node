//! What each user may call (`-rpcwhitelist`, `-rpcwhitelistdefault`): the calls outside a user's
//! list are answered 403, and nothing of a batch that holds one runs.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::protocol::{RpcError, RpcErrorCode};

/// What stands between two methods of a list.
const SEPARATORS: [char; 2] = [',', ' '];
/// What stands between a user and the methods of the user.
const USER_END: char = ':';

/// The methods each user may call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedMethods {
    lists: HashMap<String, HashSet<String>>,
    unlisted_users: UnlistedUsers,
}

/// What a user without a list may call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum UnlistedUsers {
    #[default]
    CallAnything,
    CallNothing,
}

/// Why a request is not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallRefusal {
    /// Its user may not call it: 403, without a word more.
    Forbidden,
    /// It cannot be told what it calls.
    Unreadable(RpcError),
}

impl AllowedMethods {
    /// The lists of `values`, `<user>:<method>,<method>…`: two lists of one user leave what is in
    /// both. A user without a list may call nothing as soon as there is one list, unless
    /// `restricts_unlisted_users` says otherwise.
    #[must_use]
    pub fn of_options(values: &[String], restricts_unlisted_users: Option<bool>) -> AllowedMethods {
        let mut lists: HashMap<String, HashSet<String>> = HashMap::new();
        for value in values {
            let Some((user, methods)) = value.split_once(USER_END) else {
                lists.entry(value.clone()).or_default();
                continue;
            };
            let named: HashSet<String> = methods.split(SEPARATORS).map(str::to_owned).collect();
            lists
                .entry(user.to_owned())
                .and_modify(|allowed| allowed.retain(|method| named.contains(method)))
                .or_insert(named);
        }
        let unlisted_users = if restricts_unlisted_users.unwrap_or(!values.is_empty()) {
            UnlistedUsers::CallNothing
        } else {
            UnlistedUsers::CallAnything
        };
        AllowedMethods {
            lists,
            unlisted_users,
        }
    }

    /// Refuses `request`, a call or a batch, when `user` may not run all of it.
    ///
    /// # Errors
    ///
    /// [`CallRefusal`].
    pub fn check(&self, user: &str, request: &Value) -> Result<(), CallRefusal> {
        let Some(allowed) = self.lists.get(user) else {
            return self.check_unlisted(user);
        };
        match request {
            Value::Array(calls) => calls
                .iter()
                .try_for_each(|call| check_call_of_a_batch(user, allowed, call)),
            Value::Object(call) => match call.get("method") {
                Some(Value::String(method)) => check_method(user, allowed, method),
                // Refused where the call is read, with what is wrong in it.
                _ => Ok(()),
            },
            // As above.
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
        }
    }

    fn check_unlisted(&self, user: &str) -> Result<(), CallRefusal> {
        match self.unlisted_users {
            UnlistedUsers::CallAnything => Ok(()),
            UnlistedUsers::CallNothing => {
                crate::log_warning!("-rpcwhitelist gives no command to {user}");
                Err(CallRefusal::Forbidden)
            }
        }
    }
}

/// A batch is read here before any of its calls: one that names no method refuses them all.
fn check_call_of_a_batch(
    user: &str,
    allowed: &HashSet<String>,
    call: &Value,
) -> Result<(), CallRefusal> {
    let Value::Object(call) = call else {
        let error = RpcError::new(RpcErrorCode::InvalidRequest, "Invalid Request object");
        return Err(CallRefusal::Unreadable(error));
    };
    match call.get("method").unwrap_or(&Value::Null) {
        Value::String(method) => check_method(user, allowed, method),
        other => {
            let message = format!(
                "JSON value of type {} is not of expected type string",
                type_name_of(other)
            );
            let error = RpcError::new(RpcErrorCode::ParseError, &message);
            Err(CallRefusal::Unreadable(error))
        }
    }
}

fn check_method(user: &str, allowed: &HashSet<String>, method: &str) -> Result<(), CallRefusal> {
    if allowed.contains(method) {
        return Ok(());
    }
    crate::log_warning!("RPC User {user} not allowed to call method {method}");
    Err(CallRefusal::Forbidden)
}

fn type_name_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{AllowedMethods, CallRefusal};
    use crate::rpc::protocol::RpcErrorCode;

    fn lists(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn reader() -> AllowedMethods {
        AllowedMethods::of_options(&lists(&["reader:getblockcount,uptime"]), None)
    }

    #[test]
    fn passing_a_user_calls_what_the_list_names() {
        let allowed = reader();

        let alone = json!({"method": "uptime"});
        let batch = json!([{"method": "uptime"}, {"method": "getblockcount"}]);
        assert_eq!(allowed.check("reader", &alone), Ok(()));
        assert_eq!(allowed.check("reader", &batch), Ok(()));
    }

    #[test]
    fn breaking_a_call_outside_the_list_is_forbidden() {
        let allowed = reader();

        let alone = json!({"method": "stop"});
        let batch = json!([{"method": "uptime"}, {"method": "stop"}]);
        let shouted = json!({"method": "UPTIME"});
        for request in [alone, batch, shouted] {
            let refusal = allowed.check("reader", &request);
            assert_eq!(refusal, Err(CallRefusal::Forbidden), "{request}");
        }
    }

    #[test]
    fn breaking_a_batch_that_names_no_method_runs_none_of_it() {
        let allowed = reader();
        let refusal_of = |request| match allowed.check("reader", &request) {
            Err(CallRefusal::Unreadable(error)) => (error.code, error.message),
            other => panic!("{other:?}"),
        };

        let cases = [
            (
                json!([{"method": "uptime"}, 5]),
                RpcErrorCode::InvalidRequest,
                "Invalid Request object",
            ),
            (
                json!([{"method": "uptime"}, {"method": 7}]),
                RpcErrorCode::ParseError,
                "JSON value of type number is not of expected type string",
            ),
            (
                json!([{}]),
                RpcErrorCode::ParseError,
                "JSON value of type null is not of expected type string",
            ),
        ];
        for (request, code, message) in cases {
            assert_eq!(refusal_of(request), (code, message.to_owned()));
        }
    }

    #[test]
    fn neutral_without_a_list_everyone_calls_anything() {
        let allowed = AllowedMethods::of_options(&[], None);

        assert_eq!(allowed.check("anyone", &json!({"method": "stop"})), Ok(()));
        assert_eq!(allowed, AllowedMethods::default());
    }

    #[test]
    fn inverse_a_user_without_a_list_is_as_the_default_says() {
        let one_list = lists(&["reader:uptime"]);
        let call = json!({"method": "uptime"});
        let of_a_stranger = |values: &[String], default| {
            AllowedMethods::of_options(values, default).check("stranger", &call)
        };

        assert_eq!(of_a_stranger(&one_list, None), Err(CallRefusal::Forbidden));
        assert_eq!(of_a_stranger(&one_list, Some(false)), Ok(()));
        assert_eq!(of_a_stranger(&[], Some(true)), Err(CallRefusal::Forbidden));
    }

    #[test]
    fn derived_two_lists_of_one_user_leave_what_is_in_both() {
        let values = lists(&[
            "reader:uptime,getblockcount, getblockhash",
            "reader:getblockcount stop",
            "silent",
        ]);
        let allowed = AllowedMethods::of_options(&values, None);
        let may =
            |user: &str, method: &str| allowed.check(user, &json!({ "method": method })).is_ok();

        assert!(may("reader", "getblockcount"));
        assert!(!may("reader", "uptime"));
        assert!(!may("reader", "stop"));
        assert!(!may("silent", "getblockcount"));
    }
}
