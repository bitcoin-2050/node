//! An object a caller gives: its members checked against those a method knows, and written back.

use serde_json::{Map, Value};

use super::json::{Json, JsonObject};
use super::protocol::{RpcError, RpcErrorCode, type_name};

/// Whether a member may be left out, or null.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Nulls {
    Allowed,
    Refused,
}

/// The type of a member that whoever reads it checks, such as an amount: a number or a string.
pub(crate) const ANY_TYPE: &str = "any";

/// Checks that each member of `known`, `(name, type)` in the order of the names, has its type, and
/// that `members` has no other.
///
/// # Errors
///
/// [`RpcErrorCode::TypeError`], with the member at fault.
pub(crate) fn check_members(
    members: &Map<String, Value>,
    known: &[(&str, &str)],
    nulls: Nulls,
) -> Result<(), RpcError> {
    check_known_members(members, known, nulls)?;
    for name in members.keys() {
        if !known.iter().any(|(known_name, _type)| known_name == name) {
            return refused(&format!("Unexpected key {name}"));
        }
    }
    Ok(())
}

/// [`check_members`] where a member that is not in `known` is left to whoever reads it.
///
/// # Errors
///
/// [`RpcErrorCode::TypeError`], with the member at fault.
pub(crate) fn check_known_members(
    members: &Map<String, Value>,
    known: &[(&str, &str)],
    nulls: Nulls,
) -> Result<(), RpcError> {
    for (name, expected) in known {
        let given = members.get(*name).unwrap_or(&Value::Null);
        if given.is_null() && nulls == Nulls::Refused {
            return refused(&format!("Missing {name}"));
        }
        let actual = type_name(given);
        let is_checked = !given.is_null() && *expected != ANY_TYPE;
        if is_checked && actual != *expected {
            return refused(&format!(
                "JSON value of type {actual} for field {name} is not of expected type {expected}"
            ));
        }
    }
    Ok(())
}

fn refused(message: &str) -> Result<(), RpcError> {
    Err(RpcError::new(RpcErrorCode::TypeError, message))
}

/// A value received, as the node writes it back.
pub(crate) fn json_of(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(flag) => Json::Bool(*flag),
        Value::Number(number) => Json::verbatim(number.to_string()),
        Value::String(text) => Json::string(text),
        Value::Array(items) => Json::Array(items.iter().map(json_of).collect()),
        Value::Object(members) => {
            let mut object = JsonObject::new();
            for (name, member) in members {
                object.push(name, json_of(member));
            }
            Json::Object(object)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const KNOWN: [(&str, &str); 2] = [("txid", "string"), ("vout", "number")];

    fn check(members: &Value, nulls: Nulls) -> Result<(), RpcError> {
        check_members(members.as_object().unwrap(), &KNOWN, nulls)
    }

    fn refusal(message: &str) -> Result<(), RpcError> {
        Err(RpcError::new(RpcErrorCode::TypeError, message))
    }

    #[test]
    fn passing_the_members_known_are_taken() {
        let whole = json!({"vout": 1, "txid": "ab"});

        assert_eq!(check(&whole, Nulls::Refused), Ok(()));
    }

    #[test]
    fn breaking_a_member_unknown_or_of_another_type_is_named() {
        assert_eq!(
            check(&json!({"txid": "ab", "vout": "1"}), Nulls::Refused),
            refusal("JSON value of type string for field vout is not of expected type number")
        );
        assert_eq!(
            check(
                &json!({"txid": "ab", "vout": 1, "colour": 2}),
                Nulls::Refused
            ),
            refusal("Unexpected key colour")
        );
        assert_eq!(
            check(&json!({"vout": 1}), Nulls::Refused),
            refusal("Missing txid")
        );
    }

    #[test]
    fn neutral_a_member_left_out_is_no_fault_where_nulls_are_allowed() {
        assert_eq!(check(&json!({}), Nulls::Allowed), Ok(()));
        assert_eq!(check(&json!({"txid": null}), Nulls::Allowed), Ok(()));
    }

    #[test]
    fn inverse_a_value_is_written_back_as_it_was_read() {
        let text = r#"{"b":[1,-2.50,null,true],"a":{"text":"é"}}"#;
        let read: Value = serde_json::from_str(text).unwrap();

        assert_eq!(json_of(&read).to_compact_string(), read.to_string());
    }

    /// Several faults: the first member at fault, in the order of the names, is the one told.
    #[test]
    fn derived_the_first_fault_is_the_one_told() {
        assert_eq!(
            check(&json!({"txid": 5, "vout": "1", "x": 0}), Nulls::Refused),
            refusal("JSON value of type number for field txid is not of expected type string")
        );
    }
}
