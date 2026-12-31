//! The `zmq` method: the active publishers, their topic, address and high-water mark.

use crate::rpc::answers::{Answer, list, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::ParamSpec;
use crate::rpc::protocol::RpcError;
use crate::rpc::table::{CallScope, Category, MethodSpec};

const NO_PARAMS: [ParamSpec; 0] = [];

const GETZMQNOTIFICATIONS_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            text("type", "What is published."),
            text("address", "Where it is published."),
            number(
                "hwm",
                "How many messages wait for a slow reader before the next ones are lost.",
            ),
        ]],
        "",
    )],
    "",
)];

/// The methods of this category.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "getzmqnotifications",
    category: Category::Zmq,
    params: &NO_PARAMS,
    answers: GETZMQNOTIFICATIONS_ANSWERS,
    summary: "Returns information about the active ZMQ notifications.",
    handler: getzmqnotifications,
}];

#[expect(
    clippy::unnecessary_wraps,
    reason = "every method handler has the signature of the method table, which may fail"
)]
fn getzmqnotifications(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let mut publishers = Vec::with_capacity(scope.context.zmq_publishers.len());
    for publisher in &scope.context.zmq_publishers {
        let mut object = JsonObject::new();
        object.push("type", Json::String(publisher.notification.clone()));
        object.push("address", Json::String(publisher.address.clone()));
        object.push("hwm", Json::unsigned(publisher.high_water_mark));
        publishers.push(Json::Object(object));
    }
    Ok(Json::Array(publishers))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::rpc::context::{RpcContext, ZmqPublisherFacts};
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall, RpcErrorCode};
    use crate::rpc::table::MethodTable;

    fn call(
        context: &RpcContext,
        params: serde_json::Value,
    ) -> Result<String, crate::rpc::protocol::RpcError> {
        let call = RpcCall {
            call_id: None,
            method: "getzmqnotifications".to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard()
            .execute(context, &call)
            .map(|json| json.to_compact_string())
    }

    fn hashblock() -> ZmqPublisherFacts {
        ZmqPublisherFacts {
            notification: "pubhashblock".to_owned(),
            address: "tcp://127.0.0.1:28332".to_owned(),
            high_water_mark: 1_000,
        }
    }

    #[test]
    fn passing_a_publisher_is_listed() {
        let mut context = RpcContext::for_tests();
        context.zmq_publishers.push(hashblock());
        assert_eq!(
            call(&context, json!([])).unwrap(),
            "[{\"type\":\"pubhashblock\",\"address\":\"tcp://127.0.0.1:28332\",\"hwm\":1000}]"
        );
    }

    #[test]
    fn breaking_a_parameter_is_refused_with_the_help() {
        let context = RpcContext::for_tests();
        assert_eq!(
            call(&context, json!([1])).unwrap_err().code,
            RpcErrorCode::MiscError
        );
    }

    #[test]
    fn neutral_no_publisher_is_an_empty_list() {
        let context = RpcContext::for_tests();
        assert_eq!(call(&context, json!([])).unwrap(), "[]");
    }

    #[test]
    fn inverse_publishers_keep_their_order() {
        let mut context = RpcContext::for_tests();
        let mut rawtx = hashblock();
        rawtx.notification = "pubrawtx".to_owned();
        context.zmq_publishers.push(hashblock());
        context.zmq_publishers.push(rawtx);
        let listed = call(&context, json!([])).unwrap();
        assert!(listed.find("pubhashblock").unwrap() < listed.find("pubrawtx").unwrap());
    }

    #[test]
    fn derived_named_parameters_are_refused_by_name() {
        let context = RpcContext::for_tests();
        let error = call(&context, json!({"nothing": 1})).unwrap_err();
        assert_eq!(error.message, "Unknown named parameter nothing");
    }
}
