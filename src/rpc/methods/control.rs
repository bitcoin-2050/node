//! The `control` methods.

use super::warmup_of;
use crate::rpc::answers::{Answer, anything, list, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, Standing};
use crate::rpc::protocol::RpcError;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::LocalRequest;

/// What `stop` answers, after the name of the node.
pub const STOP_ANSWER: &str = "Bitcoin 2050 stopping";
/// The command that stops the node.
pub(crate) const STOP_METHOD: &str = "stop";

/// What `help` is asked, in the place of a command, by who writes a client: how to read each argument.
const EVERY_CONVERSION: &str = "dump_all_command_conversions";

const NO_PARAMS: [ParamSpec; 0] = [];
const HELP_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "command",
    ParamType::String,
    "A command; without it, all of them are listed.",
)
.or_else_told("all of them")];
const STOP_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "wait",
    ParamType::Number,
    "how long to wait in ms (for tests, ignored)",
)
.standing(Standing::Hidden)];

const HELP_ANSWERS: &[Answer] = &[
    text("", "The help.").when("a command is asked for, or none"),
    anything("", "The help.").when("the way each argument is read is asked for"),
];

const GETRPCINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        list(
            "active_commands",
            &[object(
                "",
                &[&[
                    text("method", "The command."),
                    number("duration", "For how long it has run, in microseconds."),
                ]],
                "",
            )],
            "The calls that run now, this one included.",
        ),
        text("logpath", "Where the log is written."),
    ]],
    "",
)];

/// The methods of this category.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "help",
        category: Category::Control,
        params: &HELP_PARAMS,
        answers: HELP_ANSWERS,
        summary: "Lists the commands, or tells all about one.",
        handler: help,
    },
    MethodSpec {
        name: STOP_METHOD,
        category: Category::Control,
        params: &STOP_PARAMS,
        answers: &[text("", "What the node says as it stops.")],
        summary: "Request a graceful shutdown of the node.",
        handler: stop,
    },
    MethodSpec {
        name: "uptime",
        category: Category::Control,
        params: &NO_PARAMS,
        answers: &[number("", "How many seconds the node has run.")],
        summary: "Tells how long the node has run, in seconds.",
        handler: uptime,
    },
    MethodSpec {
        name: "getrpcinfo",
        category: Category::Control,
        params: &NO_PARAMS,
        answers: GETRPCINFO_ANSWERS,
        summary: "Tells which calls run now, and where the log is.",
        handler: getrpcinfo,
    },
];

/// `getrpcinfo`: the calls running, each with its time so far in microseconds, this one included,
/// then the log's path.
#[expect(
    clippy::unnecessary_wraps,
    reason = "every method handler has the table's signature, which may fail"
)]
fn getrpcinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let mut active_commands = Vec::new();
    for call in scope.context.active_calls.running() {
        let duration_microseconds =
            u64::try_from(call.started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut entry = JsonObject::new();
        entry.push("method", Json::string(call.method));
        entry.push("duration", Json::unsigned(duration_microseconds));
        active_commands.push(Json::Object(entry));
    }
    let mut object = JsonObject::new();
    object.push("active_commands", Json::Array(active_commands));
    object.push(
        "logpath",
        Json::String(scope.context.log_path.display().to_string()),
    );
    Ok(Json::Object(object))
}

fn help(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let command = match scope.params.get(0) {
        Some(_) => Some(scope.params.string(0)?),
        None => None,
    };
    if command == Some(EVERY_CONVERSION) {
        return Ok(scope.table.argument_conversions());
    }
    Ok(Json::String(scope.table.help(command)))
}

/// `stop`: the follower shuts down as at the end of its run (the state written, the storage
/// flushed), then the servers stop.
fn stop(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    scope.context.request_stop();
    scope
        .context
        .requests
        .send(LocalRequest::Stop)
        .map_err(warmup_of)?;
    // At once: the follower may be waiting for a wallet that reads old blocks.
    scope.context.chain.announce_shutdown();
    Ok(Json::string(STOP_ANSWER))
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "every method handler has the signature of the method table, which may fail"
)]
fn uptime(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    Ok(Json::unsigned(scope.context.started_at.elapsed().as_secs()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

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

    #[test]
    fn passing_uptime_counts_seconds_since_start() {
        let context = RpcContext::for_tests();
        assert_eq!(call(&context, "uptime", json!([])), Ok(Json::unsigned(0)));
    }

    /// Whoever writes a client asks how to read each argument: under each of its names, and those that may be named alone too.
    #[test]
    fn passing_help_tells_how_each_argument_is_read() {
        let context = RpcContext::for_tests();

        let told = call(&context, "help", json!(["dump_all_command_conversions"])).unwrap();
        let told: Vec<serde_json::Value> = serde_json::from_str(&told.to_compact_string()).unwrap();

        for line in [
            json!(["getblock", 0, "blockhash", true]),
            json!(["getblock", 1, "verbosity", false]),
            json!(["getblock", 1, "verbose", false]),
            json!(["send", 4, "add_inputs", false]),
            json!(["setmocktime", 0, "timestamp", false]),
        ] {
            assert!(told.contains(&line), "{line}");
        }
    }

    #[test]
    fn breaking_help_on_a_number_is_a_type_error() {
        let context = RpcContext::for_tests();
        let error = call(&context, "help", json!([3])).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::TypeError);
    }

    #[test]
    fn neutral_help_on_an_unknown_command_is_an_answer_not_an_error() {
        let context = RpcContext::for_tests();
        assert_eq!(
            call(&context, "help", json!(["nosuch"])),
            Ok(Json::string("help: unknown command: nosuch"))
        );
    }

    #[test]
    fn inverse_stop_marks_the_node_stopping_even_when_the_follower_is_gone() {
        let context = RpcContext::for_tests();
        let answer = call(&context, "stop", json!([]));
        assert!(context.is_stop_requested());
        assert_eq!(answer.unwrap_err().code, RpcErrorCode::ClientNotConnected);
    }

    /// A second `stop`, sent because the first seems to take long, is told that it is under way.
    #[test]
    fn breaking_a_call_to_a_node_that_stops_says_that_it_stops() {
        let context = RpcContext::for_tests();
        context.requests.detach();
        let before = call(&context, "stop", json!([])).unwrap_err();
        context.chain.announce_shutdown();

        let after = call(&context, "stop", json!([])).unwrap_err();

        assert_eq!(before.message, "Synchronizing the chain with the peers...");
        assert_eq!(after.message, "Shutting down...");
    }

    #[test]
    fn derived_help_lists_every_category_in_the_order() {
        let context = RpcContext::for_tests();
        let listing = call(&context, "help", json!([]))
            .unwrap()
            .to_compact_string();
        let order = [
            "== Blockchain ==",
            "== Control ==",
            "== Mining ==",
            "== Network ==",
            "== Rawtransactions ==",
            "== Util ==",
            "== Zmq ==",
        ];
        let mut last = 0;
        for heading in order {
            let position = listing.find(heading).unwrap();
            assert!(position >= last, "{heading}");
            last = position;
        }
    }
}
