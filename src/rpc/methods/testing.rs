//! The commands made for tests and for those who write a client: `echo`, `echojson`, `echoipc`; the one
//! that is gone, `generate`; and `getmemoryinfo`.

use crate::rpc::answers::{Answer, NEVER, anything, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};

/// The word that asks for the report of an internal error.
const TRIGGER_WORD: &str = "trigger_internal_bug";
/// Where it is read.
const TRIGGER_POSITION: usize = 9;

const ECHO_PARAMS: [ParamSpec; 10] = [
    ParamSpec::optional("arg0", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg1", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg2", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg3", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg4", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg5", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg6", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg7", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg8", ParamType::UncheckedText, ""),
    ParamSpec::optional("arg9", ParamType::UncheckedText, ""),
];
const ECHO_IPC_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "arg",
    ParamType::String,
    "What to give back.",
)];
const MEMORY_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "mode",
    ParamType::String,
    "\"stats\" for how much memory the node keeps for secrets; \"mallocinfo\" is not available.",
)
.or_value("\"stats\"")];
const ECHO_SUMMARY: &str = "Gives back what it was given. For tests.\n\nThe two differ in the client alone: echojson reads its arguments as JSON, echo takes them as they are written.";

const GETMEMORYINFO_ANSWERS: &[Answer] = &[
    object(
        "",
        &[&[object(
            "locked",
            &[&[
                number("used", "How many bytes are used."),
                number("free", "How many bytes are free."),
                number("total", "How many in all."),
                number("locked", "How many bytes never go to the disk."),
                number("chunks_used", "How many pieces are used."),
                number("chunks_free", "How many pieces are free."),
            ]],
            "The memory that holds the secrets.",
        )]],
        "",
    )
    .when("mode is \"stats\""),
    text("", "What the allocator says of itself, in XML.").when("mode is \"mallocinfo\""),
];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "echo",
        category: Category::Hidden,
        params: &ECHO_PARAMS,
        answers: &[anything("", "The arguments, as they were given.")],
        summary: ECHO_SUMMARY,
        handler: echo,
    },
    MethodSpec {
        name: "echojson",
        category: Category::Hidden,
        params: &ECHO_PARAMS,
        answers: &[anything("", "The arguments, as they were given.")],
        summary: ECHO_SUMMARY,
        handler: echo,
    },
    MethodSpec {
        name: "echoipc",
        category: Category::Hidden,
        params: &ECHO_IPC_PARAMS,
        answers: &[text("", "The text given.")],
        summary: "Gives back what it was given, through another process when there is one.\nFor tests.",
        handler: echoipc,
    },
    MethodSpec {
        name: "generate",
        category: Category::Hidden,
        params: &[],
        answers: &[NEVER],
        summary: "has been replaced by the -generate cli option. Refer to -help for more information.",
        handler: generate,
    },
    MethodSpec {
        name: "getmemoryinfo",
        category: Category::Control,
        params: &MEMORY_PARAMS,
        answers: GETMEMORYINFO_ANSWERS,
        summary: "Tells how much memory the node keeps for secrets.",
        handler: getmemoryinfo,
    },
];

fn echo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let asks_for_a_bug = scope
        .params
        .get(TRIGGER_POSITION)
        .is_some_and(|value| value.as_str() == Some(TRIGGER_WORD));
    if asks_for_a_bug {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            &format!("Internal bug detected: {TRIGGER_WORD}"),
        ));
    }
    let values = serde_json::to_string(scope.params.values())
        .map_err(|error| RpcError::new(RpcErrorCode::InternalError, &error.to_string()))?;
    Ok(Json::verbatim(values))
}

fn echoipc(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    Ok(Json::string(scope.params.string(0)?))
}

fn generate(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    Err(RpcError::new(
        RpcErrorCode::MethodNotFound,
        &scope.table.help(Some("generate")),
    ))
}

/// The members of `stats` count the memory that the system was asked never to write to the disk. The
/// node asks for none, so each is 0: its keys are erased as soon as they have served.
fn getmemoryinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let refused = |message: &str| RpcError::new(RpcErrorCode::InvalidParameter, message);
    let mode = match scope.params.get(0) {
        Some(_) => scope.params.string(0)?,
        None => "stats",
    };
    match mode {
        "stats" => {}
        "mallocinfo" => return Err(refused("mallocinfo mode not available")),
        other => return Err(refused(&format!("unknown mode {other}"))),
    }
    let mut locked = JsonObject::new();
    for name in [
        "used",
        "free",
        "total",
        "locked",
        "chunks_used",
        "chunks_free",
    ] {
        locked.push(name, Json::unsigned(0));
    }
    let mut answer = JsonObject::new();
    answer.push("locked", Json::Object(locked));
    Ok(Json::Object(answer))
}
