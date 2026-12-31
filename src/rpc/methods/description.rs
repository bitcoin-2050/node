//! The interface described for the programs that write a client: `getopenrpcinfo`, `rpc.discover`.
//! The document follows `OpenRPC`, and says of each command its name, its parameters and what it answers.

use crate::rpc::answers::{Answer, AnswerKind, anything, boolean, list, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{Fallback, ParamSpec, ParamType, Presence, Standing};
use crate::rpc::protocol::RpcError;
use crate::rpc::table::{CallScope, Category, MethodSpec, MethodTable};

/// The version of the `OpenRPC` specification that the document follows.
const OPENRPC_VERSION: &str = "1.4.1";
/// The bytes written in hexadecimal, as JSON Schema tells them.
const HEX_PATTERN: &str = "^([0-9a-fA-F]{2})*$";

const PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "show_hidden",
    ParamType::Bool,
    "Whether the commands and the parameters that are for tests are described too.",
)
.or_value("false")];

/// A parameter, as the document describes it.
const PARAMETER: &[Answer] = &[
    text("name", "The parameter."),
    boolean("required", "Whether it has to be given."),
    anything("schema", "What it is, as a JSON Schema."),
    text("description", "What it is for.").if_any(),
    list("x-bitcoin-aliases", &[text("", "")], "Its other names.").if_any(),
    boolean(
        "x-bitcoin-placeholder",
        "true for one that no longer does anything.",
    )
    .if_any(),
];

/// A command, as the document describes it.
const METHOD: &[Answer] = &[
    text("name", "The command."),
    text("description", "What it does."),
    list("params", &[object("", &[PARAMETER], "")], "What it takes."),
    object(
        "result",
        &[&[
            text("name", "Always \"result\"."),
            anything(
                "schema",
                "What it answers, as a JSON Schema; an amount in BTC says so in \"x-bitcoin-unit\".",
            ),
        ]],
        "What it answers.",
    ),
    text("x-bitcoin-category", "The group that the help shows it in."),
];

/// The parts of the document.
const DOCUMENT: &[Answer] = &[
    text("openrpc", "The version of OpenRPC."),
    object(
        "info",
        &[&[
            text("title", "The name of the interface."),
            text("version", "The version of the node."),
            text("description", "What the document is made from."),
        ]],
        "What the document describes.",
    ),
    list("methods", &[object("", &[METHOD], "")], "The commands."),
];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getopenrpcinfo",
        category: Category::Control,
        params: &PARAMS,
        answers: &[object("", &[DOCUMENT], "")],
        summary: "Describes the commands of the node for a program, in the form of OpenRPC.",
        handler: getopenrpcinfo,
    },
    MethodSpec {
        name: "rpc.discover",
        category: Category::Control,
        params: &[],
        answers: &[object("", &[DOCUMENT], "")],
        summary: "Describes the commands of the node for a program, under the name that OpenRPC gives to this.",
        handler: discover,
    },
];

/// Whether the commands that `help` does not list are described.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HiddenCommands {
    Described,
    LeftOut,
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "every method handler has the signature of the method table, which may fail"
)]
fn discover(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    Ok(document(scope.table, HiddenCommands::LeftOut))
}

fn getopenrpcinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let hidden = if scope.params.bool_or(0, false)? {
        HiddenCommands::Described
    } else {
        HiddenCommands::LeftOut
    };
    Ok(document(scope.table, hidden))
}

fn document(table: &MethodTable, hidden: HiddenCommands) -> Json {
    let mut described: Vec<&MethodSpec> = table
        .methods()
        .iter()
        .filter(|method| method.category != Category::Hidden || hidden == HiddenCommands::Described)
        .collect();
    described.sort_unstable_by_key(|method| method.name);
    let mut info = JsonObject::new();
    info.push("title", Json::string("Bitcoin 2050 JSON-RPC"));
    let version = concat!("v", env!("CARGO_PKG_VERSION"));
    info.push("version", Json::string(version));
    let description = "Made from the commands of the node.";
    info.push("description", Json::string(description));
    let mut document = JsonObject::new();
    document.push("openrpc", Json::string(OPENRPC_VERSION));
    document.push("info", Json::Object(info));
    let methods = described
        .into_iter()
        .map(|method| method_json(method, hidden))
        .collect();
    document.push("methods", Json::Array(methods));
    Json::Object(document)
}

fn method_json(method: &MethodSpec, hidden: HiddenCommands) -> Json {
    let mut result = JsonObject::new();
    result.push("name", Json::string("result"));
    result.push("schema", answers_schema(method.answers));
    let mut described = JsonObject::new();
    described.push("name", Json::string(method.name));
    described.push("description", Json::string(method.summary));
    let params = method
        .params
        .iter()
        .filter(|param| param.standing != Standing::Hidden || hidden == HiddenCommands::Described)
        .map(|param| param_json(param, method.params));
    described.push("params", Json::Array(params.collect()));
    described.push("result", Json::Object(result));
    described.push("x-bitcoin-category", Json::string(method.category.name()));
    Json::Object(described)
}

/// A parameter of a call that takes `positional`.
fn param_json(param: &ParamSpec, positional: &[ParamSpec]) -> Json {
    let mut described = JsonObject::new();
    described.push("name", Json::string(param.first_name()));
    let is_required = param.presence == Presence::Required;
    described.push("required", Json::Bool(is_required));
    let schema = param_schema(param, positional);
    described.push("schema", Json::Object(schema));
    let aliases: Vec<Json> = param.names.split('|').skip(1).map(Json::string).collect();
    if !aliases.is_empty() {
        described.push("x-bitcoin-aliases", Json::Array(aliases));
    }
    if param.standing == Standing::Placeholder {
        described.push("x-bitcoin-placeholder", Json::Bool(true));
    }
    push_description(&mut described, param.description);
    Json::Object(described)
}

fn push_description(described: &mut JsonObject, description: &str) {
    if !description.is_empty() {
        described.push("description", Json::string(description));
    }
}

/// What `param` is, and what it is worth when it is left out.
fn param_schema(param: &ParamSpec, positional: &[ParamSpec]) -> JsonObject {
    let mut schema = schema_of(param.kind, positional);
    match param.fallback {
        Fallback::Untold => {}
        Fallback::Value(value) => schema.push("default", Json::verbatim(value.to_owned())),
        Fallback::Words(words) => schema.push("x-bitcoin-default-hint", Json::string(words)),
    }
    schema
}

fn schema_of(kind: ParamType, positional: &[ParamSpec]) -> JsonObject {
    match kind {
        ParamType::Number => typed("number"),
        ParamType::String => typed("string"),
        ParamType::Hex => hex_schema(),
        ParamType::Bool => typed("boolean"),
        ParamType::Object(members) | ParamType::Options(members) => {
            members_schema(members, positional)
        }
        ParamType::Named(value) => {
            let mut schema = typed("object");
            let of_each = param_schema(value, positional);
            schema.push("additionalProperties", Json::Object(of_each));
            push_description(&mut schema, value.description);
            schema
        }
        ParamType::List(items) => list_of(any_item("oneOf", items, positional)),
        ParamType::ListOrObject(items) => {
            let list = list_of(any_item("anyOf", items, positional));
            one_of(vec![list, typed("object")])
        }
        ParamType::Range => {
            let first_and_last = vec![typed("number"), typed("number")];
            one_of(vec![typed("number"), list_of_exactly(first_and_last)])
        }
        ParamType::Amount => one_of(vec![typed("number"), typed("string")]),
        ParamType::NumberOrText => one_of(vec![typed("integer"), typed("string")]),
        ParamType::Unchecked | ParamType::UncheckedText => JsonObject::new(),
    }
}

/// An object that has no other members than these.
fn members_schema(members: &[ParamSpec], positional: &[ParamSpec]) -> JsonObject {
    let mut properties = JsonObject::new();
    let mut required = Vec::new();
    for member in members {
        let name = member.first_name();
        let mut property = param_schema(member, positional);
        push_description(&mut property, member.description);
        if positional.iter().any(|param| param.first_name() == name) {
            property.push("x-bitcoin-also-positional", Json::Bool(true));
        }
        properties.push(name, Json::Object(property));
        if member.presence == Presence::Required {
            required.push(Json::string(name));
        }
    }
    closed_object(properties, required)
}

/// What an item of a list may be; `either` says how several choices are joined.
fn any_item(either: &str, items: &[ParamSpec], positional: &[ParamSpec]) -> JsonObject {
    let choices = items.iter().map(|item| param_schema(item, positional));
    one_choice(either, choices.collect())
}

/// What a method answers: one of `answers`.
fn answers_schema(answers: &[Answer]) -> Json {
    let mut choices = Vec::new();
    for answer in answers {
        if answer.kind == AnswerKind::Anything {
            continue;
        }
        let mut schema = answer_schema(answer);
        push_description(&mut schema, answer.case);
        choices.push(schema);
    }
    if answers.len() == 1 {
        return Json::Object(choices.pop().unwrap_or_default());
    }
    Json::Object(one_choice("oneOf", choices))
}

fn answer_schema(answer: &Answer) -> JsonObject {
    match answer.kind {
        AnswerKind::Text => typed("string"),
        AnswerKind::Hex => hex_schema(),
        AnswerKind::Number => typed("number"),
        AnswerKind::Time => with_unit("unix-time"),
        AnswerKind::Amount => with_unit("amount"),
        AnswerKind::Bool => typed("boolean"),
        AnswerKind::Nothing => typed("null"),
        AnswerKind::Anything | AnswerKind::Never => JsonObject::new(),
        AnswerKind::List(items) => {
            let choices = items.iter().map(answer_schema).collect();
            list_of(one_choice("oneOf", choices))
        }
        AnswerKind::ListOrText => list_of(typed("string")),
        AnswerKind::Fixed(items) => list_of_exactly(items.iter().map(answer_schema).collect()),
        AnswerKind::Object(groups) => groups_schema(groups),
        AnswerKind::ObjectOrFalse(groups) => {
            let mut nothing = JsonObject::new();
            nothing.push("const", Json::Bool(false));
            one_of(vec![groups_schema(groups), nothing])
        }
        AnswerKind::Map(value) => {
            let mut schema = typed("object");
            schema.push("additionalProperties", Json::Object(answer_schema(value)));
            schema
        }
    }
}

fn groups_schema(groups: &[&[Answer]]) -> JsonObject {
    let mut properties = JsonObject::new();
    let mut required = Vec::new();
    for member in groups.iter().copied().flatten() {
        let mut property = answer_schema(member);
        push_description(&mut property, member.description);
        properties.push(member.name, Json::Object(property));
        if !member.is_optional {
            required.push(Json::string(member.name));
        }
    }
    closed_object(properties, required)
}

fn closed_object(properties: JsonObject, required: Vec<Json>) -> JsonObject {
    let mut schema = typed("object");
    schema.push("properties", Json::Object(properties));
    schema.push("additionalProperties", Json::Bool(false));
    if !required.is_empty() {
        schema.push("required", Json::Array(required));
    }
    schema
}

fn list_of(item: JsonObject) -> JsonObject {
    let mut schema = typed("array");
    schema.push("items", Json::Object(item));
    schema
}

/// A list of these items, in this order, and of no other.
fn list_of_exactly(items: Vec<JsonObject>) -> JsonObject {
    let count = u64::try_from(items.len()).unwrap_or(u64::MAX);
    let mut schema = typed("array");
    let items = items.into_iter().map(Json::Object).collect();
    schema.push("items", Json::Array(items));
    schema.push("additionalItems", Json::Bool(false));
    schema.push("minItems", Json::unsigned(count));
    schema.push("maxItems", Json::unsigned(count));
    schema
}

/// The only one of `choices`, once those that say the same are one, or all of them under `either`.
fn one_choice(either: &str, choices: Vec<JsonObject>) -> JsonObject {
    let mut distinct: Vec<JsonObject> = Vec::new();
    for choice in choices {
        if !distinct.contains(&choice) {
            distinct.push(choice);
        }
    }
    if distinct.len() > 1 {
        return joined(either, distinct);
    }
    distinct.pop().unwrap_or_default()
}

fn one_of(choices: Vec<JsonObject>) -> JsonObject {
    joined("oneOf", choices)
}

fn joined(either: &str, choices: Vec<JsonObject>) -> JsonObject {
    let mut schema = JsonObject::new();
    let choices = choices.into_iter().map(Json::Object).collect();
    schema.push(either, Json::Array(choices));
    schema
}

fn hex_schema() -> JsonObject {
    let mut schema = typed("string");
    schema.push("pattern", Json::string(HEX_PATTERN));
    schema
}

fn with_unit(unit: &str) -> JsonObject {
    let mut schema = typed("number");
    schema.push("x-bitcoin-unit", Json::string(unit));
    schema
}

fn typed(name: &str) -> JsonObject {
    let mut schema = JsonObject::new();
    schema.push("type", Json::string(name));
    schema
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{HiddenCommands, document};
    use crate::rpc::table::MethodTable;

    fn described(hidden: HiddenCommands) -> Value {
        let text = document(&MethodTable::standard(), hidden).to_compact_string();
        serde_json::from_str(&text).unwrap()
    }

    fn method<'document>(document: &'document Value, name: &str) -> Option<&'document Value> {
        let methods = document["methods"].as_array().unwrap();
        methods.iter().find(|method| method["name"] == name)
    }

    #[test]
    fn passing_each_command_is_described_with_its_parameters() {
        let document = described(HiddenCommands::LeftOut);

        assert_eq!(document["openrpc"], "1.4.1");
        let getblock = method(&document, "getblock").unwrap();
        assert_eq!(getblock["x-bitcoin-category"], "blockchain");
        let params = getblock["params"].as_array().unwrap();
        assert_eq!(params[0]["name"], "blockhash");
        assert_eq!(params[0]["required"], true);
        assert_eq!(params[0]["schema"]["type"], "string");
        assert_eq!(params[1]["name"], "verbosity");
        assert_eq!(params[1]["x-bitcoin-aliases"], json!(["verbose"]));
    }

    fn param<'document>(method: &'document Value, name: &str) -> &'document Value {
        let params = method["params"].as_array().unwrap();
        params.iter().find(|param| param["name"] == name).unwrap()
    }

    /// A client knows what it may give: a height or a hash, a last place or two, what is worth nothing said.
    #[test]
    fn passing_a_parameter_says_what_it_may_be_and_what_it_is_worth() {
        let document = described(HiddenCommands::LeftOut);
        let getblockstats = method(&document, "getblockstats").unwrap();
        let deriveaddresses = method(&document, "deriveaddresses").unwrap();
        let send = method(&document, "send").unwrap();

        assert_eq!(
            param(getblockstats, "hash_or_height")["schema"],
            json!({"oneOf": [{"type": "integer"}, {"type": "string"}]})
        );
        assert_eq!(
            param(getblockstats, "stats")["schema"],
            json!({"type": "array", "items": {"type": "string"}, "x-bitcoin-default-hint": "all values"})
        );
        assert_eq!(
            param(deriveaddresses, "range")["schema"]["oneOf"][1],
            json!({
                "type": "array",
                "items": [{"type": "number"}, {"type": "number"}],
                "additionalItems": false,
                "minItems": 2,
                "maxItems": 2,
            })
        );
        let getblock = method(&document, "getblock").unwrap();
        assert_eq!(param(getblock, "verbosity")["schema"]["default"], 1);
        let members = &param(send, "options")["schema"]["properties"];
        assert_eq!(members["fee_rate"]["x-bitcoin-also-positional"], true);
        assert_eq!(members["psbt"].get("x-bitcoin-also-positional"), None);
        assert_eq!(
            members["inputs"]["items"]["required"],
            json!(["txid", "vout"])
        );
    }

    /// Outputs go by address, by "data", or all in one object as they once did.
    #[test]
    fn passing_the_outputs_of_a_transaction_may_be_given_in_each_way() {
        let document = described(HiddenCommands::LeftOut);
        let create = method(&document, "createrawtransaction").unwrap();

        let schema = &param(create, "outputs")["schema"]["oneOf"];

        let [by_address, data] = &schema[0]["items"]["anyOf"].as_array().unwrap()[..] else {
            panic!("two ways to give an output");
        };
        let amount = json!({"oneOf": [{"type": "number"}, {"type": "string"}]});
        assert_eq!(by_address["additionalProperties"], amount);
        assert_eq!(data["required"], json!(["data"]));
        assert_eq!(schema[1], json!({"type": "object"}));
    }

    /// What a client reads: the members, those that may be missing, an amount in BTC, and a `false` in the place of an object.
    #[test]
    fn passing_an_answer_says_what_it_holds() {
        let document = described(HiddenCommands::LeftOut);
        let answer_of = |name: &str| &method(&document, name).unwrap()["result"]["schema"];

        let analyzed = answer_of("analyzepsbt");
        assert_eq!(
            analyzed["properties"]["estimated_feerate"]["x-bitcoin-unit"],
            "amount"
        );
        assert_eq!(analyzed["additionalProperties"], false);
        let required = analyzed["required"].as_array().unwrap();
        assert!(required.contains(&json!("next")));
        assert!(!required.contains(&json!("fee")));
        let scanning = &answer_of("getwalletinfo")["properties"]["scanning"]["oneOf"];
        assert_eq!(scanning[0]["type"], "object");
        assert_eq!(scanning[1], json!({"const": false}));
        let cases = answer_of("getblockheader")["oneOf"].as_array().unwrap();
        assert_eq!(cases[1]["description"], "verbose is false");
        let percentiles = &answer_of("getblockstats")["properties"]["feerate_percentiles"];
        assert_eq!(percentiles["minItems"], 5);
    }

    /// Of an answer that may be anything, and of one that is never given, there is nothing to say.
    #[test]
    fn neutral_an_answer_of_no_told_type_has_an_empty_schema() {
        let document = described(HiddenCommands::Described);

        for name in ["echo", "generate"] {
            let command = method(&document, name).unwrap();
            assert_eq!(command["result"]["schema"], json!({}), "{name}");
        }
    }

    /// A parameter for tests alone is told to who asks for it.
    #[test]
    fn inverse_a_hidden_parameter_is_described_when_asked_for() {
        let names_of = |hidden| {
            let document = described(hidden);
            let stop = method(&document, "stop").unwrap()["params"].clone();
            let params = stop.as_array().unwrap().iter();
            params
                .map(|param| param["name"].clone())
                .collect::<Vec<_>>()
        };

        assert_eq!(names_of(HiddenCommands::LeftOut), Vec::<Value>::new());
        assert_eq!(names_of(HiddenCommands::Described), [json!("wait")]);
    }

    #[test]
    fn inverse_the_hidden_commands_are_described_when_asked_for() {
        let usual = described(HiddenCommands::LeftOut);
        let every = described(HiddenCommands::Described);

        assert!(method(&usual, "invalidateblock").is_none());
        assert!(method(&every, "invalidateblock").is_some());
    }

    /// The commands come in the order of their names, each once.
    #[test]
    fn derived_the_document_holds_every_command_once_in_order() {
        let every = described(HiddenCommands::Described);
        let methods = every["methods"].as_array().unwrap();
        let names: Vec<&str> = methods
            .iter()
            .filter_map(|one| one["name"].as_str())
            .collect();

        assert_eq!(names.len(), MethodTable::standard().methods().len());
        assert!(names.is_sorted_by(|first, second| first < second));
    }
}
