//! What each command answers, told once, beside the command: `help` and `getopenrpcinfo` show it, and with `-rpcdoccheck` the node
//! holds each of its answers to it.

use serde_json::Value;

use super::json::{Json, JsonObject};

/// Whether the node holds each of its answers to the description of the command (`-rpcdoccheck`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerCheck {
    /// A command whose answer is not what it says fails, for a test to see it.
    Made,
    LeftOut,
}

impl Default for AnswerCheck {
    /// Made in a program built for tests, where it costs nobody anything.
    fn default() -> AnswerCheck {
        if cfg!(debug_assertions) {
            AnswerCheck::Made
        } else {
            AnswerCheck::LeftOut
        }
    }
}

/// What a value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerKind {
    Text,
    /// Bytes in hexadecimal.
    Hex,
    Number,
    /// Seconds since 1970, or a duration.
    Time,
    /// In BTC.
    Amount,
    Bool,
    /// `null`.
    Nothing,
    /// Whatever the command was given, or what another program defines.
    Anything,
    /// No value at all: the command always fails, and its error says what to do instead.
    Never,
    /// A list of any length, each item of which is one of these.
    List(&'static [Answer]),
    /// A list of texts, or one text for older programs.
    ListOrText,
    /// A list of exactly these, in this order; the last ones may be left out when they say so.
    Fixed(&'static [Answer]),
    /// An object of these members, and of no other. They are told in groups, those that several commands answer once.
    Object(&'static [&'static [Answer]]),
    /// The same, or `false` when there is nothing to tell.
    ObjectOrFalse(&'static [&'static [Answer]]),
    /// An object whose names are not known beforehand, each of whose values is this.
    Map(&'static Answer),
}

/// A value that a command answers: the whole answer, a member of an object or an item of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// The name of the member; empty for a whole answer and for an item.
    pub name: &'static str,
    pub kind: AnswerKind,
    /// Whether the member may be left out.
    pub is_optional: bool,
    pub description: &'static str,
    /// In which case the command gives this answer, when it has several.
    pub case: &'static str,
}

impl Answer {
    const fn new(name: &'static str, kind: AnswerKind, description: &'static str) -> Answer {
        Answer {
            name,
            kind,
            is_optional: false,
            description,
            case: "",
        }
    }

    /// The same member, which may be left out.
    #[must_use]
    pub const fn if_any(self) -> Answer {
        Answer {
            is_optional: true,
            ..self
        }
    }

    /// The same answer, given in this case only.
    #[must_use]
    pub const fn when(self, case: &'static str) -> Answer {
        Answer { case, ..self }
    }
}

const ITEM_OF_TEXT: Answer = Answer::new("", AnswerKind::Text, "");

/// Nothing at all.
pub const NOTHING: Answer = Answer::new("", AnswerKind::Nothing, "");

/// What a command that always fails answers: `help` and `getopenrpcinfo` say nothing of it.
pub const NEVER: Answer = Answer::new("", AnswerKind::Never, "");

#[must_use]
pub const fn text(name: &'static str, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::Text, description)
}

#[must_use]
pub const fn hex(name: &'static str, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::Hex, description)
}

#[must_use]
pub const fn number(name: &'static str, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::Number, description)
}

#[must_use]
pub const fn time(name: &'static str, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::Time, description)
}

#[must_use]
pub const fn amount(name: &'static str, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::Amount, description)
}

#[must_use]
pub const fn boolean(name: &'static str, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::Bool, description)
}

#[must_use]
pub const fn anything(name: &'static str, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::Anything, description)
}

#[must_use]
pub const fn list(
    name: &'static str,
    items: &'static [Answer],
    description: &'static str,
) -> Answer {
    Answer::new(name, AnswerKind::List(items), description)
}

#[must_use]
pub const fn list_or_text(name: &'static str, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::ListOrText, description)
}

#[must_use]
pub const fn fixed(
    name: &'static str,
    items: &'static [Answer],
    description: &'static str,
) -> Answer {
    Answer::new(name, AnswerKind::Fixed(items), description)
}

#[must_use]
pub const fn object(
    name: &'static str,
    groups: &'static [&'static [Answer]],
    description: &'static str,
) -> Answer {
    Answer::new(name, AnswerKind::Object(groups), description)
}

#[must_use]
pub const fn object_or_false(
    name: &'static str,
    groups: &'static [&'static [Answer]],
    description: &'static str,
) -> Answer {
    Answer::new(name, AnswerKind::ObjectOrFalse(groups), description)
}

#[must_use]
pub const fn map(name: &'static str, value: &'static Answer, description: &'static str) -> Answer {
    Answer::new(name, AnswerKind::Map(value), description)
}

/// What is wrong with `given`, the answer of a command that says to give one of `described`; `None` when it is one of them.
#[must_use]
pub fn mismatch(described: &[Answer], given: &Json) -> Option<Json> {
    let mut mismatches = Vec::new();
    for answer in described {
        mismatches.push(answer.mismatch_with(given)?);
    }
    if mismatches.len() == 1 {
        return mismatches.pop();
    }
    Some(Json::Array(mismatches))
}

/// What `mismatch` found, one line for each member: where it is in the answer, then what was described and what was given.
#[must_use]
pub fn lines_of(mismatch: &Json) -> Vec<String> {
    let mut lines = Vec::new();
    push_lines(&mut lines, "", mismatch);
    lines
}

fn push_lines(lines: &mut Vec<String>, path: &str, mismatch: &Json) {
    match mismatch {
        Json::Object(members) => {
            for (name, inner) in members.members() {
                push_lines(lines, &format!("{path}/{name}"), inner);
            }
        }
        Json::Array(cases) => {
            for (index, inner) in cases.iter().enumerate() {
                push_lines(lines, &format!("{path}(answer {index})"), inner);
            }
        }
        Json::String(told) => lines.push(format!("{path}: {told}")),
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::Secret(_) | Json::Verbatim(_) => {}
    }
}

impl Answer {
    /// What is wrong with `given` in the place of this, member by member; `None` when nothing is.
    fn mismatch_with(&self, given: &Json) -> Option<Json> {
        if let Json::Verbatim(written) = given {
            let read: Value = serde_json::from_str(written).unwrap_or(Value::Null);
            return self.mismatch_with(&json_of(&read));
        }
        match (self.kind, given) {
            (AnswerKind::Anything, _)
            | (
                AnswerKind::Text | AnswerKind::Hex | AnswerKind::ListOrText,
                Json::String(_) | Json::Secret(_),
            )
            | (AnswerKind::Number | AnswerKind::Time | AnswerKind::Amount, Json::Number(_))
            | (AnswerKind::Bool, Json::Bool(_))
            | (AnswerKind::ObjectOrFalse(_), Json::Bool(false))
            | (AnswerKind::Nothing, Json::Null) => None,
            (AnswerKind::List(items), Json::Array(values)) => {
                let wrong_with = |_place: usize, value: &Json| mismatch(items, value);
                mismatches_of_items(values, wrong_with)
            }
            (AnswerKind::ListOrText, Json::Array(values)) => {
                let wrong_with = |_place: usize, value: &Json| ITEM_OF_TEXT.mismatch_with(value);
                mismatches_of_items(values, wrong_with)
            }
            (AnswerKind::Fixed(items), Json::Array(values)) => {
                let required_count = items.iter().filter(|item| !item.is_optional).count();
                if !(required_count..=items.len()).contains(&values.len()) {
                    let told = format!("{} items, but {} in doc", values.len(), items.len());
                    return Some(Json::String(told));
                }
                let wrong_with = |place: usize, value: &Json| {
                    items.get(place).and_then(|item| item.mismatch_with(value))
                };
                mismatches_of_items(values, wrong_with)
            }
            (
                AnswerKind::Object(groups) | AnswerKind::ObjectOrFalse(groups),
                Json::Object(given),
            ) => mismatches_of_members(groups, given),
            (AnswerKind::Map(described), Json::Object(given)) => {
                let mut wrong = JsonObject::new();
                for (name, value) in given.members() {
                    if let Some(mismatch) = described.mismatch_with(value) {
                        wrong.push(name, mismatch);
                    }
                }
                (!wrong.is_empty()).then_some(Json::Object(wrong))
            }
            _ => Some(Json::String(format!(
                "returned type is {}, but declared as {} in doc",
                type_of(given),
                self.kind.json_type()
            ))),
        }
    }
}

impl AnswerKind {
    /// The name of the type in JSON.
    fn json_type(self) -> &'static str {
        match self {
            AnswerKind::Text | AnswerKind::Hex => "string",
            AnswerKind::Number | AnswerKind::Time | AnswerKind::Amount => "number",
            AnswerKind::Bool => "bool",
            AnswerKind::Nothing => "null",
            AnswerKind::Anything => "any",
            AnswerKind::Never => "never given",
            AnswerKind::List(_) | AnswerKind::ListOrText | AnswerKind::Fixed(_) => "array",
            AnswerKind::Object(_) | AnswerKind::ObjectOrFalse(_) | AnswerKind::Map(_) => "object",
        }
    }
}

impl AnswerKind {
    /// The kind as the help text names it.
    pub(super) fn help_name(self) -> &'static str {
        match self {
            AnswerKind::Text => "string",
            AnswerKind::Hex => "string, hex",
            AnswerKind::Number | AnswerKind::Amount => "numeric",
            AnswerKind::Time => "numeric, in seconds",
            AnswerKind::Bool => "boolean",
            AnswerKind::Nothing => "null",
            AnswerKind::Anything => "any",
            AnswerKind::Never => "never given",
            AnswerKind::List(_) | AnswerKind::ListOrText | AnswerKind::Fixed(_) => "json array",
            AnswerKind::Object(_) | AnswerKind::ObjectOrFalse(_) | AnswerKind::Map(_) => {
                "json object"
            }
        }
    }
}

/// The wrong ones of `values`, each under its place.
fn mismatches_of_items(
    values: &[Json],
    wrong_with: impl Fn(usize, &Json) -> Option<Json>,
) -> Option<Json> {
    let mut wrong = JsonObject::new();
    for (place, value) in values.iter().enumerate() {
        if let Some(mismatch) = wrong_with(place, value) {
            wrong.push(&place.to_string(), mismatch);
        }
    }
    (!wrong.is_empty()).then_some(Json::Object(wrong))
}

fn mismatches_of_members(groups: &[&[Answer]], given: &JsonObject) -> Option<Json> {
    let described = || groups.iter().copied().flatten();
    let mut wrong = JsonObject::new();
    for (name, _) in given.members() {
        if !described().any(|member| member.name == name) {
            wrong.push(name, Json::string("key returned that was not in doc"));
        }
    }
    for member in described() {
        match given.get(member.name) {
            Some(value) => {
                if let Some(mismatch) = member.mismatch_with(value) {
                    wrong.push(member.name, mismatch);
                }
            }
            None if member.is_optional => {}
            None => wrong.push(
                member.name,
                Json::string("key missing, despite not being optional in doc"),
            ),
        }
    }
    (!wrong.is_empty()).then_some(Json::Object(wrong))
}

fn type_of(value: &Json) -> &'static str {
    match value {
        Json::Null => "null",
        Json::Bool(_) => "bool",
        Json::Number(_) => "number",
        Json::String(_) | Json::Secret(_) => "string",
        Json::Array(_) => "array",
        Json::Object(_) => "object",
        Json::Verbatim(_) => "any",
    }
}

/// What was read of a text, as the node writes it; a number is told by its type alone.
fn json_of(value: &Value) -> Json {
    match value {
        Value::Null => Json::Null,
        Value::Bool(is_true) => Json::Bool(*is_true),
        Value::Number(_) => Json::unsigned(0),
        Value::String(text) => Json::string(text),
        Value::Array(items) => Json::Array(items.iter().map(json_of).collect()),
        Value::Object(entries) => {
            let mut object = JsonObject::new();
            for (name, entry) in entries {
                object.push(name, json_of(entry));
            }
            Json::Object(object)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Answer, NEVER, NOTHING, amount, anything, boolean, fixed, hex, lines_of, list, map,
        mismatch, number, object, object_or_false, text,
    };
    use crate::rpc::json::{Json, JsonObject};

    const MEMBERS: [Answer; 3] = [
        hex("txid", ""),
        amount("fee", "").if_any(),
        list("depends", &[hex("", "")], ""),
    ];
    const ENTRY: [Answer; 1] = [object("", &[&MEMBERS], "")];
    const PAIR: [Answer; 1] = [fixed("", &[number("", ""), number("", "")], "")];
    const SCANNING: [Answer; 1] = [object_or_false("", &[&[number("progress", "")]], "")];
    const TEXT_OR_NAMES: [Answer; 2] = [text("", ""), map("", &boolean("", ""), "")];
    const MIXED: [Answer; 1] = [list("", &[number("", ""), text("", "")], "")];

    fn object_of(members: &[(&str, Json)]) -> Json {
        let mut object = JsonObject::new();
        for (name, value) in members {
            object.push(name, value.clone());
        }
        Json::Object(object)
    }

    fn told(described: &[Answer], given: &Json) -> String {
        let mismatch = mismatch(described, given);
        mismatch.map_or_else(String::new, |mismatch| mismatch.to_compact_string())
    }

    #[test]
    fn passing_an_answer_as_described_has_no_mismatch() {
        let depends = ("depends", Json::Array(vec![Json::string("aa")]));
        let whole = object_of(&[
            ("txid", Json::string("aa")),
            ("fee", Json::amount(5)),
            depends.clone(),
        ]);
        let without_a_fee = object_of(&[("txid", Json::string("aa")), depends]);

        assert_eq!(mismatch(&ENTRY, &whole), None);
        assert_eq!(mismatch(&ENTRY, &without_a_fee), None);
        assert_eq!(mismatch(&[NOTHING], &Json::Null), None);
    }

    /// A member too many, one missing, and one of another type: each is told.
    #[test]
    fn breaking_each_member_that_is_not_as_described_is_told() {
        let given = object_of(&[("colour", Json::Null), ("txid", Json::unsigned(1))]);

        assert_eq!(
            told(&ENTRY, &given),
            r#"{"colour":"key returned that was not in doc","txid":"returned type is number, but declared as string in doc","depends":"key missing, despite not being optional in doc"}"#
        );
        assert_eq!(
            told(&PAIR, &Json::Array(vec![Json::unsigned(1)])),
            r#""1 items, but 2 in doc""#
        );
    }

    /// A command that says it always fails, and answers: whatever it gives is one value too many.
    #[test]
    fn breaking_a_value_where_none_is_ever_given_is_told() {
        assert_eq!(
            told(&[NEVER], &Json::Null),
            r#""returned type is null, but declared as never given in doc""#
        );
    }

    /// The log of a node says at once which command, which member, what was described and what was given.
    #[test]
    fn derived_each_mismatch_is_a_line_with_its_place() {
        let given = object_of(&[
            ("txid", Json::string("aa")),
            ("depends", Json::Array(vec![Json::unsigned(1)])),
        ]);

        let mismatch = mismatch(&ENTRY, &given).unwrap();

        assert_eq!(
            lines_of(&mismatch),
            ["/depends/0: returned type is number, but declared as string in doc"]
        );
    }

    /// Whatever it is, a value that nothing is said of passes; so does a false where there may be nothing.
    #[test]
    fn neutral_a_value_of_no_told_type_is_never_wrong() {
        for given in [Json::Null, Json::unsigned(1), object_of(&[])] {
            assert_eq!(mismatch(&[anything("", "")], &given), None);
        }
        assert_eq!(mismatch(&SCANNING, &Json::Bool(false)), None);
        assert!(mismatch(&SCANNING, &Json::Bool(true)).is_some());
    }

    /// A text that another writer made is read before it is judged.
    #[test]
    fn inverse_a_text_put_in_as_it_is_is_judged_as_what_it_says() {
        let good = Json::verbatim(r#"{"txid":"aa","depends":["bb"]}"#.to_owned());
        let bad = Json::verbatim(r#"{"txid":"aa","depends":[1]}"#.to_owned());

        assert_eq!(mismatch(&ENTRY, &good), None);
        assert_eq!(
            told(&ENTRY, &bad),
            r#"{"depends":{"0":"returned type is number, but declared as string in doc"}}"#
        );
    }

    /// One of several answers is enough, for the whole and for an item; the names of a map are free.
    #[test]
    fn derived_one_of_the_answers_described_is_enough() {
        assert_eq!(mismatch(&TEXT_OR_NAMES, &Json::string("x")), None);
        let named = object_of(&[("net", Json::Bool(true)), ("rpc", Json::Bool(false))]);
        assert_eq!(mismatch(&TEXT_OR_NAMES, &named), None);
        assert_eq!(
            told(&TEXT_OR_NAMES, &Json::Null),
            r#"["returned type is null, but declared as string in doc","returned type is null, but declared as object in doc"]"#
        );
        let values = Json::Array(vec![Json::string("a"), Json::unsigned(1)]);
        assert_eq!(mismatch(&MIXED, &values), None);
    }
}
