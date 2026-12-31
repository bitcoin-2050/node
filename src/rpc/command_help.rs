//! What `help` writes of the arguments and of the answers of a command, from the same description that `getopenrpcinfo` gives.

use super::answers::{Answer, AnswerKind};
use super::params::{Fallback, ParamSpec, ParamType, Presence, Standing};

/// How much further each level is written.
const INDENT: &str = "  ";

/// The arguments, one after the other, each with the members or the items that it holds.
pub(super) fn arguments_text(params: &[ParamSpec]) -> String {
    let shown = params
        .iter()
        .filter(|param| param.standing != Standing::Hidden);
    let mut text = String::new();
    for (index, param) in shown.enumerate() {
        if text.is_empty() {
            text.push_str("\nArguments:\n");
        }
        let place = index.saturating_add(1);
        let name = param.first_name();
        push_line(&mut text, 0, &format!("{place}. {name} {}", told_of(param)));
        push_inner_params(&mut text, param.kind, 1);
    }
    text
}

/// What stands in the parentheses after a parameter, then its description.
fn told_of(param: &ParamSpec) -> String {
    let presence = match param.presence {
        Presence::Required => "required",
        Presence::Optional => "optional",
    };
    let fallback = match param.fallback {
        Fallback::Untold => String::new(),
        Fallback::Value(value) | Fallback::Words(value) => format!(", default={value}"),
    };
    format!(
        "({}, {presence}{fallback}) {}",
        param.kind.help_name(),
        param.description
    )
}

fn push_inner_params(text: &mut String, kind: ParamType, depth: usize) {
    let inner = match kind {
        ParamType::Object(inner)
        | ParamType::Options(inner)
        | ParamType::List(inner)
        | ParamType::ListOrObject(inner) => inner,
        ParamType::Named(value) => std::slice::from_ref(value),
        ParamType::Number
        | ParamType::String
        | ParamType::Hex
        | ParamType::Bool
        | ParamType::Amount
        | ParamType::Range
        | ParamType::NumberOrText
        | ParamType::Unchecked
        | ParamType::UncheckedText => return,
    };
    for param in inner {
        let is_member = !param.names.is_empty();
        if is_member {
            let line = format!("\"{}\" {}", param.first_name(), told_of(param));
            push_line(text, depth, &line);
        } else {
            let line = format!("- {} {}", param.kind.help_name(), param.description);
            push_line(text, depth, &line);
        }
        push_inner_params(text, param.kind, depth.saturating_add(1));
    }
}

/// The answers, each with the case in which the command gives it. One that is never given is not told.
pub(super) fn answers_text(answers: &[Answer]) -> String {
    let mut text = String::new();
    for answer in answers {
        if answer.kind == AnswerKind::Never {
            continue;
        }
        text.push('\n');
        if answer.case.is_empty() {
            push_line(&mut text, 0, "Answer:");
        } else {
            push_line(&mut text, 0, &format!("Answer when {}:", answer.case));
        }
        push_answer(&mut text, answer, "", 0);
    }
    text
}

/// Writes `answer`, which `label` comes before when it is the member of an object.
fn push_answer(text: &mut String, answer: &Answer, label: &str, depth: usize) {
    let after = after_the_kind(answer);
    let inner_depth = depth.saturating_add(1);
    match answer.kind {
        AnswerKind::List(items) | AnswerKind::Fixed(items) => {
            push_line(text, depth, &format!("{label}[{after}"));
            for item in items {
                push_answer(text, item, "", inner_depth);
            }
            push_line(text, depth, "]");
        }
        AnswerKind::Object(groups) | AnswerKind::ObjectOrFalse(groups) => {
            push_line(text, depth, &format!("{label}{{{after}"));
            for member in groups.iter().copied().flatten() {
                let member_label = format!("\"{}\": ", member.name);
                push_answer(text, member, &member_label, inner_depth);
            }
            push_line(text, depth, "}");
        }
        AnswerKind::Map(value) => {
            push_line(text, depth, &format!("{label}{{{after}"));
            push_answer(text, value, "\"...\": ", inner_depth);
            push_line(text, depth, "}");
        }
        AnswerKind::Text
        | AnswerKind::Hex
        | AnswerKind::Number
        | AnswerKind::Time
        | AnswerKind::Amount
        | AnswerKind::Bool
        | AnswerKind::Nothing
        | AnswerKind::ListOrText
        | AnswerKind::Anything
        | AnswerKind::Never => {
            push_line(
                text,
                depth,
                &format!("{label}{}{after}", answer.kind.help_name()),
            );
        }
    }
}

/// Whether the member may be left out, and its description.
fn after_the_kind(answer: &Answer) -> String {
    let optional = if answer.is_optional {
        " (optional)"
    } else {
        ""
    };
    let or_false = if matches!(answer.kind, AnswerKind::ObjectOrFalse(_)) {
        " (or false)"
    } else {
        ""
    };
    let space = if answer.description.is_empty() {
        ""
    } else {
        "  "
    };
    format!("{optional}{or_false}{space}{}", answer.description)
}

fn push_line(text: &mut String, depth: usize, line: &str) {
    for _ in 0..depth {
        text.push_str(INDENT);
    }
    text.push_str(line.trim_end());
    text.push('\n');
}

#[cfg(test)]
mod tests {
    use super::{answers_text, arguments_text};
    use crate::rpc::answers::{Answer, NEVER, NOTHING, amount, hex, list, object};
    use crate::rpc::params::{ParamSpec, ParamType, Standing};

    const PARAMS: [ParamSpec; 3] = [
        ParamSpec::required("coins", ParamType::List(&COIN), "The coins."),
        ParamSpec::optional("minconf", ParamType::Number, "The least.").or_value("1"),
        ParamSpec::optional("wait", ParamType::Number, "For tests.").standing(Standing::Hidden),
    ];
    const COIN: [ParamSpec; 1] = [ParamSpec::item(
        ParamType::Object(&[ParamSpec::required(
            "txid",
            ParamType::Hex,
            "Its transaction.",
        )]),
        "",
    )];
    const ANSWERS: [Answer; 2] = [
        NOTHING.when("there is none"),
        object(
            "",
            &[&[
                amount("fee", "Its fee.").if_any(),
                list("txids", &[hex("", "")], "The others."),
            ]],
            "",
        )
        .when("there is one"),
    ];

    #[test]
    fn passing_the_help_writes_each_argument_with_what_it_holds() {
        assert_eq!(
            arguments_text(&PARAMS),
            "\nArguments:\n1. coins (json array, required) The coins.\n  - json object\n    \"txid\" (string, hex, required) Its transaction.\n2. minconf (numeric, optional, default=1) The least.\n"
        );
    }

    #[test]
    fn derived_the_help_writes_each_answer_with_its_case() {
        assert_eq!(
            answers_text(&ANSWERS),
            "\nAnswer when there is none:\nnull\n\nAnswer when there is one:\n{\n  \"fee\": numeric (optional)  Its fee.\n  \"txids\": [  The others.\n    string, hex\n  ]\n}\n"
        );
    }

    #[test]
    fn neutral_a_command_that_always_fails_has_no_list_of_answers() {
        assert_eq!(answers_text(&[NEVER]), "");
    }

    #[test]
    fn neutral_a_command_that_takes_nothing_has_no_list_of_arguments() {
        assert_eq!(arguments_text(&[]), "");
        assert_eq!(arguments_text(&PARAMS[2..]), "");
    }
}
