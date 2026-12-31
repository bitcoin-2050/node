//! A value that is not written as its option asks for. Other nodes read it all the same: a number by its first digits, and
//! 0 when it starts with none. A file made for them starts this node too, with the same meaning, and the operator is told
//! what was understood.

use std::num::IntErrorKind;

use super::registry::{OptionSpec, ValueKind, WholeNumbers};
use super::{SWITCH_OFF, SWITCH_ON};

/// What may stand around a number.
const BLANKS: [char; 6] = [' ', '\t', '\n', '\u{b}', '\u{c}', '\r'];
/// What turns a switch off as its writer means it, though it is no number.
const WORDS_FOR_OFF: [&str; 3] = ["no", "off", "false"];

/// A value as the readers of the node take it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TakenValue {
    pub text: String,
    pub notice: Option<Notice>,
}

/// What the operator is told of a value that is not taken as it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Notice {
    /// It means something else than what it seems to: told on the screen too.
    Misleading(String),
    /// It is past what the option takes: the nearest that it takes counts.
    OutOfRange(String),
}

/// The value `written` for `option`, as other nodes read it.
pub(super) fn take_value(option: &OptionSpec, written: &str) -> TakenValue {
    match option.kind {
        ValueKind::Switch => take_switch(option.name, written),
        ValueKind::Number(taken) => take_number(option.name, written, taken),
        ValueKind::Text | ValueKind::TextOrAlone => TakenValue {
            text: written.to_owned(),
            notice: None,
        },
    }
}

/// Whether a switch of this value is on: given without a value, or with a number other than 0.
pub(super) fn is_on(written: &str) -> bool {
    written.is_empty() || leading_number(written) != 0
}

fn take_switch(name: &str, written: &str) -> TakenValue {
    let text = if is_on(written) {
        SWITCH_ON
    } else {
        SWITCH_OFF
    };
    let is_a_word_for_off = WORDS_FOR_OFF
        .iter()
        .any(|word| word.eq_ignore_ascii_case(written));
    let is_clear = written.is_empty() || is_a_word_for_off || whole_number(written).is_some();
    let notice = (!is_clear).then(|| {
        Notice::Misleading(format!(
            "{name}={written} means {text} here: write {name}={SWITCH_ON} to turn it on, {name}={SWITCH_OFF} to turn it off"
        ))
    });
    TakenValue {
        text: text.to_owned(),
        notice,
    }
}

fn take_number(name: &str, written: &str, taken: WholeNumbers) -> TakenValue {
    let number = leading_number(written).clamp(taken.least, taken.most);
    let meaning = format!("{name}={written} means {number} here");
    let notice = match whole_number(written) {
        Some(exact) if exact == number => None,
        Some(_) => Some(Notice::OutOfRange(meaning)),
        None => Some(Notice::Misleading(format!(
            "{meaning}: write a whole number"
        ))),
    };
    TakenValue {
        text: number.to_string(),
        notice,
    }
}

/// The number that `text` is, when it is one and nothing else.
fn whole_number(text: &str) -> Option<i64> {
    text.trim_matches(BLANKS).parse().ok()
}

/// The number that `text` starts with, or 0; one too large is the largest there is.
fn leading_number(text: &str) -> i64 {
    let text = text.trim_matches(BLANKS);
    let sign_length = usize::from(text.starts_with(['+', '-']));
    let digits = text.bytes().skip(sign_length);
    let digit_count = digits.take_while(u8::is_ascii_digit).count();
    let number = text.get(..sign_length + digit_count).unwrap_or_default();
    match number.parse() {
        Ok(number) => number,
        Err(refusal) => match refusal.kind() {
            IntErrorKind::PosOverflow => i64::MAX,
            IntErrorKind::NegOverflow => i64::MIN,
            _ => 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "dbcache";

    fn number_taken(written: &str) -> (String, Option<Notice>) {
        let taken = take_number(NAME, written, WholeNumbers::ANY);
        (taken.text, taken.notice)
    }

    #[test]
    fn passing_a_switch_and_a_number_are_taken_as_written() {
        for (written, text) in [("1", "1"), ("0", "0"), ("", "1"), ("2", "1"), ("-1", "1")] {
            let taken = take_switch("server", written);
            assert_eq!(
                (taken.text.as_str(), taken.notice),
                (text, None),
                "{written}"
            );
        }
        for (written, text) in [("450", "450"), ("-3", "-3"), ("+5", "5"), (" 7 ", "7")] {
            assert_eq!(number_taken(written), (text.to_owned(), None), "{written}");
        }
    }

    /// Whoever writes `server=true` has turned the server off, on other nodes too.
    #[test]
    fn breaking_a_word_that_does_the_reverse_of_what_it_says_is_told() {
        let taken = take_switch("server", "true");

        assert_eq!(taken.text, SWITCH_OFF);
        assert_eq!(
            taken.notice,
            Some(Notice::Misleading(
                "server=true means 0 here: write server=1 to turn it on, server=0 to turn it off"
                    .to_owned()
            ))
        );
    }

    #[test]
    fn breaking_what_is_no_whole_number_is_told_with_what_was_understood() {
        for (written, understood) in [
            ("450MB", "450"),
            ("1.5", "1"),
            ("lots", "0"),
            ("", "0"),
            ("+-5", "0"),
            ("-", "0"),
            ("99999999999999999999", "9223372036854775807"),
            ("-99999999999999999999", "-9223372036854775808"),
        ] {
            let told = format!("dbcache={written} means {understood} here: write a whole number");
            assert_eq!(
                number_taken(written),
                (understood.to_owned(), Some(Notice::Misleading(told))),
                "{written}"
            );
        }
    }

    #[test]
    fn neutral_the_words_that_turn_a_switch_off_need_no_warning() {
        for written in ["no", "False", "off"] {
            let taken = take_switch("server", written);
            assert_eq!((taken.text.as_str(), taken.notice), (SWITCH_OFF, None));
        }
    }

    #[test]
    fn derived_a_number_past_what_the_option_takes_is_the_nearest_it_takes() {
        let threads = WholeNumbers { least: 1, most: 8 };
        for (written, understood) in [("-1", "1"), ("9", "8")] {
            let taken = take_number("rpcthreads", written, threads);
            let told = format!("rpcthreads={written} means {understood} here");
            assert_eq!(
                (taken.text.as_str(), taken.notice),
                (understood, Some(Notice::OutOfRange(told)))
            );
        }
    }
}
