//! The command line, read: `-name=value` or `--name=value`, `-name` alone for a switch set to `1`,
//! `-noname` for `0`.

use super::SettingsError;
use super::argument_lines::double_negative_warning;
use super::loose_values::is_on;
use super::misread_protections::{Form, refuse_a_misread_protection};
use super::registry::{Negation, OptionSpec, ValueKind, find_option};

/// The value a switch takes when given alone.
pub(super) const SWITCH_ON: &str = "1";
/// The value of a negated switch.
const SWITCH_OFF: &str = "0";
/// The negation prefix (`-nolisten`).
pub(super) const NEGATION_PREFIX: &str = "no";

/// One option given, with its value as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenValue {
    pub option: &'static OptionSpec,
    pub value: String,
    /// Whether the option was turned off by its negation, which takes back the values before it.
    pub is_negation: bool,
}

/// A word of the command line taken apart: its option, whether it was negated, the value written
/// after `=`, and whether it used the double dash.
struct OptionWord<'word> {
    option: &'static OptionSpec,
    is_negated: bool,
    inline_value: Option<&'word str>,
    has_double_dash: bool,
}

/// Every option of `words`, in order.
///
/// # Errors
///
/// [`SettingsError`]: a word that is no option, an option without its value, or a value a switch
/// cannot take.
pub fn read_command_line(words: &[String]) -> Result<Vec<GivenValue>, SettingsError> {
    let mut given = Vec::with_capacity(words.len());
    let mut remaining = words.iter().peekable();
    while let Some(word) = remaining.next() {
        let option_word = take_apart(word)?;
        let value = if option_word.is_negated {
            negated_value(&option_word)?
        } else {
            let next_word = remaining.peek().map(|next| next.as_str());
            let (value, takes_next_word) = plain_value(word, &option_word, next_word)?;
            if takes_next_word {
                remaining.next();
            }
            refuse_a_misread_protection(option_word.option, Form::Plain, &value)?;
            value
        };
        given.push(GivenValue {
            option: option_word.option,
            is_negation: option_word.is_negated && value == SWITCH_OFF,
            value,
        });
    }
    Ok(given)
}

/// The warnings for the words that turn an option on by two negations. A word that does not read has none:
/// [`read_command_line`] refuses it.
pub(super) fn double_negatives(words: &[String]) -> Vec<String> {
    let mut warnings = Vec::new();
    for option_word in words.iter().filter_map(|word| take_apart(word).ok()) {
        let turns_it_on = option_word.inline_value.filter(|value| !is_on(value));
        if let Some(value) = turns_it_on.filter(|_| option_word.is_negated) {
            warnings.push(double_negative_warning(option_word.option.name, value));
        }
    }
    warnings
}

/// The option a word names: `-name`, `--name`, `-name=value`, `-noname`.
fn take_apart(word: &str) -> Result<OptionWord<'_>, SettingsError> {
    let Some(after_dash) = word.strip_prefix('-') else {
        return Err(SettingsError::UnexpectedWord {
            word: word.to_owned(),
        });
    };
    let (body, has_double_dash) = match after_dash.strip_prefix('-') {
        Some(body) => (body, true),
        None => (after_dash, false),
    };
    let (name, inline_value) = match body.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (body, None),
    };
    if let Some(option) = find_option(name) {
        return Ok(OptionWord {
            option,
            is_negated: false,
            inline_value,
            has_double_dash,
        });
    }
    let negated = name.strip_prefix(NEGATION_PREFIX).and_then(find_option);
    let Some(option) = negated else {
        return Err(SettingsError::UnknownOption {
            given: word.to_owned(),
        });
    };
    Ok(OptionWord {
        option,
        is_negated: true,
        inline_value,
        has_double_dash,
    })
}

/// `-noname` is `0`, `-noname=1` too; `-noname=0`, a double negation, is `1`.
fn negated_value(option_word: &OptionWord<'_>) -> Result<String, SettingsError> {
    if option_word.option.negation == Negation::Forbidden {
        return Err(SettingsError::NegationForbidden {
            option: option_word.option.name,
        });
    }
    if let Some(written) = option_word.inline_value {
        refuse_a_misread_protection(option_word.option, Form::Negated, written)?;
    }
    let is_a_double_negative = option_word.inline_value.is_some_and(|value| !is_on(value));
    let value = if is_a_double_negative {
        SWITCH_ON
    } else {
        SWITCH_OFF
    };
    Ok(value.to_owned())
}

/// The value of a word that is not negated, and whether it is the next word (the older `--name
/// value` form, double dash only).
fn plain_value(
    word: &str,
    option_word: &OptionWord<'_>,
    next_word: Option<&str>,
) -> Result<(String, bool), SettingsError> {
    let option = option_word.option;
    if let Some(value) = option_word.inline_value {
        return Ok((value.to_owned(), false));
    }
    let older_form_value = next_word.filter(|_| option_word.has_double_dash);
    match option.kind {
        ValueKind::Switch => match older_form_value {
            Some(value @ (SWITCH_OFF | SWITCH_ON)) => Ok((value.to_owned(), true)),
            Some(_) | None => Ok((SWITCH_ON.to_owned(), false)),
        },
        // Alone, it has the empty value, which other nodes read as 0.
        ValueKind::Number(_) => match older_form_value.filter(|value| is_a_number(value)) {
            Some(value) => Ok((value.to_owned(), true)),
            None => Ok((String::new(), false)),
        },
        ValueKind::Text => match older_form_value {
            Some(value) => Ok((value.to_owned(), true)),
            None => Err(SettingsError::MissingValue {
                option: option.name,
                given: word.to_owned(),
            }),
        },
        // No word stands alone: one that is no option is this option's value.
        ValueKind::TextOrAlone => match older_form_value.filter(|value| !value.starts_with('-')) {
            Some(value) => Ok((value.to_owned(), true)),
            None => Ok((SWITCH_ON.to_owned(), false)),
        },
    }
}

/// Whether a word that follows an option can be its number, rather than another option.
fn is_a_number(word: &str) -> bool {
    word.parse::<i64>().is_ok()
}
