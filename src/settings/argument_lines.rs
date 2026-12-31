//! What the log says at the start of each option given, and of where: an operator then sees which of several places a
//! setting comes from. What opens a door is not written, only that it was given.

use super::ConfigValue;
use super::command_line::GivenValue;
use super::registry::OptionSpec;
use crate::wallet::settings_file::Settings;

/// The options whose value is a secret, or half of one.
const SECRET_OPTIONS: [&str; 4] = ["rpcauth", "rpcpassword", "rpcuser", "torpassword"];
const HIDDEN_VALUE: &str = "****";
const TURNED_OFF: &str = "false";

/// One line for each value of the file, then of the command line, in the order they were given.
pub(super) fn argument_lines(
    given: &[GivenValue],
    config: &[ConfigValue],
    kept: &[String],
) -> Vec<String> {
    let mut lines = Vec::with_capacity(given.len().saturating_add(config.len()));
    for value in config {
        let section = value.section.as_deref();
        let section = section.map_or_else(String::new, |section| format!("[{section}] "));
        let shown = shown_value(value.option, &value.value, value.is_negation);
        lines.push(format!(
            "Config file arg: {section}{}={shown}",
            value.option.name
        ));
    }
    lines.extend_from_slice(kept);
    for value in given {
        let shown = shown_value(value.option, &value.value, value.is_negation);
        lines.push(format!("Command-line arg: {}={shown}", value.option.name));
    }
    lines
}

/// The lines of `settings.json`.
pub(super) fn settings_file_lines(settings: &Settings) -> Vec<String> {
    let line = |(name, value): (&String, &serde_json::Value)| {
        if SECRET_OPTIONS.contains(&name.as_str()) {
            return format!("Setting file arg: {name} = {HIDDEN_VALUE}");
        }
        format!("Setting file arg: {name} = {value}")
    };
    settings.iter().map(line).collect()
}

/// `line`, a line of the file that does not read, as a message may repeat it: what follows the name of such an option is hidden.
pub(super) fn without_its_secret(line: &str) -> String {
    let end_of_name = |name: &&str| {
        line.find(name)
            .map(|start| start.saturating_add(name.len()))
    };
    let first_end = SECRET_OPTIONS.iter().filter_map(end_of_name).min();
    match first_end.and_then(|end| line.get(..end)) {
        Some(named) if named.len() < line.len() => format!("{named} {HIDDEN_VALUE}"),
        Some(_) | None => line.to_owned(),
    }
}

fn shown_value(option: &OptionSpec, value: &str, is_negation: bool) -> String {
    if SECRET_OPTIONS.contains(&option.name) {
        return HIDDEN_VALUE.to_owned();
    }
    if is_negation {
        return TURNED_OFF.to_owned();
    }
    serde_json::Value::from(value).to_string()
}

/// The warning for `-noname=0`, which turns the option `name` on: its writer may have meant the reverse.
pub(super) fn double_negative_warning(name: &str, value: &str) -> String {
    let is_secret = SECRET_OPTIONS.contains(&name);
    let value = if is_secret { HIDDEN_VALUE } else { value };
    format!("Parsed potentially confusing double-negative -{name}={value}")
}

#[cfg(test)]
mod tests {
    use super::super::tests::{scratch, settings_with_config};

    const FILE: &str = "regtest=1\nrpcpassword=of the file\n[regtest]\nserver=1\nlisten=0\n";

    fn lines_of(name: &str, line: &[&str]) -> Vec<String> {
        settings_with_config(&scratch(name), FILE, line)
            .unwrap()
            .argument_lines
    }

    #[test]
    fn passing_each_option_is_told_with_its_place() {
        let lines = lines_of("arg-lines", &["-addnode=some.node", "-nolisten"]);
        for expected in [
            "Config file arg: regtest=\"1\"",
            "Config file arg: [regtest] server=\"1\"",
            "Command-line arg: addnode=\"some.node\"",
            "Command-line arg: listen=false",
        ] {
            assert!(lines.iter().any(|line| line == expected), "{lines:?}");
        }
    }

    #[test]
    fn breaking_no_secret_is_told() {
        let secrets = [
            "-rpcuser=secret-user",
            "-rpcpassword=secret-password",
            "-torpassword=secret-tor",
        ];
        let lines = lines_of("arg-secrets", &secrets);
        assert!(lines.contains(&"Command-line arg: rpcuser=****".to_owned()));
        assert!(lines.contains(&"Config file arg: rpcpassword=****".to_owned()));
        let text = lines.join("\n");
        assert!(!text.contains("secret-"), "{text}");
        assert!(!text.contains("of the file"), "{text}");
    }

    /// `-norpcpassword=hunter2` turns the option on, as far as anybody can tell: the word is not repeated.
    #[test]
    fn breaking_a_password_behind_a_negation_is_not_told() {
        let directory = scratch("arg-negated-secret");
        let settings = settings_with_config(&directory, FILE, &["-norpcpassword=hunter2"]);
        let warnings = settings.unwrap().warnings.join("\n");
        assert!(
            warnings.contains("double-negative -rpcpassword=****"),
            "{warnings}"
        );
        assert!(!warnings.contains("hunter2"), "{warnings}");
    }

    #[test]
    fn derived_an_option_turned_on_by_two_negations_is_told_apart() {
        let directory = scratch("arg-double");
        let settings = settings_with_config(&directory, FILE, &["-nolisten=0"]).unwrap();
        let expected = "Parsed potentially confusing double-negative -listen=0";
        assert!(settings.warnings.iter().any(|warning| warning == expected));
        let usual = settings_with_config(&directory, FILE, &["-nolisten"]).unwrap();
        assert!(!usual.warnings.iter().any(|warning| warning == expected));
    }
}
