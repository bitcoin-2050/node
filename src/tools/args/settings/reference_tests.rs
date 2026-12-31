//! The options that nodes check themselves against (`tests/data/reference/{arguments_given,options_of_programs,settings}.json`): one by
//! one, then in every way to mix the command line, the file and the program itself. Of those mixes only the digest is known: what each
//! gives is written on its line as nodes write it, and the lines are hashed.

use std::fmt::Write as _;
use std::path::Path;

use serde_json::Value;

use super::{
    Lookup, SettingValue, Settings, is_in_the_default_section_alone, setting, settings_list,
};
use crate::chain::ChainName;
use crate::tools::args::paths::PathStyle;
use crate::tools::args::{ArgFlags, ArgsManager, OptionsCategory};
use crate::wallet::descriptor::display::hex_of;
use crate::wallet::hashes::double_sha256;

const QUESTION_COUNT: usize = 86;
const WINDOWS_QUESTION_COUNT: usize = 6;
const ONE_OPTION_COUNT: usize = 13;
const NUMBER_COUNT: usize = 31;
const COMMAND_LINE_COUNT: usize = 16;
/// The most actions that follow each other in one source.
const LONGEST_MERGE: usize = 3;
const LONGEST_CHAIN_CHOICE: usize = 2;
const MERGED_SETTING_COUNT: usize = 1_484;
const MERGED_VALUE_COUNT: usize = 47_488;
const CHAIN_CHOICE_COUNT: usize = 1_369;
const DEFAULTS: [(&str, i64); 2] = [("zzzzz", 99_999), ("", 0)];

fn table(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

fn options_of_programs() -> Value {
    table(include_str!(
        "../../../../tests/data/reference/options_of_programs.json"
    ))
}

fn rows(list: &Value, expected_count: usize) -> &[Value] {
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), expected_count);
    rows
}

fn words_of(list: &Value) -> Vec<Vec<u8>> {
    let words = list.as_array().unwrap().iter();
    words
        .map(|word| word.as_str().unwrap().as_bytes().to_vec())
        .collect()
}

fn program_with(names: &[&str]) -> ArgsManager {
    let mut args = ArgsManager::new(None);
    for name in names {
        args.add_arg(name, "", ArgFlags::ALLOW_ANY, OptionsCategory::Options);
    }
    args
}

fn text_of(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

fn answer_to(args: &ArgsManager, question: &Value) -> Value {
    let arguments = &question["arguments"];
    let name = arguments[0].as_str().unwrap();
    let default = &arguments[1];
    match question["asked"].as_str().unwrap() {
        "GetBoolArg" => args.get_bool_arg(name, default.as_bool().unwrap()).into(),
        "GetIntArg" => args.get_int_arg(name, default.as_i64().unwrap()).into(),
        "GetArg" => text_of(args.get_arg_or(name, default.as_str().unwrap())).into(),
        "GetPathArg" => {
            let default = Path::new(default.as_str().unwrap_or_default());
            args.get_path_arg(name, default).to_str().unwrap().into()
        }
        other => panic!("{other} is no known question"),
    }
}

/// The answer of the table. A path is written there with `/`: nodes compare two paths, for which the separators of the
/// system are all the same, and we compare two texts.
fn known_answer_to(question: &Value) -> Value {
    let answer = &question["answer"];
    if question["asked"] != "GetPathArg" {
        return answer.clone();
    }
    let path = answer.as_str().unwrap();
    PathStyle::current().with_its_separators(path).into()
}

#[test]
fn passing_every_known_question_about_the_words_given_has_its_answer() {
    let questions = table(include_str!(
        "../../../../tests/data/reference/arguments_given.json"
    ));
    let mut windows_count = 0;
    for question in rows(&questions, QUESTION_COUNT) {
        let is_of_windows = question.to_string().contains("C:");
        windows_count += usize::from(is_of_windows);
        if is_of_windows && !cfg!(windows) {
            continue;
        }
        let mut args = program_with(&["-foo", "-bar", "-dir"]);
        args.parse_parameters(&words_of(&question["words"]))
            .unwrap();
        assert_eq!(
            answer_to(&args, question),
            known_answer_to(question),
            "{question}"
        );
    }
    assert_eq!(windows_count, WINDOWS_QUESTION_COUNT);
}

/// `answer`, or `default` where the table says that the default comes back.
fn or_default(answer: &Value, default: Value) -> Value {
    if answer == "default" {
        return default;
    }
    answer.clone()
}

#[test]
fn passing_every_known_form_of_an_option_has_its_values() {
    for row in rows(&options_of_programs()["one_option"], ONE_OPTION_COUNT) {
        let mut args = program_with(&["-value"]);
        let words: Vec<Vec<u8>> = row["word"]
            .as_str()
            .map(|word| word.as_bytes().to_vec())
            .into_iter()
            .collect();
        args.parse_parameters(&words).unwrap();
        for (text, number) in DEFAULTS {
            let read_text = Value::from(text_of(args.get_arg_or("-value", text)));
            assert_eq!(read_text, or_default(&row["string"], text.into()), "{row}");
            let read_number = Value::from(args.get_int_arg("-value", number));
            assert_eq!(read_number, or_default(&row["int"], number.into()), "{row}");
        }
        for default in [false, true] {
            let read = Value::from(args.get_bool_arg("-value", default));
            assert_eq!(read, or_default(&row["bool"], default.into()), "{row}");
        }
        let list: Vec<String> = args.get_args("-value").into_iter().map(text_of).collect();
        assert_eq!(Value::from(list), row["list"], "{row}");
    }
}

#[test]
fn passing_every_known_value_is_read_as_a_switch_and_as_a_number() {
    for row in rows(&options_of_programs()["numbers"], NUMBER_COUNT) {
        let mut args = program_with(&["-value"]);
        let word = format!("-value={}", row["value"].as_str().unwrap());
        args.parse_parameters(&[word.into_bytes()]).unwrap();
        for default in [false, true] {
            let is_on = args.get_bool_arg("-value", default);
            assert_eq!(is_on, row["switch"].as_bool().unwrap(), "{row}");
        }
        for (_, default) in DEFAULTS {
            let number = args.get_int_arg("-value", default);
            assert_eq!(number, row["number"].as_i64().unwrap(), "{row}");
        }
    }
}

/// A program of three commands: the second takes `-opt1`, the third `-opt1` and `-opt2`; `-opt3` goes with all of them.
fn program_with_commands() -> ArgsManager {
    let mut args = ArgsManager::new(None);
    let flags = ArgFlags::ALLOW_ANY.with(ArgFlags::DISALLOW_NEGATION);
    let of_commands = OptionsCategory::CommandOptions;
    args.add_arg("-opt1=<file name>", "Opt 1", flags, of_commands);
    args.add_arg("-opt2=<file name>", "Opt 2", flags, of_commands);
    args.add_arg(
        "-opt3=<file name>",
        "Opt 3",
        flags,
        OptionsCategory::Options,
    );
    args.add_command("cmd1", "No specific options", &[]);
    args.add_command("cmd2", "Opt 1", &["-opt1"]);
    args.add_command("cmd3", "Opt 1 or 2", &["-opt1", "-opt2"]);
    args
}

#[test]
fn breaking_every_known_option_of_another_command_is_refused() {
    for row in rows(&options_of_programs()["commands"], COMMAND_LINE_COUNT) {
        let mut args = program_with_commands();
        let is_read = args.parse_parameters(&words_of(&row[0])).is_ok();
        let command = args.get_command();
        let outcome = match (is_read, &command) {
            (false, _) => "PARSE_FAIL",
            (true, None) => "NO_COMMAND",
            (true, Some(command)) => {
                let name = str::from_utf8(&command.command).unwrap();
                let errors = args.command_option_errors(name);
                if errors.is_empty() {
                    "SUCCESS"
                } else {
                    "COMMAND_OPTS"
                }
            }
        };
        assert_eq!(outcome, row[1], "{row}");
    }
}

/// What one source says of an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Set,
    Negate,
    SectionSet,
    SectionNegate,
}

const ACTIONS_OF_THE_COMMAND_LINE: [Action; 2] = [Action::Set, Action::Negate];
const ACTIONS_OF_THE_FILE: [Action; 4] = [
    Action::Set,
    Action::Negate,
    Action::SectionSet,
    Action::SectionNegate,
];

/// Every list of at most `longest` actions where none comes twice in a row, in the order that the digests were made in: the shorter
/// first, and the first action turning fastest.
fn action_lists<Act: Copy + PartialEq>(actions: &[Act], longest: usize) -> Vec<Vec<Act>> {
    let mut lists = vec![Vec::new()];
    let mut of_this_length = lists.clone();
    for _ in 0..longest {
        let shorter = std::mem::take(&mut of_this_length);
        for last in actions {
            for front in shorter.iter().filter(|front| front.last() != Some(last)) {
                of_this_length.push([front.as_slice(), &[*last]].concat());
            }
        }
        lists.extend(of_this_length.iter().cloned());
    }
    lists
}

fn digest(lines: &str) -> String {
    hex_of(&double_sha256(lines.as_bytes()))
}

fn json_of(value: &SettingValue) -> String {
    match value {
        SettingValue::Text(text) => format!("\"{}\"", str::from_utf8(text).unwrap()),
        SettingValue::False => "false".to_owned(),
        SettingValue::True => "true".to_owned(),
    }
}

/// The settings that `on_the_line` and `in_the_file` make of the option, and the start of their line.
fn merged_settings(
    on_the_line: &[Action],
    in_the_file: &[Action],
    is_forced: bool,
    name: &str,
) -> (Settings, String) {
    let network = ChainName::Mainnet.text();
    let mut settings = Settings::default();
    let mut line = String::new();
    let mut value_number = 0;
    let mut say = |action: Action, letter: char, prefix: &str, values: &mut Vec<SettingValue>| {
        if matches!(action, Action::Negate | Action::SectionNegate) {
            values.push(SettingValue::False);
            write!(line, " {prefix}no{name}").unwrap();
            return;
        }
        for _ in 0..2 {
            value_number += 1;
            let text = format!("{letter}{value_number}");
            write!(line, " {prefix}{name}={text}").unwrap();
            values.push(SettingValue::Text(text.into_bytes()));
        }
    };
    for action in on_the_line {
        let values = settings.command_line.entry(name.to_owned()).or_default();
        say(*action, 'a', "-", values);
    }
    for action in in_the_file {
        let is_in_section = matches!(action, Action::SectionSet | Action::SectionNegate);
        let section = if is_in_section { network } else { "" };
        let prefix = if is_in_section { "main." } else { "" };
        let of_section = settings.config.entry(section.to_owned()).or_default();
        say(
            *action,
            'c',
            prefix,
            of_section.entry(name.to_owned()).or_default(),
        );
    }
    if is_forced {
        let forced = SettingValue::Text(b"forced".to_vec());
        settings.forced.insert(name.to_owned(), forced);
        line = format!(" {name}=forced{line}");
    }
    (settings, line)
}

#[test]
fn derived_every_mix_of_the_settings_has_the_known_digest() {
    let mut lines = String::new();
    for on_the_line in action_lists(&ACTIONS_OF_THE_COMMAND_LINE, LONGEST_MERGE) {
        for in_the_file in action_lists(&ACTIONS_OF_THE_FILE, LONGEST_MERGE) {
            for (is_forced, ignores_default_section) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                let name = if ignores_default_section {
                    "wallet"
                } else {
                    "server"
                };
                let (settings, start) =
                    merged_settings(&on_the_line, &in_the_file, is_forced, name);
                let lookup = Lookup {
                    section: ChainName::Mainnet.text(),
                    name,
                    ignores_default_section,
                };
                let chosen = setting(&settings, &lookup, false);
                let chosen = chosen.map_or_else(|| "null".to_owned(), |value| json_of(&value));
                write!(lines, "{start} || {chosen} |").unwrap();
                for value in settings_list(&settings, &lookup) {
                    write!(lines, " {}", json_of(&value)).unwrap();
                }
                lines.push_str(" |");
                if is_in_the_default_section_alone(&settings, &lookup) {
                    lines.push_str(" ignored");
                }
                lines.push('\n');
            }
        }
    }
    assert_eq!(lines.lines().count(), MERGED_SETTING_COUNT);
    let known = table(include_str!(
        "../../../../tests/data/reference/settings.json"
    ));
    assert_eq!(digest(&lines), known["digest_of_merged_settings"]);
}

const CHAINS: [ChainName; 4] = [
    ChainName::Mainnet,
    ChainName::Testnet3,
    ChainName::Testnet4,
    ChainName::Signet,
];

/// The options that `actions` write, one text for each.
fn written_options(
    actions: &[Action],
    section: ChainName,
    name: &str,
    letter: char,
) -> Vec<String> {
    let mut written = Vec::new();
    let mut value_number = 0;
    for action in actions {
        let prefix = match action {
            Action::Set | Action::Negate => String::new(),
            Action::SectionSet | Action::SectionNegate => format!("{}.", section.text()),
        };
        if matches!(action, Action::Negate | Action::SectionNegate) {
            written.push(format!("{prefix}no{name}=1"));
            continue;
        }
        for _ in 0..2 {
            value_number += 1;
            written.push(format!("{prefix}{name}={letter}{value_number}"));
        }
    }
    written
}

/// One way to give an option, and to whom.
#[derive(Clone, Copy)]
struct Mix<'actions> {
    on_the_line: &'actions [Action],
    in_the_file: &'actions [Action],
    is_soft_set: bool,
    is_force_set: bool,
    section: ChainName,
    network: ChainName,
    is_of_one_network: bool,
}

/// What `mix` gives, on its line.
fn line_of(mix: &Mix<'_>) -> String {
    let name = if mix.is_of_one_network {
        "wallet"
    } else {
        "server"
    };
    let dashed_name = format!("-{name}");
    let mut args = ArgsManager::new(None);
    args.select_network(mix.network);
    let flags = if mix.is_of_one_network {
        ArgFlags::ALLOW_ANY.with(ArgFlags::NETWORK_ONLY)
    } else {
        ArgFlags::ALLOW_ANY
    };
    args.add_arg(&dashed_name, "", flags, OptionsCategory::Options);
    let mut line = format!("net={}", mix.network.text());
    let mut words = Vec::new();
    for option in written_options(mix.on_the_line, mix.section, name, 'a') {
        write!(line, " -{option}").unwrap();
        words.push(format!("-{option}").into_bytes());
    }
    args.parse_parameters(&words).unwrap();
    let mut file = String::new();
    for option in written_options(mix.in_the_file, mix.section, name, 'c') {
        write!(line, " {option}").unwrap();
        writeln!(file, "{option}").unwrap();
    }
    args.read_config_text(file.as_bytes(), false).unwrap();
    if mix.is_soft_set {
        line.push_str(" soft");
        if !args.is_arg_set(&dashed_name) {
            args.force_set_arg(&dashed_name, b"soft1".to_vec());
        }
    }
    if mix.is_force_set {
        line.push_str(" force");
        args.force_set_arg(&dashed_name, b"force1".to_vec());
        args.force_set_arg(&dashed_name, b"force2".to_vec());
    }
    write!(line, " || {}", values_read(&args, &dashed_name)).unwrap();
    let is_ignored = is_in_the_default_section_alone(&args.settings, &args.lookup(&dashed_name));
    if mix.is_of_one_network && mix.network != ChainName::Mainnet && is_ignored {
        write!(line, " | ignored {dashed_name}").unwrap();
    }
    line
}

/// `unset`, `negated`, or the value then every value.
fn values_read(args: &ArgsManager, dashed_name: &str) -> String {
    let list = args.get_args(dashed_name);
    if !args.is_arg_set(dashed_name) {
        assert_eq!(args.get_arg(dashed_name), None);
        assert_eq!(list, Vec::<Vec<u8>>::new());
        return "unset".to_owned();
    }
    let chosen = text_of(args.get_arg_or(dashed_name, "default"));
    if args.is_arg_negated(dashed_name) {
        assert_eq!(chosen, "0");
        assert_eq!(list, Vec::<Vec<u8>>::new());
        return "negated".to_owned();
    }
    let mut read = format!("{chosen} |");
    for value in list {
        write!(read, " {}", text_of(value)).unwrap();
    }
    read
}

#[test]
fn derived_every_mix_of_the_command_line_and_of_the_file_has_the_known_digest() {
    let mut lines = String::new();
    let mut line_count = 0;
    let files = action_lists(&ACTIONS_OF_THE_FILE, LONGEST_MERGE);
    for on_the_line in action_lists(&ACTIONS_OF_THE_COMMAND_LINE, LONGEST_MERGE) {
        for in_the_file in &files {
            for choice in 0..128_usize {
                let is_bit_set = |bit: u32| choice >> bit & 1 == 1;
                let mix = Mix {
                    on_the_line: &on_the_line,
                    in_the_file,
                    is_soft_set: is_bit_set(6),
                    is_force_set: is_bit_set(5),
                    section: CHAINS[choice >> 3 & 3],
                    network: CHAINS[choice >> 1 & 3],
                    is_of_one_network: is_bit_set(0),
                };
                lines.push_str(&line_of(&mix));
                lines.push('\n');
                line_count += 1;
            }
        }
    }
    assert_eq!(line_count, MERGED_VALUE_COUNT);
    let known = options_of_programs();
    assert_eq!(digest(&lines), known["digest_of_merged_values"]);
}

#[test]
fn derived_every_choice_of_a_chain_has_the_known_digest() {
    let choices = [
        "testnet4=1",
        "testnet4=0",
        "notestnet4=1",
        "regtest=1",
        "regtest=0",
        "noregtest=1",
    ];
    let lists = action_lists(&choices, LONGEST_CHAIN_CHOICE);
    let mut lines = String::new();
    for on_the_line in &lists {
        for in_the_file in &lists {
            let mut args = program_with(&["-regtest", "-testnet4"]);
            let words = on_the_line.iter().map(|option| format!("-{option}"));
            let words: Vec<String> = words.collect();
            for word in words
                .iter()
                .map(String::as_str)
                .chain(in_the_file.iter().copied())
            {
                write!(lines, " {word}").unwrap();
            }
            let words: Vec<Vec<u8>> = words.into_iter().map(String::into_bytes).collect();
            args.parse_parameters(&words).unwrap();
            args.read_config_text(in_the_file.join("\n").as_bytes(), false)
                .unwrap();
            let chosen = match args.chain_type_name() {
                Ok(name) => text_of(name),
                Err(message) => format!("error: {message}"),
            };
            writeln!(lines, " || {chosen}").unwrap();
        }
    }
    assert_eq!(lines.lines().count(), CHAIN_CHOICE_COUNT);
    let known = options_of_programs();
    assert_eq!(digest(&lines), known["digest_of_chosen_chains"]);
}
