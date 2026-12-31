//! The command line and the file, mixed: what the node reads is what the programs beside it read
//! ([`ArgsManager`]), whose every mix has the digest that nodes check themselves against.

use std::fmt::Write as _;

use super::command_line::read_command_line;
use super::config_file::parse_config;
use super::registry::{Negation, OPTIONS};
use super::tests::{scratch, settings_with_config, value_after, values_after};
use super::{SettingsError, chain_of, interpret_config, merge};
use crate::arguments::parse_arguments;
use crate::chain::ChainName;
use crate::interface_options::split_interface_arguments;
use crate::tools::args::{ArgFlags, ArgsManager, OptionsCategory};

/// What one source says of an option: nothing, values, `no` for its negation.
const SOURCES: [&[&str]; 8] = [
    &[],
    &["first"],
    &["no"],
    &["first", "second"],
    &["first", "no"],
    &["no", "first"],
    &["no", "first", "second"],
    &["first", "no", "second"],
];
const NETWORKS: [&str; 2] = ["main", "regtest"];
const MIX_COUNT: usize = SOURCES.len() * SOURCES.len() * SOURCES.len() * NETWORKS.len();
/// The words that name a network, alone or two of them, on the line and in the file.
const NETWORK_WORDS: [&str; 7] = [
    "",
    "testnet4=1",
    "testnet4=0",
    "notestnet4=1",
    "regtest=1",
    "regtest=0",
    "noregtest=1",
];

/// An option of the node, and the words its values are written with: from the line, from the top part of the file, from the section.
struct Tried {
    name: &'static str,
    values: [[&'static str; 2]; 3],
    is_of_one_network: bool,
}

const LISTS: [Tried; 2] = [
    Tried {
        name: "addnode",
        values: [
            ["10.0.0.1", "10.0.0.2"],
            ["10.0.1.1", "10.0.1.2"],
            ["10.0.2.1", "10.0.2.2"],
        ],
        is_of_one_network: true,
    },
    Tried {
        name: "rpcallowip",
        values: [
            ["10.0.0.1", "10.0.0.2"],
            ["10.0.1.1", "10.0.1.2"],
            ["10.0.2.1", "10.0.2.2"],
        ],
        is_of_one_network: false,
    },
];
const SINGLES: [Tried; 2] = [
    Tried {
        name: "port",
        values: [["9001", "9002"], ["9011", "9012"], ["9021", "9022"]],
        is_of_one_network: true,
    },
    Tried {
        name: "dbcache",
        values: [["301", "302"], ["311", "312"], ["321", "322"]],
        is_of_one_network: false,
    },
];

/// The options that `source` writes.
fn written(name: &str, source: &[&str], values: [&str; 2]) -> Vec<String> {
    let option_of = |said: &&str| match *said {
        "no" => format!("no{name}=1"),
        "first" => format!("{name}={}", values[0]),
        _ => format!("{name}={}", values[1]),
    };
    source.iter().map(option_of).collect()
}

fn proven_reader(tried: &Tried, network: &str, line: &[String], file: &str) -> ArgsManager {
    let mut flags = ArgFlags::ALLOW_ANY;
    if tried.is_of_one_network {
        flags = flags.with(ArgFlags::NETWORK_ONLY);
    }
    let mut args = ArgsManager::new(None);
    let dashed_name = format!("-{}", tried.name);
    args.add_arg(&dashed_name, "", flags, OptionsCategory::Options);
    args.select_network(network.parse::<ChainName>().unwrap());
    let words: Vec<Vec<u8>> = line.iter().map(|word| word.clone().into_bytes()).collect();
    args.parse_parameters(&words).unwrap();
    args.read_config_text(file.as_bytes(), false).unwrap();
    args
}

fn texts_of(values: Vec<Vec<u8>>) -> Vec<String> {
    let texts = values.into_iter().map(String::from_utf8);
    texts.collect::<Result<_, _>>().unwrap()
}

/// What the node reads for the option `name`.
fn values_read_by_the_node(name: &str, network: &str, line: &[String], file: &str) -> Vec<String> {
    let given = read_command_line(line).unwrap();
    let config = interpret_config(&parse_config(file).unwrap(), &mut Vec::new()).unwrap();
    let chain: ChainName = network.parse().unwrap();
    let mut merged = merge(&given, &config, chain, &mut Vec::new());
    merged.remove(name).unwrap_or_default()
}

/// Reads every mix of `tried` in both ways, and returns how many were read.
fn count_same_mixes(tried: &Tried, known_values: fn(&ArgsManager, &str) -> Vec<Vec<u8>>) -> usize {
    let [of_line, of_top_part, of_section] = tried.values;
    let mut mix_count = 0;
    for line in SOURCES {
        let mut words = written(tried.name, line, of_line);
        for word in &mut words {
            word.insert(0, '-');
        }
        for top_part in SOURCES {
            for section in SOURCES {
                for network in NETWORKS {
                    let mut file = written(tried.name, top_part, of_top_part).join("\n");
                    let section = written(tried.name, section, of_section).join("\n");
                    write!(file, "\n[{network}]\n{section}\n").unwrap();
                    let args = proven_reader(tried, network, &words, &file);
                    let known = texts_of(known_values(&args, &format!("-{}", tried.name)));
                    let read = values_read_by_the_node(tried.name, network, &words, &file);
                    assert_eq!(read, known, "{words:?} with the file:\n{file}");
                    mix_count += 1;
                }
            }
        }
    }
    mix_count
}

#[test]
fn derived_every_mix_of_a_repeatable_option_is_read_as_the_proven_reader_reads_it() {
    for tried in &LISTS {
        let mix_count = count_same_mixes(tried, ArgsManager::get_args);
        assert_eq!(mix_count, MIX_COUNT);
    }
}

#[test]
fn derived_every_mix_of_an_option_of_one_value_is_read_as_the_proven_reader_reads_it() {
    let value_of = |args: &ArgsManager, name: &str| args.get_arg(name).into_iter().collect();
    for tried in &SINGLES {
        let mix_count = count_same_mixes(tried, value_of);
        assert_eq!(mix_count, MIX_COUNT);
    }
}

/// The network that the node reads, `None` when two are named.
fn network_read_by_the_node(line: &[String], file: &str) -> Option<String> {
    let given = read_command_line(line).unwrap();
    let config = interpret_config(&parse_config(file).unwrap(), &mut Vec::new()).unwrap();
    match chain_of(&given, &config, None) {
        Ok(chain) => Some(chain.text().to_owned()),
        Err(SettingsError::ConflictingNetworks { .. }) => None,
        Err(other) => panic!("{other}"),
    }
}

#[test]
fn derived_every_choice_of_a_network_is_the_one_of_the_proven_reader() {
    let mut conflict_count = 0;
    for line_word in NETWORK_WORDS {
        for first in NETWORK_WORDS {
            for second in NETWORK_WORDS {
                let file = format!("{first}\n{second}\n");
                let line: Vec<String> = if line_word.is_empty() {
                    Vec::new()
                } else {
                    vec![format!("-{line_word}")]
                };
                let mut args = ArgsManager::new(None);
                args.add_hidden_args(&["-regtest", "-testnet4"]);
                let words: Vec<Vec<u8>> =
                    line.iter().map(|word| word.clone().into_bytes()).collect();
                args.parse_parameters(&words).unwrap();
                args.read_config_text(file.as_bytes(), false).unwrap();
                let known = args.chain_type_name().ok();
                let known = known.map(|name| String::from_utf8(name).unwrap());
                let read = network_read_by_the_node(&line, &file);
                assert_eq!(read, known, "{line:?} with the file:\n{file}");
                conflict_count += usize::from(known.is_none());
            }
        }
    }
    assert_ne!(conflict_count, 0);
}

#[test]
fn passing_the_peers_of_the_file_stay_beside_those_of_the_command_line() {
    let directory = scratch("peers-of-both");
    let file = "addnode=10.0.1.1\n[regtest]\naddnode=10.0.2.1\n";

    let on_main = settings_with_config(&directory, file, &["-addnode=10.0.0.1"]).unwrap();
    let on_regtest =
        settings_with_config(&directory, file, &["-regtest", "-addnode=10.0.0.1"]).unwrap();

    assert_eq!(
        values_after(&on_main, "--addnode"),
        ["10.0.0.1", "10.0.1.1"]
    );
    assert_eq!(
        values_after(&on_regtest, "--addnode"),
        ["10.0.0.1", "10.0.2.1"]
    );
}

#[test]
fn inverse_a_negation_takes_back_the_addresses_allowed_before_it() {
    let directory = scratch("addresses-taken-back");
    let file = "rpcallowip=10.0.1.1\n";

    let kept = settings_with_config(&directory, file, &[]).unwrap();
    let taken_back = settings_with_config(&directory, file, &["-norpcallowip"]).unwrap();

    assert_eq!(values_after(&kept, "--rpcallowip"), ["10.0.1.1"]);
    assert_eq!(value_after(&taken_back, "--rpcallowip"), None);
}

#[test]
fn neutral_a_value_taken_back_in_the_top_part_gives_no_warning() {
    let directory = scratch("no-warning");
    let section = "[regtest]\n";

    let left_out = settings_with_config(&directory, "port=9011\n", &["-regtest"]).unwrap_err();
    let taken_back =
        settings_with_config(&directory, "port=9011\nnoport=1\n", &["-regtest"]).unwrap();
    let said_again = format!("port=9011\n{section}port=9021\n");
    let said_again = settings_with_config(&directory, &said_again, &["-regtest"]).unwrap();

    let warning =
        "Config setting for -port only applied on regtest network when in [regtest] section.";
    assert_eq!(left_out.to_string(), warning);
    assert_eq!(taken_back.warnings, Vec::<String>::new());
    assert_eq!(said_again.warnings, Vec::<String>::new());
}

#[test]
fn neutral_an_option_only_taken_back_leaves_the_node_as_without_it() {
    let directory = scratch("only-taken-back");
    let plain = settings_with_config(&directory, "", &["-regtest"]).unwrap();
    let mut option_count = 0;
    for option in OPTIONS
        .iter()
        .filter(|option| option.negation == Negation::TakesBack)
    {
        let word = format!("-no{}", option.name);
        let settings = settings_with_config(&directory, "", &["-regtest", &word]).unwrap();
        assert_eq!(settings.words, plain.words, "{word}");
        option_count += 1;
    }
    assert_ne!(option_count, 0);
    let (_, of_the_node) = split_interface_arguments(&plain.words).unwrap();
    parse_arguments(&of_the_node).unwrap();
}

#[test]
fn breaking_a_name_of_another_section_inside_one_is_no_option() {
    let directory = scratch("section-in-section");
    let file = "[regtest]\nmain.dbcache=311\ndbcache.dbcache=312\n";

    let settings = settings_with_config(&directory, file, &["-regtest"]).unwrap();

    assert_eq!(value_after(&settings, "--dbcache"), None);
    assert_eq!(
        settings.warnings,
        [
            "Ignoring unknown configuration value regtest.main.dbcache",
            "Ignoring unknown configuration value regtest.dbcache.dbcache",
        ]
    );
}
