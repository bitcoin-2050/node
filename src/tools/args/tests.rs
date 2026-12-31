//! Tests of the options and the configuration file.

use std::path::{Path, PathBuf};

use super::config::{ConfigError, config_options};
use super::{ArgFlags, ArgsManager, OptionsCategory};
use crate::chain::ChainName;
use crate::tools::test_support::scratch_directory;

fn words(texts: &[&str]) -> Vec<Vec<u8>> {
    texts.iter().map(|text| text.as_bytes().to_vec()).collect()
}

/// A manager with a few options.
fn manager() -> ArgsManager {
    let mut args = ArgsManager::new(Some(PathBuf::from("/home/user")));
    declare_general_options(&mut args);
    declare_chain_and_cli_options(&mut args);
    args
}

fn declare_general_options(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    let no_negation = any.with(ArgFlags::DISALLOW_NEGATION);
    let options = OptionsCategory::Options;
    args.add_arg("-help", "Show this text (also -h or -?)", any, options);
    args.add_hidden_args(&["-h", "-?"]);
    args.add_arg("-datadir=<dir>", "The data directory", no_negation, options);
    args.add_arg("-conf=<file>", "The configuration file.", any, options);
    args.add_arg(
        "-rpcport=<port>",
        "The port of the node",
        any.with(ArgFlags::NETWORK_ONLY),
        options,
    );
    args.add_arg("-rpcuser=<user>", "The name of the user", any, options);
    let no_elision = no_negation.with(ArgFlags::DISALLOW_ELISION);
    args.add_arg(
        "-rpcid=<id>",
        "The id that the call carries",
        no_elision,
        options,
    );
    args.add_arg("-named", "Give the arguments by name", any, options);
}

fn declare_chain_and_cli_options(args: &mut ArgsManager) {
    let any = ArgFlags::ALLOW_ANY;
    let chain = OptionsCategory::ChainParams;
    args.add_arg("-chain=<chain>", "Use the chain <chain>", any, chain);
    args.add_arg(
        "-regtest",
        "Use a chain of your own",
        any.with(ArgFlags::DEBUG_ONLY),
        chain,
    );
    args.add_arg("-testnet4", "Use the testnet4 chain.", any, chain);
    let cli = OptionsCategory::CliCommands;
    args.add_arg("-getinfo", "Tell the main things", any, cli);
    args.add_arg("-netinfo", "Show the peers", any, cli);
}

fn parsed(texts: &[&str]) -> ArgsManager {
    let mut args = manager();
    args.parse_parameters(&words(texts)).unwrap();
    args
}

#[test]
fn passing_the_option_forms_all_read() {
    let args = parsed(&[
        "-rpcuser=alice",
        "--rpcport=1234",
        "-named",
        "getblock",
        "-x",
        "y=z",
    ]);
    assert_eq!(args.get_arg("-rpcuser"), Some(b"alice".to_vec()));
    assert_eq!(args.get_arg("-rpcport"), Some(b"1234".to_vec()));
    assert!(args.get_bool_arg("-named", false));
    let command = args.get_command().unwrap();
    assert_eq!(command.command, Vec::<u8>::new());
    assert_eq!(command.args, words(&["getblock", "-x", "y=z"]));
}

#[test]
fn passing_the_file_is_read_with_its_sections() {
    let mut args = parsed(&["-regtest"]);
    args.read_config_text(
        b"rpcuser=top\n[regtest]\nrpcport=1111\nmain.rpcport=2222\n",
        true,
    )
    .unwrap();
    args.select_network(args.chain_type().unwrap());
    assert_eq!(args.get_arg("-rpcport"), Some(b"1111".to_vec()));
    assert_eq!(args.get_arg("-rpcuser"), Some(b"top".to_vec()));
}

#[test]
fn breaking_the_command_line_errors_are_as_expected() {
    let cases: [(&[&str], &str); 5] = [
        (&["-foo"], "Invalid parameter -foo"),
        (
            &["-regtest.rpcport=1"],
            "Invalid parameter -regtest.rpcport=1",
        ),
        (
            &["-nodatadir"],
            "Negating of -datadir is meaningless and therefore forbidden",
        ),
        (
            &["-rpcid"],
            "Can not set -rpcid with no value. Please specify value with -rpcid=value.",
        ),
        (&["--nofoo=1"], "Invalid parameter --nofoo=1"),
    ];
    for (texts, message) in cases {
        let mut args = manager();
        assert_eq!(
            args.parse_parameters(&words(texts)),
            Err(message.to_owned()),
            "{texts:?}"
        );
    }
}

#[test]
fn breaking_the_file_errors_are_as_expected() {
    let cases: [(&[u8], &str); 5] = [
        (
            b"-rpcuser=a",
            "parse error on line 1: -rpcuser=a, options in configuration file must be specified without leading -",
        ),
        (b"\nrpcuser", "parse error on line 2: rpcuser"),
        (
            b"nolisten",
            "parse error on line 1: nolisten, if you intended to specify a negated option, use nolisten=1 instead",
        ),
        (
            b"rpcpassword=a#b",
            "parse error on line 1, using # in rpcpassword can be ambiguous and should be avoided",
        ),
        (
            b"conf=other.conf",
            "conf cannot be set in the configuration file; use includeconf= if you want to include additional config files",
        ),
    ];
    for (text, message) in cases {
        let mut args = manager();
        assert_eq!(args.read_config_text(text, true), Err(message.to_owned()));
    }
    let mut strict = manager();
    assert_eq!(
        strict.read_config_text(b"unknown=1", false),
        Err("Invalid configuration value unknown".to_owned())
    );
}

#[test]
fn breaking_two_networks_or_an_unknown_one_are_refused() {
    let both = parsed(&["-regtest", "-testnet4"]);
    assert_eq!(
        both.chain_type(),
        Err("Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one.".to_owned())
    );
    let unknown = parsed(&["-chain=moon"]);
    assert_eq!(unknown.chain_type(), Err("Unknown chain moon.".to_owned()));
    assert_eq!(unknown.chain_type_name(), Ok(b"moon".to_vec()));
}

#[test]
fn breaking_two_cli_commands_are_refused_negations_included() {
    let both = parsed(&["-netinfo", "-nogetinfo"]);
    assert_eq!(
        both.check_multiple_cli_args(),
        Err("Only one of -getinfo, -netinfo may be specified.".to_owned())
    );
}

#[test]
fn neutral_a_network_only_option_of_the_top_part_is_not_read_off_main() {
    let mut args = parsed(&["-regtest"]);
    args.read_config_text(b"rpcport=1111\nrpcuser=bob\n", true)
        .unwrap();
    args.select_network(ChainName::Regtest);
    assert_eq!(args.get_arg("-rpcport"), None);
    assert_eq!(args.get_arg("-rpcuser"), Some(b"bob".to_vec()));
    let mut on_main = parsed(&[]);
    on_main.read_config_text(b"rpcport=1111\n", true).unwrap();
    on_main.select_network(ChainName::Mainnet);
    assert_eq!(on_main.get_arg("-rpcport"), Some(b"1111".to_vec()));
}

#[test]
fn neutral_an_unknown_name_in_the_file_and_comments_change_nothing() {
    let mut args = parsed(&[]);
    args.read_config_text(
        b"# comment\nunknown=1\n\n  rpcuser = carol # comment\n",
        true,
    )
    .unwrap();
    assert_eq!(args.get_arg("-rpcuser"), Some(b"carol".to_vec()));
    assert!(!args.is_arg_set("-unknown"));
}

#[test]
fn inverse_negation_and_double_negation_set_opposite_values() {
    let negated = parsed(&["-nonamed"]);
    assert!(!negated.get_bool_arg("-named", true));
    assert!(negated.is_arg_negated("-named"));
    assert_eq!(negated.get_arg("-named"), Some(b"0".to_vec()));
    let double = parsed(&["-nonamed=0"]);
    assert!(double.get_bool_arg("-named", false));
    assert_eq!(double.get_arg("-named"), Some(b"1".to_vec()));
}

#[test]
fn inverse_the_command_line_wins_over_the_file_and_the_file_keeps_its_first_value() {
    let mut args = parsed(&["-rpcuser=cli"]);
    args.read_config_text(b"rpcuser=one\nrpcuser=two\n", true)
        .unwrap();
    assert_eq!(args.get_arg("-rpcuser"), Some(b"cli".to_vec()));
    let mut file_only = parsed(&[]);
    file_only
        .read_config_text(b"rpcuser=one\nrpcuser=two\n", true)
        .unwrap();
    assert_eq!(file_only.get_arg("-rpcuser"), Some(b"one".to_vec()));
}

#[test]
fn derived_a_missing_default_file_is_fine_and_a_missing_given_one_is_not() {
    let directory = scratch_directory("config-files");
    let data_directory = format!("-datadir={}", directory.display());
    let mut default_file = parsed(&[data_directory.as_str()]);
    assert_eq!(default_file.read_config_files(true), Ok(()));
    assert_eq!(
        default_file.config_file_path(),
        directory.join("bitcoin.conf")
    );
    let mut given_file = parsed(&[data_directory.as_str(), "-conf=missing.conf"]);
    let expected = format!(
        "specified config file \"{}\" could not be opened.",
        directory.join("missing.conf").display()
    );
    assert_eq!(
        given_file.read_config_files(true),
        Err(ConfigError::Refused(expected))
    );
    let mut no_file = parsed(&[data_directory.as_str(), "-noconf"]);
    assert_eq!(no_file.read_config_files(true), Ok(()));
    assert_eq!(no_file.config_file_path(), Path::new(""));
}

#[test]
fn derived_the_network_directory_and_the_cookie_path_follow_the_network() {
    // On Windows, the root is that of a drive.
    let root = std::path::absolute("/").unwrap();
    let elsewhere = root.join("abs/.cookie");
    let mut args = parsed(&[&format!("-datadir={}", root.display())]);
    args.select_network(ChainName::Regtest);
    assert_eq!(args.data_directory_network(), root.join("regtest"));
    assert_eq!(
        args.network_path_for(Path::new(".cookie")),
        root.join("regtest/.cookie")
    );
    assert_eq!(args.network_path_for(&elsewhere), elsewhere);
    let default = parsed(&[]);
    assert!(
        default.data_directory_base().ends_with("Bitcoin-2050")
            || default.data_directory_base().ends_with(".bitcoin-2050")
    );
}

#[test]
fn derived_the_help_lays_out_sections_in_the_order_and_hides_debug_options() {
    let help = manager().help_message();
    let options_at = help.find("Options:\n\n").unwrap();
    let chain_at = help.find("Chain selection options:\n\n").unwrap();
    let cli_at = help.find("CLI Commands:\n\n").unwrap();
    assert!(options_at < chain_at && chain_at < cli_at);
    assert!(!help.contains("-regtest"));
    assert!(!help.contains("  -h\n"));
    assert!(help.contains("  -datadir=<dir>\n       The data directory\n\n"));
}

#[test]
fn derived_the_file_lines_are_split_as_getline_splits_them() {
    let options = config_options(b"a=1\r\nb = 2 \n[x]\nc=3").unwrap();
    let names: Vec<&str> = options.iter().map(|option| option.name.as_str()).collect();
    assert_eq!(names, ["a", "b", "x.c"]);
    assert_eq!(options[1].value, b"2".to_vec());
}
