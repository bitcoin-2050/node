use std::path::{Path, PathBuf};

use super::data_directory::{
    Platform, default_data_directory, default_rpc_port, network_subdirectory,
};
use super::registry::{OPTIONS, in_the_options_names};
use super::{
    ConfigFileUse, NodeSettings, SettingsError, SettingsSources, help_text, read_settings,
};
use crate::arguments::{ArgumentError, NodeArguments, OptionName, parse_arguments};
use crate::chain::ChainName;
use crate::interface_options::split_interface_arguments;
use crate::logging::{LogCategory, RateLimit, TimestampForm};
use crate::storage::block_encoding::BlockEncoding;

/// A fresh directory for one test.
pub(super) fn scratch(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder()
        .join(format!("node-settings-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn words(text: &[&str]) -> Vec<String> {
    text.iter().map(|word| (*word).to_owned()).collect()
}

fn settings_of(command_line: &[String], home: &Path) -> Result<NodeSettings, SettingsError> {
    read_settings(&SettingsSources {
        command_line,
        home_directory: Some(home),
        platform: Platform::MacOs,
    })
}

/// The settings with `-datadir` set to `directory`, whose `bitcoin.conf` holds `config`.
pub(super) fn settings_with_config(
    directory: &Path,
    config: &str,
    extra: &[&str],
) -> Result<NodeSettings, SettingsError> {
    std::fs::write(directory.join("bitcoin.conf"), config).unwrap();
    let mut line = vec![format!("-datadir={}", directory.display())];
    line.extend(words(extra));
    settings_of(&line, directory)
}

/// The value following `word` in the settings' words, if any.
pub(super) fn value_after<'words>(
    settings: &'words NodeSettings,
    word: &str,
) -> Option<&'words str> {
    let position = settings.words.iter().position(|given| given == word)?;
    settings.words.get(position + 1).map(String::as_str)
}

pub(super) fn values_after(settings: &NodeSettings, word: &str) -> Vec<String> {
    let mut values = Vec::new();
    for pair in settings.words.windows(2) {
        if pair[0] == word {
            values.push(pair[1].clone());
        }
    }
    values
}

#[test]
fn passing_the_settings_syntax_reaches_the_node_readers() {
    let directory = scratch("settings-syntax");
    let datadir = format!("-datadir={}", directory.display());
    let line = words(&[
        &datadir,
        "-chain=regtest",
        "-connect=127.0.0.1:18444",
        "-prune=600",
        "-rpcport=19000",
    ]);

    let settings = settings_of(&line, &directory).unwrap();

    assert_eq!(settings.chain, ChainName::Regtest);
    assert_eq!(value_after(&settings, "--chain"), Some("regtest"));
    assert_eq!(value_after(&settings, "--peer"), Some("127.0.0.1:18444"));
    assert_eq!(value_after(&settings, "--prune"), Some("600"));
    assert_eq!(value_after(&settings, "--rpcport"), Some("19000"));
    let state_file = directory.join("regtest").join("utxo-set.bin");
    assert_eq!(
        value_after(&settings, "--state-file"),
        Some(state_file.display().to_string().as_str())
    );
}

#[test]
fn passing_no_option_at_all_is_the_main_network_with_the_default_services() {
    let home = scratch("no-option");

    let settings = settings_of(&[], &home).unwrap();

    let data_directory = home.join("Library/Application Support/Bitcoin-2050");
    assert_eq!(settings.chain, ChainName::Mainnet);
    assert_eq!(settings.data_directory, data_directory);
    assert_eq!(settings.network_directory, data_directory);
    assert_eq!(
        settings.config_file,
        ConfigFileUse::Absent(data_directory.join("bitcoin.conf"))
    );
    assert_eq!(value_after(&settings, "--prune"), Some("550"));
    assert_eq!(value_after(&settings, "--rpcport"), Some("8332"));
    assert_eq!(settings.warnings, Vec::<String>::new());
}

#[test]
fn passing_the_configuration_file_sets_options_by_network() {
    let directory = scratch("config-sections");
    let config = "dbcache=300\n[regtest]\nrpcport=19001\nconnect=127.0.0.1:18444\n";

    let settings = settings_with_config(&directory, config, &["-regtest"]).unwrap();

    assert_eq!(
        settings.config_file,
        ConfigFileUse::Read(directory.join("bitcoin.conf"))
    );
    assert_eq!(value_after(&settings, "--dbcache"), Some("300"));
    assert_eq!(value_after(&settings, "--rpcport"), Some("19001"));
    assert_eq!(value_after(&settings, "--peer"), Some("127.0.0.1:18444"));
}

/// However it is asked for, testnet3 is followed, and the file is read in the section that has its name.
#[test]
fn passing_testnet3_is_named_in_three_ways() {
    let home = scratch("testnet3-asked");
    let chain_of = |line: &[&str]| settings_of(&words(line), &home).unwrap().chain;
    assert_eq!(chain_of(&["-testnet"]), ChainName::Testnet3);
    assert_eq!(chain_of(&["-chain=test"]), ChainName::Testnet3);

    let directory = scratch("testnet3-in-the-file");
    let in_the_file = "testnet=1\n[test]\nrpcport=19001\n[testnet4]\nrpcport=19002\n";
    let settings = settings_with_config(&directory, in_the_file, &[]).unwrap();

    assert_eq!(settings.chain, ChainName::Testnet3);
    assert_eq!(value_after(&settings, "--rpcport"), Some("19001"));
    assert_eq!(settings.warnings, Vec::<String>::new());
}

#[test]
fn breaking_testnet3_named_with_another_network_is_refused() {
    let home = scratch("testnet3-and-testnet4");

    let refused = settings_of(&words(&["-testnet", "-testnet4"]), &home).unwrap_err();

    assert_eq!(
        refused.to_string(),
        "Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one: -testnet, -testnet4"
    );
}

/// Said with a zero, or in a section, it asks for nothing.
#[test]
fn neutral_testnet3_not_asked_for_leaves_the_main_network() {
    let directory = scratch("testnet3-not-asked");

    let settings =
        settings_with_config(&directory, "testnet=0\n[regtest]\ntestnet=1\n", &[]).unwrap();

    assert_eq!(settings.chain, ChainName::Mainnet);
}

#[test]
fn breaking_an_unknown_option_is_an_invalid_parameter() {
    let home = scratch("unknown-option");

    let refused = settings_of(&words(&["-coinstatistics=1"]), &home);

    assert_eq!(
        refused,
        Err(SettingsError::UnknownOption {
            given: "-coinstatistics=1".to_owned()
        })
    );
    assert_eq!(
        refused.unwrap_err().to_string(),
        "Invalid parameter -coinstatistics=1"
    );
}

#[test]
fn breaking_a_word_without_a_dash_is_refused() {
    let home = scratch("no-dash");

    assert_eq!(
        settings_of(&words(&["regtest"]), &home),
        Err(SettingsError::UnexpectedWord {
            word: "regtest".to_owned()
        })
    );
}

/// What the node shows of its files starts with this text: it has one way to write it.
#[test]
fn passing_the_data_directory_is_normalized_however_it_is_written() {
    let home = scratch("datadir-written");
    let as_shown = home.display().to_string();
    let written = format!("{}//./absent/../", as_shown.replace('\\', "/"));

    let settings = settings_of(&words(&[&format!("-datadir={written}")]), &home).unwrap();

    assert_eq!(settings.data_directory.display().to_string(), as_shown);
}

/// An empty value is no directory, and least of all the working one.
#[test]
fn neutral_an_empty_data_directory_is_the_default_place() {
    let home = scratch("empty-datadir");

    let settings = settings_of(&words(&["-datadir="]), &home).unwrap();

    let without_the_option = settings_of(&words(&[]), &home).unwrap();
    assert_eq!(settings.data_directory, without_the_option.data_directory);
    assert!(settings.data_directory.starts_with(&home));
}

#[test]
fn breaking_a_data_directory_that_does_not_exist_is_refused() {
    let home = scratch("missing-datadir");
    let missing = home.join("absent");

    let refused = settings_of(&words(&[&format!("-datadir={}", missing.display())]), &home);

    assert_eq!(
        refused,
        Err(SettingsError::DataDirectoryMissing { path: missing })
    );
}

/// The one above the sections, unless the command line gives another. The file itself is not looked for there.
#[test]
fn passing_the_data_goes_to_the_directory_that_the_file_names() {
    let home = scratch("directory-in-the-file");
    let [named, other] = ["named", "other"].map(|name| home.join(name));
    std::fs::create_dir_all(&named).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let config = home.join("node.conf");
    let text = format!(
        "datadir={}\nregtest=1\nreindex=1\n[regtest]\ndatadir={}\n",
        named.display(),
        other.display()
    );
    std::fs::write(&config, text).unwrap();
    let conf = format!("-conf={}", config.display());

    let from_the_file = settings_of(&words(&[&conf]), &home).unwrap();
    let given = format!("-datadir={}", other.display());
    let from_the_command = settings_of(&words(&[&conf, &given]), &home).unwrap();

    assert_eq!(from_the_file.data_directory, named);
    assert_eq!(from_the_file.network_directory, named.join("regtest"));
    assert_eq!(from_the_file.config_file, ConfigFileUse::Read(config));
    assert_eq!(
        from_the_file.warnings.len(),
        2,
        "{:?}",
        from_the_file.warnings
    );
    assert_eq!(from_the_command.data_directory, other);
}

#[test]
fn breaking_a_directory_of_the_file_that_is_not_there_or_has_a_file_of_its_own_is_refused() {
    let home = scratch("directory-refused");
    let usual = default_data_directory(&home, Platform::MacOs);
    let named = home.join("named");
    std::fs::create_dir_all(&usual).unwrap();
    let text = format!("datadir={}\n", named.display());
    std::fs::write(usual.join("bitcoin.conf"), text).unwrap();
    let refusal = || settings_of(&words(&[]), &home).unwrap_err().to_string();

    let absent = refusal();
    std::fs::create_dir_all(&named).unwrap();
    std::fs::write(named.join("bitcoin.conf"), "server=1\n").unwrap();
    let ignored = refusal();

    assert_eq!(
        absent,
        format!(
            "Error reading configuration file: specified data directory \"{}\" does not exist.",
            named.display()
        )
    );
    let source = format!("from data directory \"{}\"", usual.display());
    assert!(ignored.contains(&source), "{ignored}");
}

#[test]
fn breaking_a_configuration_file_given_but_missing_is_refused() {
    let directory = scratch("missing-conf");
    let line = words(&[
        &format!("-datadir={}", directory.display()),
        "-conf=other.conf",
    ]);

    assert_eq!(
        settings_of(&line, &directory),
        Err(SettingsError::ConfigUnreadable {
            path: directory.join("other.conf"),
            kind: std::io::ErrorKind::NotFound,
        })
    );
}

#[test]
fn breaking_a_line_without_equals_gives_the_message() {
    let directory = scratch("line-without-equals");

    let refused = settings_with_config(&directory, "server=1\nnolisten\n", &[]);

    assert_eq!(
        refused,
        Err(SettingsError::ConfigLine {
            line: 2,
            reason: "parse error on line 2: nolisten, if you intended to specify a negated option, use nolisten=1 instead".to_owned(),
        })
    );
}

#[test]
fn breaking_a_leading_dash_in_the_file_gives_the_message() {
    let directory = scratch("leading-dash");

    let refused = settings_with_config(&directory, "-prune=550\n", &[]);

    assert_eq!(
        refused,
        Err(SettingsError::ConfigLine {
            line: 1,
            reason: "parse error on line 1: -prune=550, options in configuration file must be specified without leading -".to_owned(),
        })
    );
}

#[test]
fn breaking_a_password_cut_by_a_comment_is_refused() {
    let directory = scratch("password-comment");

    let refused = settings_with_config(&directory, "rpcpassword=abc#def\n", &[]);

    assert_eq!(
        refused,
        Err(SettingsError::ConfigLine {
            line: 1,
            reason: "parse error on line 1, using # in rpcpassword can be ambiguous and should be avoided".to_owned(),
        })
    );
}

/// The message goes to the terminal, and to the log of the system: a line that lacks its `=`, or starts with a dash, is told without the password.
#[test]
fn breaking_a_line_that_does_not_read_is_told_without_its_password() {
    let directory = scratch("password-line");
    let reason_of = |line: &str| match settings_with_config(&directory, line, &[]) {
        Err(SettingsError::ConfigLine { line: 1, reason }) => reason,
        other => panic!("{other:?}"),
    };

    assert_eq!(
        reason_of("rpcpassword hunter2\n"),
        "parse error on line 1: rpcpassword ****"
    );
    assert_eq!(
        reason_of("-torpassword=hunter2\n"),
        "parse error on line 1: -torpassword ****, options in configuration file must be specified without leading -"
    );
    assert_eq!(reason_of("prune 550\n"), "parse error on line 1: prune 550");
}

#[test]
fn breaking_two_networks_named_at_once_are_refused() {
    let home = scratch("two-networks");

    assert_eq!(
        settings_of(&words(&["-chain=signet", "-regtest"]), &home),
        Err(SettingsError::ConflictingNetworks {
            named: vec!["-chain=signet".to_owned(), "-regtest".to_owned()]
        })
    );
}

#[test]
fn passing_pruning_on_request_is_the_manual_pruning() {
    let home = scratch("manual-prune");

    let settings = settings_of(&words(&["-prune=1"]), &home).unwrap();

    assert_eq!(value_after(&settings, "--prune"), Some("1"));
}

#[test]
fn passing_the_listening_options_reach_the_node_in_its_own_words() {
    let home = scratch("listening-options");

    let settings = settings_of(
        &words(&[
            "-port=18444",
            "-externalip=203.0.113.7",
            "-discover=0",
            "-advertise-address=1",
            "-natpmp=0",
            "-fastprune=1",
        ]),
        &home,
    )
    .unwrap();

    assert_eq!(value_after(&settings, "--port"), Some("18444"));
    assert_eq!(value_after(&settings, "--externalip"), Some("203.0.113.7"));
    assert_eq!(value_after(&settings, "--discover"), Some("0"));
    assert_eq!(value_after(&settings, "--advertise-address"), Some("1"));
    assert_eq!(value_after(&settings, "--natpmp"), Some("0"));
    assert_eq!(value_after(&settings, "--fastprune"), Some("1"));
}

#[test]
fn breaking_conf_set_in_the_file_is_refused() {
    let directory = scratch("conf-in-conf");

    assert_eq!(
        settings_with_config(&directory, "conf=other.conf\n", &[]),
        Err(SettingsError::NotInConfigFile {
            option: "conf",
            line: 1
        })
    );
}

/// `yes` starts with no number: here as on other nodes, it turns the switch off, and its writer is told.
#[test]
fn breaking_a_switch_given_a_word_is_off_and_told_of() {
    let home = scratch("switch-value");

    let settings = settings_of(&words(&["-listen=yes"]), &home).unwrap();

    assert_eq!(value_after(&settings, "--listen"), Some("0"));
    let told = "listen=yes means 0 here: write listen=1 to turn it on, listen=0 to turn it off";
    assert_eq!(settings.misleading_values, [told]);
}

/// A negation reads its value as the option does: `-notxindex=maybe` says no to `0`.
#[test]
fn inverse_a_negation_given_a_word_turns_the_switch_on() {
    let home = scratch("negation-value");

    let settings = settings_of(&words(&["-notxindex=maybe"]), &home).unwrap();

    assert_eq!(value_after(&settings, "--txindex"), Some("1"));
    let told = "Parsed potentially confusing double-negative -txindex=maybe";
    assert_eq!(settings.warnings, [told]);
}

/// Where that would open a door, the node does not start: `-nolisten=maybe` would have it listen.
#[test]
fn breaking_a_negation_given_a_word_does_not_open_a_door() {
    let home = scratch("negation-of-a-door");

    let on_the_command_line = settings_of(&words(&["-nolisten=maybe"]), &home).unwrap_err();
    let in_the_file = settings_with_config(&home, "nolisten=maybe\n", &[]).unwrap_err();

    let expected = "nolisten=maybe means listen=1 here, and this option is there to protect you: write listen=1 to turn it on, listen=0 to turn it off";
    assert_eq!(on_the_command_line.to_string(), expected);
    assert_eq!(in_the_file.to_string(), expected);
}

/// `bip49` for `bip94`: the ordinary rules stay, and whoever wrote it reads so.
#[test]
fn breaking_a_test_option_that_nobody_knows_is_told() {
    let home = scratch("test-option-unknown");

    let settings = settings_of(&words(&["-regtest", "-test=bip49"]), &home).unwrap();

    let told = "Unrecognised option \"bip49\" provided in -test=<option>.";
    assert_eq!(settings.misleading_values, [told]);
}

#[test]
fn neutral_the_test_options_of_other_nodes_are_told_in_the_log_alone() {
    let home = scratch("test-option-known");
    let given = words(&["-regtest", "-test=bip94", "-test=addrman"]);

    let settings = settings_of(&given, &home).unwrap();

    assert_eq!(settings.misleading_values, [""; 0]);
    let told = "-test=addrman changes nothing in this node";
    assert_eq!(settings.warnings, [told]);
}

/// Alone or with 1, the option means less work here than on other nodes: whoever brings their file reads so in the log.
#[test]
fn breaking_an_assumed_block_that_is_not_named_is_told_in_the_log() {
    let home = scratch("assumed-block");
    for given in ["-assumevalid", "-assumevalid=1"] {
        let settings = settings_of(&words(&[given]), &home).unwrap();

        let told = "-assumevalid=1 skips the scripts of the blocks under the one that this version knows, where other nodes run them all: write -assumevalid=0 to run them all here";
        assert_eq!(settings.warnings, [told], "{given}");
        assert_eq!(value_after(&settings, "--assumevalid"), Some("1"));
    }
}

#[test]
fn neutral_an_assumed_block_named_turned_off_or_left_alone_is_told_nothing_of() {
    let home = scratch("assumed-block-plain");
    let named = format!("-assumevalid={}", "ab".repeat(32));
    for given in [vec![], vec!["-assumevalid=0"], vec![named.as_str()]] {
        let settings = settings_of(&words(&given), &home).unwrap();

        assert_eq!(settings.warnings, [""; 0], "{given:?}");
    }
}

/// `-prune` alone keeps every block, as on other nodes: the empty value is 0.
#[test]
fn derived_a_number_given_alone_is_zero() {
    let home = scratch("number-alone");

    let settings = settings_of(&words(&["--dbcache", "--listen=1"]), &home).unwrap();

    assert_eq!(value_after(&settings, "--dbcache"), Some("0"));
    let told = "dbcache= means 0 here: write a whole number";
    assert_eq!(settings.misleading_values, [told]);
}

/// `-txindex`, `-blockfilterindex` and `-peerblockfilters` alone are `=1`, and `-no…` is `=0`; the
/// node's older form keeps its value.
#[test]
fn passing_an_index_option_alone_turns_the_index_on() {
    let home = scratch("index-alone");
    for option in ["txindex", "blockfilterindex", "peerblockfilters"] {
        let word = format!("--{option}");

        let alone = settings_of(&words(&[&format!("-{option}")]), &home).unwrap();
        let negated = settings_of(&words(&[&format!("-no{option}")]), &home).unwrap();
        let followed = settings_of(&words(&[&word, "-server=0"]), &home).unwrap();

        assert_eq!(value_after(&alone, &word), Some("1"));
        assert_eq!(value_after(&negated, &word), Some("0"));
        assert_eq!(value_after(&followed, &word), Some("1"));
    }
    let older_form = settings_of(&words(&["--blockfilterindex", "basic"]), &home).unwrap();
    assert_eq!(
        value_after(&older_form, "--blockfilterindex"),
        Some("basic")
    );
}

#[test]
fn breaking_a_text_option_without_its_value_is_named() {
    let home = scratch("missing-value");

    assert_eq!(
        settings_of(&words(&["-rpcport"]), &home),
        Err(SettingsError::MissingValue {
            option: "rpcport",
            given: "-rpcport".to_owned(),
        })
    );
}

/// The two sources do not have the same rule: a file read from its top keeps what it said first.
#[test]
fn passing_of_an_option_given_twice_the_line_keeps_the_last_value_and_the_file_the_first() {
    let home = scratch("twice");
    let read = |file: &str, line: &[&str]| {
        let settings = settings_with_config(&home, file, line).unwrap();
        value_after(&settings, "--dbcache").map(str::to_owned)
    };
    let file = "dbcache=300\ndbcache=400\n";

    let last_of_the_line = read("", &["-dbcache=100", "--dbcache=200"]);
    assert_eq!(last_of_the_line.as_deref(), Some("200"));
    assert_eq!(read(file, &[]).as_deref(), Some("300"));
    let from_both = read(file, &["-dbcache=100", "-dbcache=200"]);
    assert_eq!(from_both.as_deref(), Some("200"));
}

/// Read before all the others, the directory and the file follow the same rule: the node of a script that adds its own
/// directory to a line would otherwise start on the data of another.
#[test]
fn derived_of_two_directories_and_two_files_the_last_ones_are_read() {
    let first = scratch("first-directory");
    let last = scratch("last-directory");
    std::fs::write(first.join("bitcoin.conf"), "dbcache=300\n").unwrap();
    std::fs::write(last.join("other.conf"), "dbcache=400\n").unwrap();
    let directories = [&first, &last].map(|directory| format!("-datadir={}", directory.display()));
    let mut line = words(&["-conf=bitcoin.conf", "-conf=other.conf"]);
    line.extend(directories);

    let settings = settings_of(&line, &first).unwrap();

    assert_eq!(settings.data_directory, last);
    assert_eq!(value_after(&settings, "--dbcache"), Some("400"));
}

/// Passed over with a warning, it would leave the door open to someone who believes it is shut.
#[test]
fn passing_the_way_to_i2p_is_taken_from_the_file() {
    let directory = scratch("way-to-i2p");

    let settings =
        settings_with_config(&directory, "dbcache=300\ni2psam=127.0.0.1:7656\n", &[]).unwrap();

    assert_eq!(value_after(&settings, "--i2psam"), Some("127.0.0.1:7656"));
    assert_eq!(settings.warnings, Vec::<String>::new());
}

/// The lines of an included file count as those of the first, for every network or for one; what comes
/// first wins.
#[test]
fn passing_the_included_files_are_read_with_the_first() {
    let directory = scratch("included");
    std::fs::write(
        directory.join("all.conf"),
        "dbcache=300\nmaxconnections=9\n",
    )
    .unwrap();
    std::fs::write(directory.join("own.conf"), "[regtest]\nrpcport=1234\n").unwrap();
    let config = "regtest=1\ndbcache=200\nincludeconf=all.conf\n[regtest]\nincludeconf=own.conf\n[main]\nincludeconf=absent.conf\n";

    let settings = settings_with_config(&directory, config, &[]).unwrap();

    assert_eq!(value_after(&settings, "--dbcache"), Some("200"));
    assert_eq!(value_after(&settings, "--max-connections"), Some("9"));
    assert_eq!(value_after(&settings, "--rpcport"), Some("1234"));
    assert_eq!(settings.warnings, Vec::<String>::new());
}

#[test]
fn breaking_an_included_file_that_does_not_read_stops_the_start() {
    let directory = scratch("not-included");
    let refusal = |config: &str, extra: &[&str]| {
        settings_with_config(&directory, config, extra)
            .unwrap_err()
            .to_string()
    };

    let absent = refusal("includeconf=absent.conf\n", &[]);
    assert!(
        absent.starts_with(
            "Error reading configuration file: Failed to include configuration file absent.conf"
        ),
        "{absent}"
    );
    std::fs::create_dir_all(directory.join("folder")).unwrap();
    let folder = refusal("includeconf=folder\n", &[]);
    assert!(folder.ends_with("folder\" is a directory."), "{folder}");
    assert_eq!(
        refusal("", &["-includeconf=all.conf"]),
        "Error parsing command line arguments: -includeconf cannot be used from commandline; -includeconf=\"all.conf\""
    );
    let first_of_two = refusal("", &["-includeconf=all.conf", "-includeconf=other.conf"]);
    assert!(first_of_two.ends_with("-includeconf=\"all.conf\""));
    let no_file = refusal("", &["-noincludeconf=0"]);
    assert!(no_file.ends_with("; -includeconf=true"), "{no_file}");
}

/// A file included by an included file is not read, and the operator is told.
#[test]
fn neutral_an_included_file_includes_no_other() {
    let directory = scratch("included-twice");
    std::fs::write(
        directory.join("one.conf"),
        "includeconf=two.conf\ndbcache=300\n",
    )
    .unwrap();
    std::fs::write(directory.join("two.conf"), "maxconnections=9\n").unwrap();

    let settings = settings_with_config(&directory, "includeconf=one.conf\n", &[]).unwrap();

    assert_eq!(value_after(&settings, "--dbcache"), Some("300"));
    assert_eq!(value_after(&settings, "--max-connections"), None);
    let ignored = "-includeconf cannot be used from included files; ignoring -includeconf=two.conf";
    assert_eq!(settings.warnings, [ignored]);
    assert_eq!(settings.includes_left_out, [ignored]);
}

#[test]
fn inverse_the_command_line_turns_the_included_files_off() {
    let directory = scratch("included-off");

    let settings =
        settings_with_config(&directory, "includeconf=absent.conf\n", &["-noincludeconf"]);

    assert!(settings.is_ok(), "{settings:?}");
}

/// A protection asked for in an included file is as good as in the first.
#[test]
fn derived_a_protection_of_an_included_file_counts_as_one_of_the_first() {
    let directory = scratch("included-protection");
    std::fs::write(directory.join("private.conf"), "i2psam=127.0.0.1:7656\n").unwrap();

    let settings = settings_with_config(&directory, "includeconf=private.conf\n", &[]).unwrap();

    assert_eq!(value_after(&settings, "--i2psam"), Some("127.0.0.1:7656"));
}

/// A graphical interface writes what its user chose in `settings.json`.
#[test]
fn breaking_a_protection_asked_for_in_settings_json_stops_the_start() {
    let directory = scratch("protection-in-settings");
    std::fs::write(
        directory.join("settings.json"),
        r#"{"proxy": "127.0.0.1:9050"}"#,
    )
    .unwrap();

    let refused = settings_with_config(&directory, "", &[]);

    let expected = SettingsError::ProtectionNotOfferedInSettings { option: "proxy" };
    assert_eq!(refused, Err(expected));
}

#[test]
fn neutral_the_wallets_of_settings_json_and_a_protection_turned_off_start_the_node() {
    let directory = scratch("wallets-in-settings");
    let text = r#"{"wallet": ["savings"], "proxy": false, "onion": null, "networkactive": true}"#;
    std::fs::write(directory.join("settings.json"), text).unwrap();

    let settings = settings_with_config(&directory, "", &[]).unwrap();

    assert_eq!(settings.warnings, Vec::<String>::new());
}

/// One letter of `wallet` changed on the disk: the wallets are not loaded, and the node says which name it does not know.
#[test]
fn breaking_a_name_of_settings_json_that_no_option_has_is_told() {
    let directory = scratch("unknown-setting");
    let text = r#"{"wallgt": ["savings"], "networkactive": true}"#;
    std::fs::write(directory.join("settings.json"), text).unwrap();

    let settings = settings_with_config(&directory, "", &[]).unwrap();

    assert_eq!(
        settings.warnings,
        ["Ignoring unknown rw_settings value wallgt"]
    );
}

/// The same names ask for nothing with their usual value, or for another network.
#[test]
fn neutral_a_protection_not_asked_for_is_a_warning_only() {
    let directory = scratch("protection-not-asked");
    let config = "noproxy=1\nproxy=0\ni2psam=0\ndnsseed=1\n[regtest]\nonlynet=onion\n";

    let settings = settings_with_config(&directory, config, &[]).unwrap();

    assert_eq!(settings.warnings, Vec::<String>::new());
}

#[test]
fn neutral_an_unknown_name_in_the_file_is_a_warning_only() {
    let directory = scratch("unknown-in-file");
    let without = settings_with_config(&directory, "", &[]).unwrap();

    let with = settings_with_config(&directory, "coinstatistics=1\n", &[]).unwrap();

    assert_eq!(with.words, without.words);
    assert_eq!(
        with.warnings,
        vec!["Ignoring unknown configuration value coinstatistics".to_owned()]
    );
}

#[test]
fn neutral_comments_and_blank_lines_change_nothing() {
    let directory = scratch("comments");
    let plain = settings_with_config(&directory, "dbcache=300\n", &[]).unwrap();

    let commented = settings_with_config(
        &directory,
        "# a comment\n\n   dbcache = 300   # trailing\n\t\n",
        &[],
    )
    .unwrap();

    assert_eq!(commented.words, plain.words);
}

#[test]
fn breaking_an_option_of_a_network_above_the_sections_stops_a_test_network() {
    let directory = scratch("network-only");
    let config = "rpcport=1234\nwallet=savings\nexternalip=203.0.113.7\n";

    let refused = settings_with_config(&directory, config, &["-regtest"]).unwrap_err();
    let given = ["-regtest", "-rpcport=4321", "-wallet=spending"];
    let given_anew = settings_with_config(&directory, config, &given).unwrap();
    let on_the_real_one = settings_with_config(&directory, config, &[]).unwrap();

    let expected = "Config setting for -rpcport only applied on regtest network when in [regtest] section.\nConfig setting for -wallet only applied on regtest network when in [regtest] section.";
    assert_eq!(refused.to_string(), expected);
    assert_eq!(value_after(&given_anew, "--rpcport"), Some("4321"));
    assert_eq!(value_after(&on_the_real_one, "--rpcport"), Some("1234"));
}

#[test]
fn neutral_another_networks_section_is_not_read() {
    let directory = scratch("other-section");
    let plain = settings_with_config(&directory, "", &[]).unwrap();

    let settings = settings_with_config(&directory, "[signet]\ndbcache=77\n", &[]).unwrap();

    assert_eq!(settings.words, plain.words);
}

#[test]
fn inverse_the_older_form_and_the_new_one_give_the_same_words() {
    let home = scratch("two-forms");
    let older = words(&[
        "--chain",
        "regtest",
        "--peer",
        "127.0.0.1:18444",
        "--listen",
        "1",
        "--max-connections",
        "30",
    ]);
    let given = words(&[
        "-chain=regtest",
        "-connect=127.0.0.1:18444",
        "-listen",
        "-maxconnections=30",
    ]);

    assert_eq!(
        settings_of(&older, &home).unwrap().words,
        settings_of(&given, &home).unwrap().words
    );
}

#[test]
fn inverse_a_negated_option_is_the_option_set_to_zero() {
    let home = scratch("negation");
    let directory = scratch("negation-file");

    let negated = settings_of(&words(&["-nolisten"]), &home).unwrap();
    let zero = settings_of(&words(&["-listen=0"]), &home).unwrap();
    let in_file = settings_with_config(&directory, "nolisten=1\n", &[]).unwrap();

    assert_eq!(negated.words, zero.words);
    assert_eq!(value_after(&in_file, "--listen"), Some("0"));
    let without_server = settings_of(&words(&["-noserver"]), &home).unwrap();
    assert_eq!(value_after(&without_server, "--rpcport"), None);
}

#[test]
fn inverse_the_command_line_wins_over_the_file() {
    let directory = scratch("command-line-wins");

    let settings =
        settings_with_config(&directory, "prune=1000\ndbcache=50\n", &["-prune=2000"]).unwrap();

    assert_eq!(value_after(&settings, "--prune"), Some("2000"));
    assert_eq!(value_after(&settings, "--dbcache"), Some("50"));
}

#[test]
fn inverse_prune_zero_keeps_every_block_on_the_main_network() {
    let home = scratch("prune-zero");

    let settings = settings_of(&words(&["-prune=0"]), &home).unwrap();

    assert_eq!(value_after(&settings, "--prune"), None);
    let test_network = settings_of(&words(&["-testnet4"]), &home).unwrap();
    assert_eq!(value_after(&test_network, "--prune"), None);
}

/// The blocks may be on another disk: it is asked what it keeps.
#[test]
fn derived_the_directory_of_the_blocks_says_whether_they_are_all_kept() {
    let home = scratch("every-block-elsewhere");
    let disk = scratch("every-block-disk");
    let elsewhere = words(&[&format!("-blocksdir={}", disk.display())]);
    let before = settings_of(&elsewhere, &home).unwrap();
    std::fs::create_dir(disk.join("blocks")).unwrap();
    std::fs::write(disk.join("blocks/every-block"), "").unwrap();

    let after = settings_of(&elsewhere, &home).unwrap();

    assert_eq!(value_after(&before, "--prune"), Some("550"));
    assert_eq!(value_after(&after, "--prune"), None);
    let beside_the_coins = settings_of(&[], &home).unwrap();
    assert_eq!(value_after(&beside_the_coins, "--prune"), Some("550"));
}

#[test]
fn derived_every_option_answers_to_names_of_its_own() {
    let mut names = Vec::new();
    for option in &OPTIONS {
        names.push(option.name);
        names.extend_from_slice(option.aliases);
    }
    let count = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), count);
}

#[test]
fn derived_the_help_lists_every_option() {
    let help = help_text();
    for option in &OPTIONS {
        assert!(
            help.contains(&format!("  -{}", option.name)),
            "{}",
            option.name
        );
    }
}

#[test]
fn derived_ports_and_directories_are_as_expected() {
    let expected = [
        (ChainName::Mainnet, 8_332, None),
        (ChainName::Testnet3, 18_332, Some("testnet3")),
        (ChainName::Testnet4, 48_332, Some("testnet4")),
        (ChainName::Signet, 38_332, Some("signet")),
        (ChainName::Regtest, 18_443, Some("regtest")),
    ];
    for (chain, port, subdirectory) in expected {
        assert_eq!(default_rpc_port(chain), port);
        assert_eq!(network_subdirectory(chain), subdirectory);
    }
}

/// The words the settings write read back through the node's two readers, on every network, with
/// every default.
#[test]
fn derived_the_words_read_back_through_the_node_readers() {
    let home = scratch("read-back");
    for network in [
        "-chain=main",
        "-testnet",
        "-testnet4",
        "-signet",
        "-regtest",
    ] {
        let settings = settings_of(&words(&[network]), &home).unwrap();
        let (interfaces, rest) = split_interface_arguments(&settings.words).unwrap();
        let arguments = parse_arguments(&rest).unwrap();
        assert_eq!(arguments.chain, settings.chain);
        assert_eq!(interfaces.rpc_port, Some(default_rpc_port(settings.chain)));
        assert_eq!(
            arguments.state_file,
            settings.network_directory.join("utxo-set.bin")
        );
    }
}

#[test]
fn derived_the_files_first_value_wins_for_an_option_given_once() {
    let directory = scratch("first-wins");

    let settings = settings_with_config(&directory, "dbcache=100\ndbcache=200\n", &[]).unwrap();

    assert_eq!(values_after(&settings, "--dbcache"), vec!["100".to_owned()]);
}

#[test]
fn passing_debug_categories_and_the_log_file_are_read() {
    let directory = scratch("log-categories");
    let line = words(&[
        &format!("-datadir={}", directory.display()),
        "-regtest",
        "-debug=net",
        "-debug=bench",
        "-logtimemicros",
    ]);

    let settings = settings_of(&line, &directory).unwrap();

    assert!(settings.log.categories.contains(LogCategory::Net));
    assert!(settings.log.categories.contains(LogCategory::Bench));
    assert!(!settings.log.categories.contains(LogCategory::Mempool));
    assert_eq!(
        settings.log.file,
        Some(directory.join("regtest").join("debug.log"))
    );
    assert_eq!(settings.log.timestamps, TimestampForm::Microseconds);
    assert!(!settings.log.shrink_at_start);
}

/// `-logratelimit`, on unless the operator turns it off.
#[test]
fn inverse_the_logs_rate_limit_is_on_until_turned_off() {
    let home = scratch("log-rate-limit");

    let by_default = settings_of(&words(&[]), &home).unwrap();
    let turned_off = settings_of(&words(&["-logratelimit=0"]), &home).unwrap();

    assert_eq!(by_default.log.rate_limit, RateLimit::Applies);
    assert_eq!(turned_off.log.rate_limit, RateLimit::Exempt);
}

#[test]
fn breaking_an_unknown_debug_category_is_a_warning() {
    let home = scratch("log-unknown");

    let settings = settings_of(&words(&["-debug=netz"]), &home).unwrap();

    assert!(settings.log.categories.is_empty());
    assert_eq!(
        settings.warnings,
        vec!["Unsupported logging category -debug=netz.".to_owned()]
    );
}

#[test]
fn neutral_without_debug_options_the_log_has_the_defaults() {
    let home = scratch("log-defaults");

    let settings = settings_of(&[], &home).unwrap();

    assert!(settings.log.categories.is_empty());
    assert!(settings.log.print_to_console);
    assert_eq!(settings.log.timestamps, TimestampForm::Seconds);
    assert!(!settings.log.thread_names);
    assert!(settings.log.shrink_at_start);
}

#[test]
fn inverse_excluded_and_negated_options_take_back_what_was_given() {
    let home = scratch("log-inverse");

    let all_but_net = settings_of(&words(&["-debug", "-debugexclude=net"]), &home).unwrap();
    let none = settings_of(&words(&["-debug=net", "-debug=0"]), &home).unwrap();
    let without_file = settings_of(&words(&["-nodebuglogfile"]), &home).unwrap();

    assert!(!all_but_net.log.categories.contains(LogCategory::Net));
    assert!(all_but_net.log.categories.contains(LogCategory::CoinDb));
    assert!(none.log.categories.is_empty());
    assert_eq!(without_file.log.file, None);
}

/// An older command line, its state file named apart from any data directory, keeps its log beside
/// the state.
#[test]
fn derived_the_log_follows_a_state_file_given_apart() {
    let home = scratch("log-beside-state");
    let state_file = home.join("run").join("utxo-set.bin");

    let settings = settings_of(
        &words(&[
            "--chain",
            "regtest",
            "--state-file",
            &state_file.display().to_string(),
        ]),
        &home,
    )
    .unwrap();

    assert_eq!(settings.log.file, Some(home.join("run").join("debug.log")));
}

#[test]
fn passing_the_wallet_options_reach_the_wallet_in_its_own_words() {
    let home = scratch("wallet-options");

    let settings = settings_of(
        &words(&[
            "-wallet=savings",
            "-wallet=spending",
            "-fallbackfee=0.0002",
            "-walletrbf=0",
            "-disablewallet",
        ]),
        &home,
    )
    .unwrap();

    assert_eq!(value_after(&settings, "--wallet"), Some("savings"));
    assert_eq!(
        settings
            .words
            .iter()
            .filter(|word| word.as_str() == "--wallet")
            .count(),
        2
    );
    assert_eq!(value_after(&settings, "--fallbackfee"), Some("0.0002"));
    assert_eq!(value_after(&settings, "--walletrbf"), Some("0"));
    assert!(settings.words.iter().any(|word| word == "--disablewallet"));
}

#[test]
fn passing_version_is_asked_and_prints_the_shape_with_our_licence() {
    let home = scratch("version");

    let settings = settings_of(&words(&["-version"]), &home).unwrap();

    assert!(settings.is_version_asked);
    let text = super::version_text();
    assert!(text.starts_with("Bitcoin 2050 daemon version v"));
    assert!(text.lines().next().unwrap().ends_with(" bitcoin2050d"));
    assert!(text.contains("GNU Affero General Public License, version 3 or any later"));
}

#[test]
fn breaking_a_look_alike_of_version_is_an_invalid_parameter() {
    let home = scratch("version-look-alike");

    let refused = settings_of(&words(&["-versions"]), &home);

    assert_eq!(
        refused,
        Err(SettingsError::UnknownOption {
            given: "-versions".to_owned()
        })
    );
}

#[test]
fn neutral_without_version_or_help_neither_is_asked() {
    let home = scratch("no-version");

    let settings = settings_of(&words(&[]), &home).unwrap();

    assert!(!settings.is_version_asked);
    assert!(!settings.is_help_asked);
}

#[test]
fn inverse_help_and_version_open_on_the_same_version_line() {
    let help = help_text();
    let version = super::version_text();

    assert_eq!(help.lines().next(), version.lines().next());
    assert!(help.contains("Usage: bitcoin2050d [options]"));
    assert!(help.contains("  -version\n      Print version and exit"));
}

#[test]
fn derived_the_help_and_version_texts_name_the_daemon_by_its_new_name_only() {
    let both = format!("{}{}", help_text(), super::version_text());

    assert!(both.contains("bitcoin2050d"));
    assert!(!both.contains("bitcoin-2050-node"));
}

#[test]
fn passing_a_users_mainnet_command_with_a_snapshot_reads_as_given() {
    let home = scratch("user-mainnet-command");
    let data_directory = home.join("ours");
    std::fs::create_dir_all(&data_directory).unwrap();
    let command_line = words(&[
        "-chain=main",
        &format!("-datadir={}", data_directory.display()),
        "-snapshot=/data/snapshots/utxo-935000.dat",
        "-prune=550",
        "-rpcport=48411",
    ]);

    let settings = settings_of(&command_line, &home).unwrap();

    assert_eq!(settings.chain, ChainName::Mainnet);
    assert_eq!(settings.data_directory, data_directory);
    assert!(
        settings
            .words
            .iter()
            .any(|word| word.contains("utxo-935000.dat"))
    );
    assert!(settings.words.iter().any(|word| word == "48411"));
}

/// The node's arguments read from command `line`, through both readers.
fn node_arguments_of(line: &[&str], home: &Path) -> Result<NodeArguments, ArgumentError> {
    let settings = settings_of(&words(line), home).unwrap();
    let (_, rest) = split_interface_arguments(&settings.words).unwrap();
    parse_arguments(&rest)
}

/// `-block-encoding=raw` reaches the node: a new storage directory writes plain bytes.
#[test]
fn passing_the_block_encoding_reaches_the_node() {
    let home = scratch("block-encoding-raw");

    let arguments = node_arguments_of(&["-regtest", "-block-encoding=raw"], &home).unwrap();

    assert_eq!(arguments.block_encoding, BlockEncoding::Raw);
}

/// A block encoding the node does not know is refused with the option, the value and what it should
/// be.
#[test]
fn breaking_an_unknown_block_encoding_is_refused_with_its_value() {
    let home = scratch("block-encoding-unknown");

    let refusal = node_arguments_of(&["-regtest", "-block-encoding=zstd"], &home).err();

    assert_eq!(
        refusal,
        Some(ArgumentError::InvalidValue {
            option: OptionName::BlockEncoding,
            value: "zstd".to_owned(),
            reason: "is `compact` or `raw`".to_owned(),
        })
    );
}

/// Without the option, a new storage directory writes compact records.
#[test]
fn neutral_no_block_encoding_given_is_compact() {
    let home = scratch("block-encoding-default");

    let arguments = node_arguments_of(&["-regtest"], &home).unwrap();

    assert_eq!(arguments.block_encoding, BlockEncoding::Compact);
}

/// `compact`, the other value, given in the configuration file, reaches the node too.
#[test]
fn inverse_compact_given_in_the_configuration_file_reaches_the_node() {
    let directory = scratch("block-encoding-file");
    let settings =
        settings_with_config(&directory, "regtest=1\nblock-encoding=compact\n", &[]).unwrap();

    let (_, rest) = split_interface_arguments(&settings.words).unwrap();
    let arguments = parse_arguments(&rest).unwrap();

    assert_eq!(arguments.block_encoding, BlockEncoding::Compact);
    assert_eq!(value_after(&settings, "--block-encoding"), Some("compact"));
}

/// `bitcoin2050-node` names itself in its version line.
#[test]
fn passing_the_multiprocess_daemon_names_itself_in_its_version_line() {
    let text = super::version_text_of(super::MULTIPROCESS_DAEMON_NAME);
    let first_line = text.lines().next().unwrap();
    assert!(first_line.starts_with("Bitcoin 2050 daemon version v"));
    assert!(first_line.ends_with(" bitcoin2050-node"));
}

/// Naming the multiprocess daemon changes nothing for `bitcoin2050d`.
#[test]
fn neutral_the_daemon_s_version_and_help_are_its_own_named_texts() {
    assert_eq!(
        super::version_text(),
        super::version_text_of("bitcoin2050d")
    );
    assert_eq!(help_text(), super::help_text_of("bitcoin2050d"));
}

/// The help of the node started by another process shows the daemon's usage line.
#[test]
fn derived_the_multiprocess_help_names_its_program_first_and_the_daemon_in_its_usage() {
    let help = super::help_text_of(super::MULTIPROCESS_DAEMON_NAME);
    assert!(help.lines().next().unwrap().ends_with(" bitcoin2050-node"));
    assert!(help.contains("Usage: bitcoin2050d [options]"));
}

/// An error of the node's option readers names the option as the user wrote it.
#[test]
fn passing_a_refused_option_is_named_as_it_is_given() {
    let repeated = ArgumentError::Repeated {
        option: OptionName::Prune,
    };
    assert_eq!(
        in_the_options_names(&repeated.to_string()),
        "-prune is given twice"
    );
    let unusable = ArgumentError::InvalidValue {
        option: OptionName::Peer,
        value: "nowhere".to_owned(),
        reason: "not an address".to_owned(),
    };
    assert_eq!(
        in_the_options_names(&unusable.to_string()),
        "-connect `nowhere`: not an address"
    );
    assert_eq!(
        in_the_options_names("--walletdir needs a value"),
        "-walletdir needs a value"
    );
    assert_eq!(
        in_the_options_names("needs --prune: loaded on disk (--utxo-state=disk)"),
        "needs -prune: loaded on disk (-utxo-state=disk)"
    );
}

#[test]
fn neutral_a_message_without_an_option_keeps_its_words() {
    let message = "the state's directory  is -- not a directory: --unheard-of";
    assert_eq!(in_the_options_names(message), message);
}

/// Every option the node reads is one the help lists.
#[test]
fn derived_every_option_read_is_in_the_help() {
    for option in OptionName::all() {
        let is_listed = OPTIONS
            .iter()
            .any(|spec| spec.reader_word() == option.flag());
        assert!(is_listed, "{}", option.flag());
    }
}

/// The two options of a signet, from the file alone: its section, or the top part, which every network reads.
#[test]
fn passing_the_file_names_a_signet_of_ones_own() {
    let directory = scratch("own-signet-of-the-file");
    let in_section =
        "signet=1\n[signet]\nsignetchallenge=51\nsignetseednode=sig.example.org:1234\n";

    let settings = settings_with_config(&directory, in_section, &[]).unwrap();

    assert!(matches!(settings.chain, ChainName::OwnSignet(_)));
    assert!(settings.network_directory.ends_with("signet-54d26fbd"));
    assert_eq!(
        settings.chain.parameters().dns_seeds(),
        ["sig.example.org:1234"]
    );
    let (_, node_words) = split_interface_arguments(&settings.words).unwrap();
    let read_again = parse_arguments(&node_words).unwrap();
    assert_eq!(read_again.chain, settings.chain);
}

#[test]
fn breaking_the_options_of_a_signet_are_refused_with_their_reason() {
    let directory = scratch("own-signet-refused");
    let refusal = |arguments: &[&str]| {
        settings_with_config(&directory, "signet=1\n", arguments)
            .unwrap_err()
            .to_string()
    };

    assert_eq!(
        refusal(&["-signetchallenge=xy"]),
        "-signetchallenge must be hex, not 'xy'."
    );
    assert_eq!(
        refusal(&["-signetchallenge=51", "-signetchallenge=52"]),
        "-signetchallenge cannot be multiple values."
    );
    assert_eq!(
        refusal(&["-nosignetchallenge"]),
        "Negating of -signetchallenge is meaningless and therefore forbidden"
    );
    assert_eq!(
        settings_with_config(&directory, "signet=1\nnosignetseednode=1\n", &[])
            .unwrap_err()
            .to_string(),
        "Error reading configuration file: Negating of -signetseednode is meaningless and therefore forbidden"
    );
}

#[test]
fn breaking_a_refusal_at_the_start_says_whether_the_command_line_or_the_file_is_at_fault() {
    let directory = scratch("settings-at-fault");
    let told = |text: &str, words: &[&str]| {
        settings_with_config(&directory, text, words)
            .unwrap_err()
            .told_at_the_start()
    };

    assert_eq!(
        told("", &["-nosignetchallenge"]),
        "Error parsing command line arguments: Negating of -signetchallenge is meaningless and therefore forbidden"
    );
    assert_eq!(
        told("signet=1\nnosignetchallenge=1\n", &[]),
        "Error reading configuration file: Negating of -signetchallenge is meaningless and therefore forbidden"
    );
}

/// Written for a signet, they are left unread on the other networks, and the node's readers never see them.
#[test]
fn neutral_the_options_of_a_signet_change_no_other_network() {
    let directory = scratch("own-signet-elsewhere");
    let options = "signetchallenge=51\nsignetseednode=sig.example.org\n";
    for network in ["", "testnet4=1\n", "regtest=1\n"] {
        let with_them =
            settings_with_config(&directory, &format!("{network}{options}"), &[]).unwrap();
        let without_them = settings_with_config(&directory, network, &[]).unwrap();

        assert_eq!(with_them.chain, without_them.chain);
        assert_eq!(with_them.words, without_them.words);
        assert_eq!(with_them.network_directory, without_them.network_directory);
    }
}

/// A chain of one's own, whose blocks take a hundred tries or so.
const QUICK_CHAIN: &str = include_str!("../../tests/data/own-chain/quick.chain");

/// The one line that names the file of the chain, relative to the data directory as `bitcoin.conf` is.
#[test]
fn passing_the_file_names_a_chain_of_ones_own() {
    let directory = scratch("own-chain-of-the-file");
    std::fs::write(directory.join("quick.chain"), QUICK_CHAIN).unwrap();
    let config = "chainfile=quick.chain\n[quick]\nport=21001\n[signet]\nport=21002\n";

    let settings = settings_with_config(&directory, config, &[]).unwrap();

    assert!(matches!(settings.chain, ChainName::Own(_)));
    assert!(settings.network_directory.ends_with("quick-d8d7dad8"));
    assert_eq!(value_after(&settings, "--rpcport"), Some("25636"));
    assert_eq!(value_after(&settings, "--port"), Some("21001"));
    let (_, node_words) = split_interface_arguments(&settings.words).unwrap();
    let read_again = parse_arguments(&node_words).unwrap();
    assert_eq!(read_again.chain, settings.chain);
}

#[test]
fn breaking_a_chain_file_that_describes_none_is_refused_with_its_place_and_its_reason() {
    let directory = scratch("own-chain-refused");
    let imitation = QUICK_CHAIN.replace("name=quick", "name=main");
    std::fs::write(directory.join("imitation.chain"), imitation).unwrap();
    std::fs::write(directory.join("empty.chain"), "").unwrap();
    std::fs::write(directory.join("huge.chain"), vec![b'#'; 70_000]).unwrap();
    let refusal = |file: &str| {
        settings_with_config(&directory, &format!("chainfile={file}\n"), &[])
            .unwrap_err()
            .to_string()
    };

    for (file, reason) in [
        (
            "imitation.chain",
            "`main` is the name of a chain that exists already",
        ),
        (
            "empty.chain",
            "the line `name=` is missing: the nodes of a chain must all have the same",
        ),
        (
            "huge.chain",
            "too long a file for one that describes a chain",
        ),
        ("nowhere.chain", "entity not found"),
    ] {
        let path = directory.join(file);
        assert_eq!(
            refusal(file),
            format!("-chainfile, {}: {reason}", path.display())
        );
    }
    assert_eq!(
        settings_with_config(&directory, "", &["-nochainfile"])
            .unwrap_err()
            .to_string(),
        "Negating of -chainfile is meaningless and therefore forbidden"
    );
}

/// The file names the chain alone: a network named besides, in the file or on the command line, is no detail to
/// pass over.
#[test]
fn breaking_a_chain_file_and_a_network_together_are_refused() {
    let directory = scratch("own-chain-and-another");
    std::fs::write(directory.join("quick.chain"), QUICK_CHAIN).unwrap();
    for (network, named) in [
        ("-chain=main", "-chain=main"),
        ("-regtest", "-regtest"),
        ("-signet", "-signet"),
        ("-testnet4", "-testnet4"),
    ] {
        let refusal =
            settings_with_config(&directory, "chainfile=quick.chain\n", &[network]).unwrap_err();
        assert_eq!(
            refusal.to_string(),
            format!("-chainfile names a chain by itself: it does not go with {named}")
        );
    }
}

/// Without the option, no network reads anything more, nor hands anything more to the node.
#[test]
fn neutral_the_known_networks_never_hear_of_a_chain_file() {
    let directory = scratch("own-chain-unused");
    std::fs::write(directory.join("quick.chain"), QUICK_CHAIN).unwrap();
    for network in ["", "testnet4=1\n", "signet=1\n", "regtest=1\n"] {
        let settings = settings_with_config(&directory, network, &[]).unwrap();

        assert!(!settings.words.iter().any(|word| word == "--chainfile"));
        assert!(!matches!(settings.chain, ChainName::Own(_)));
    }
}

/// The same file may have served a node with a window, or one with limits that no node has any more: each of them is told, in the file and on the command line, and
/// changes nothing.
#[test]
fn neutral_the_settings_of_a_window_and_of_limits_long_gone_change_nothing() {
    let directory = scratch("settings-of-a-window");
    let plain = settings_with_config(&directory, "regtest=1\n", &[]).unwrap();

    for name in [
        "checkpoints",
        "choosedatadir",
        "lang",
        "limitancestorsize",
        "limitdescendantsize",
        "min",
        "resetguisettings",
        "splash",
        "uiplatform",
    ] {
        let in_the_file = format!("regtest=1\n{name}=1\n");
        let on_the_line = format!("-{name}");
        let told_by_the_file = settings_with_config(&directory, &in_the_file, &[]).unwrap();
        let told_by_the_line =
            settings_with_config(&directory, "regtest=1\n", &[&on_the_line]).unwrap();

        for settings in [told_by_the_file, told_by_the_line] {
            assert_eq!(settings.words, plain.words, "{name}");
            let [warning] = settings.warnings.as_slice() else {
                panic!("{name}: {:?}", settings.warnings);
            };
            let expected = format!("-{name}: No effect: ");
            assert!(warning.starts_with(&expected), "{warning}");
        }
    }
}

/// A file made for another node starts this one, which says what it leaves aside and why.
#[test]
fn neutral_an_option_without_effect_here_is_told_and_changes_nothing() {
    let directory = scratch("without-effect");
    let plain = settings_with_config(&directory, "regtest=1\n", &[]).unwrap();

    let file = "regtest=1\ncheckpoints=1\n";
    let settings = settings_with_config(&directory, file, &["-walletcrosschain"]).unwrap();

    assert_eq!(settings.words, plain.words);
    assert_eq!(
        settings.warnings,
        [
            "-walletcrosschain: No effect: a wallet carries the mark of its network, and no other network opens it",
            "-checkpoints: No effect: no block is believed for being on a list, and none is refused for it",
        ]
    );
}
