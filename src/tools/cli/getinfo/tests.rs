//! Tests of `-getinfo`: the layout for known replies.

use super::{batch_by_id, getinfo_reply, getinfo_text, progress_bar, uses_colours};
use crate::tools::args::ArgsManager;
use crate::tools::cli::CliError;
use crate::tools::univalue::{JsonValue, parse};

fn json(text: &str) -> JsonValue {
    parse(text.as_bytes()).unwrap()
}

/// `-getinfo`'s object for a node at 42.37 %, with one wallet, as the batch gives it.
fn syncing_result(extra_wallet_field: &str) -> JsonValue {
    let batch = format!(
        r#"[{{"result":{{"version":320100,"timeoffset":0,"connections_in":1,"connections_out":2,"connections":3,"networks":[{{"name":"ipv4","proxy":"127.0.0.1:9050"}},{{"name":"ipv6","proxy":"127.0.0.1:9050"}},{{"name":"onion","proxy":"127.0.0.1:9051"}},{{"name":"i2p","proxy":""}}],"relayfee":0.00001,"warnings":[]}},"error":null,"id":0}},
{{"result":{{"chain":"regtest","blocks":110,"headers":110,"verificationprogress":0.4237,"difficulty":4.656542373906925e-10}},"error":null,"id":1}},
{{"result":{{"walletname":"","keypoolsize":1000{extra_wallet_field}}},"error":null,"id":2}},
{{"result":{{"mine":{{"trusted":50.0}}}},"error":null,"id":3}}]"#
    );
    getinfo_reply(&json(&batch)).unwrap().get("result").clone()
}

#[test]
fn passing_a_syncing_node_is_laid_out_with_its_bar_and_proxies() {
    let text = getinfo_text(&syncing_result(""), false).unwrap();
    assert_eq!(
        text,
        "Chain: regtest\nBlocks: 110\nHeaders: 110\nVerification progress: ▒▒▒▒▒▒▒▒▒░░░░░░░░░░░░ 42.3700%\nDifficulty: 4.656542373906925e-10\n\nNetwork: in 1, out 2, total 3\nVersion: 320100\nTime offset (s): 0\nProxies: 127.0.0.1:9050 (ipv4, ipv6), 127.0.0.1:9051 (onion)\nMin tx relay fee rate (BTC/kvB): 0.00001\n\nWallet: \"\"\nKeypool size: 1000\nBalance: 50.0\n\nWarnings: (none)"
    );
}

#[test]
fn breaking_a_batch_of_the_wrong_shape_gets_the_messages() {
    let cases = [
        ("{}", "Batch must be an array"),
        ("[1]", "Batch member must be an object"),
        (r#"[{"id":1}]"#, "Batch member id is larger than batch size"),
        (
            r#"[{"id":-1}]"#,
            "Batch member id is larger than batch size",
        ),
        (
            r#"[{"id":"0"}]"#,
            "JSON value of type string is not of expected type number",
        ),
    ];
    for (reply, message) in cases {
        assert_eq!(
            batch_by_id(&json(reply)),
            Err(CliError::Runtime(message.to_owned())),
            "{reply}"
        );
    }
}

#[test]
fn breaking_a_colour_setting_out_of_the_rules_is_refused() {
    let mut args = ArgsManager::new(None);
    crate::tools::cli::options::declare_cli_options(&mut args);
    args.parse_parameters(&[b"-color=sometimes".to_vec()])
        .unwrap();
    assert_eq!(
        uses_colours(&args, true),
        Err(CliError::Runtime(
            "Invalid value for -color option. Valid values: always, auto, never.".to_owned()
        ))
    );
}

#[test]
fn neutral_a_finished_node_has_no_bar_and_a_failed_wallet_call_no_wallet_lines() {
    let batch = r#"[{"result":{"version":1,"networks":[]},"error":null,"id":0},{"result":{"verificationprogress":0.995},"error":null,"id":1},{"result":null,"error":{"code":-18,"message":"x"},"id":2},{"result":null,"error":{"code":-18,"message":"x"},"id":3}]"#;
    let result = getinfo_reply(&json(batch)).unwrap().get("result").clone();
    let text = getinfo_text(&result, false).unwrap();
    assert!(text.contains("Verification progress: 99.5000%\n"));
    assert!(!text.contains("Wallet:"));
    assert!(!text.contains("Balance"));
}

#[test]
fn inverse_colours_open_and_close_around_each_section() {
    let plain = getinfo_text(&syncing_result(""), false).unwrap();
    let coloured = getinfo_text(&syncing_result(""), true).unwrap();
    assert!(coloured.starts_with("\x1b[34mChain: regtest\x1b[0m\n"));
    assert!(coloured.contains("\x1b[32mNetwork: in 1, out 2, total 3\x1b[0m\n"));
    assert!(coloured.contains("\x1b[33mWarnings:\x1b[0m (none)"));
    let without_escapes = coloured
        .replace("\x1b[0m", "")
        .replace("\x1b[32m", "")
        .replace("\x1b[33m", "")
        .replace("\x1b[34m", "")
        .replace("\x1b[35m", "")
        .replace("\x1b[36m", "");
    assert_eq!(without_escapes, plain);
}

#[test]
fn derived_the_bar_and_the_wallet_fields_follow_the_rules() {
    assert_eq!(
        progress_bar(0.0)
            .chars()
            .filter(|step| *step == '\u{2591}')
            .count(),
        20
    );
    assert_eq!(
        progress_bar(1.0)
            .chars()
            .filter(|step| *step == '\u{2592}')
            .count(),
        20
    );
    assert_eq!(progress_bar(1.5), "");
    assert_eq!(progress_bar(-0.1), "");
    let locked = getinfo_text(&syncing_result(r#","unlocked_until":0"#), false).unwrap();
    assert!(locked.contains("Keypool size: 1000\nUnlocked until: 0\nBalance: 50.0\n"));
}
