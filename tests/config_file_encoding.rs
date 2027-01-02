//! A `bitcoin.conf` that is not written in UTF-8, as an old editor saves it: the node starts on it, and never takes a value for another one.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use serde_json::json;

const ALONE: &str = "-connect=0";

/// An e with an acute accent is the byte E9 in Latin-1, which is no UTF-8.
const COMMENT_IN_LATIN_1: &[u8] = b"# caf\xe9\r\nrpcthreads=3 # \xe9t\xe9\r\n";

#[test]
fn passing_a_comment_in_another_encoding_does_not_stop_the_node() {
    let directory = fresh_directory("config-latin-1");
    std::fs::write(directory.join("bitcoin.conf"), COMMENT_IN_LATIN_1).unwrap();

    let mut node = Daemon::start_in(&directory, &[ALONE]);

    assert_eq!(node.expect("getblockcount", &json!([])), 0);
    assert!(node.log().contains("rpcthreads=\"3\""));
}

/// An included file is read in the same way.
#[test]
fn inverse_an_included_file_in_another_encoding_is_read_too() {
    let directory = fresh_directory("config-latin-1-included");
    std::fs::write(directory.join("bitcoin.conf"), "includeconf=more.conf\n").unwrap();
    std::fs::write(directory.join("more.conf"), COMMENT_IN_LATIN_1).unwrap();

    let node = Daemon::start_in(&directory, &[ALONE]);

    assert!(node.log().contains("rpcthreads=\"3\""));
}

/// A name that is no option is told and passed over, whatever its value is written in.
#[test]
fn neutral_an_unknown_name_in_another_encoding_is_passed_over() {
    let directory = fresh_directory("config-latin-1-unknown");
    let text = b"caf\xe9=\xe9\nmynote=\xe9\n";
    std::fs::write(directory.join("bitcoin.conf"), text).unwrap();

    let node = Daemon::start_in(&directory, &[ALONE]);

    let told = "Ignoring unknown configuration value mynote";
    assert!(node.log().contains(told));
}

/// Read as another text, a password would open to somebody else, and a folder would be another one.
#[test]
fn breaking_an_option_in_another_encoding_is_refused_with_its_line() {
    for (option, line) in [
        ("rpcpassword", &b"rpcpassword=\xe9"[..]),
        ("blocksdir", b"blocksdir=/caf\xe9"),
    ] {
        let directory = fresh_directory("config-latin-1-option");
        let text = [b"# caf\xe9\n".as_slice(), line, b"\n"].concat();
        std::fs::write(directory.join("bitcoin.conf"), text).unwrap();

        let refusal = refusal_to_start(Network::Regtest, &directory, &[ALONE]);

        let reason = format!("line 2: the value of {option} is not written in UTF-8");
        assert!(refusal.contains(&reason), "{refusal}");
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

/// The same file in UTF-8 means what it always did.
#[test]
fn derived_the_same_file_in_utf_8_reads_the_same() {
    let directory = fresh_directory("config-utf-8");
    let text = "# café\r\nrpcthreads=3 # été\r\n";
    std::fs::write(directory.join("bitcoin.conf"), text).unwrap();

    let node = Daemon::start_in(&directory, &[ALONE]);

    assert!(node.log().contains("rpcthreads=\"3\""));
}

/// Saved in UTF-16, no name of the file reads: the node would start without its proxy, and call the others in the open.
#[test]
fn breaking_a_file_in_utf_16_is_refused() {
    let text = "proxy=127.0.0.1:9\nlisten=0";
    for bytes_of in [u16::to_le_bytes, u16::to_be_bytes] {
        let directory = fresh_directory("config-utf-16");
        let bytes: Vec<u8> = "\u{feff}"
            .encode_utf16()
            .chain(text.encode_utf16())
            .flat_map(bytes_of)
            .collect();
        std::fs::write(directory.join("bitcoin.conf"), bytes).unwrap();

        let refusal = refusal_to_start(Network::Regtest, &directory, &[ALONE]);

        assert!(
            refusal.contains("line 1: the file is not text in UTF-8"),
            "{refusal}"
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
