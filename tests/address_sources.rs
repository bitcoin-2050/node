//! Who told the node of each address, on a real daemon: `getrawaddrman` shows it, and it goes from one run to the next.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::Daemon;
use serde_json::{Value, json};

const ALONE: [&str; 1] = ["-connect=0"];
const KNOWN: &str = "8.8.8.8";

/// What the node shows of the one address it knows.
fn shown(node: &mut Daemon) -> Value {
    let tables = node.expect("getrawaddrman", &json!([]));
    let table = tables["new"].as_object().unwrap();
    assert_eq!(table.len(), 1);
    table.values().next().unwrap().clone()
}

/// An address given by hand counts as told by itself, as with other nodes.
#[test]
fn passing_an_address_given_by_hand_is_its_own_source() {
    let mut node = Daemon::start_with("sources-by-hand", &ALONE);
    node.expect("addpeeraddress", &json!([KNOWN, 8_333]));

    let address = shown(&mut node);

    assert_eq!(address["source"], KNOWN);
    assert_eq!(address["source_network"], "ipv4");
    assert_eq!(address.get("source_mapped_as"), None);
}

#[test]
fn inverse_who_told_of_an_address_goes_from_one_run_to_the_next() {
    let mut node = Daemon::start_with("sources-kept", &ALONE);
    node.expect("addpeeraddress", &json!([KNOWN, 8_333]));
    let file = node.directory.join("regtest/address-sources.tsv");
    let learnt = format!("# by hand\n{KNOWN}:8333\t2001:4860:4860::8888\nnonsense\n");

    node.restart_after(&ALONE, || std::fs::write(&file, &learnt).unwrap());
    assert!(node.log().contains("1 lines of"));
    for _ in 0..2 {
        let address = shown(&mut node);
        assert_eq!(address["source"], "2001:4860:4860::8888");
        assert_eq!(address["source_network"], "ipv6");
        node.restart(&ALONE);
    }

    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.ends_with(&format!("\n{KNOWN}:8333\t2001:4860:4860::8888\n")));
    assert!(!written.contains("nonsense"));
}
