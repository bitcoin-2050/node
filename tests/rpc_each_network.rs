//! What each network changes in the answers, on real daemons without any peer: the miners' commands first, which refuse
//! to give work that would be lost.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::{Daemon, Network};
use serde_json::json;

const NETWORKS: [(Network, &str, &str); 5] = [
    (
        Network::Mainnet,
        "main",
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    ),
    (
        Network::Testnet3,
        "test",
        "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
    ),
    (
        Network::Testnet4,
        "testnet4",
        "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
    ),
    (
        Network::Signet,
        "signet",
        "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
    ),
    (
        Network::Regtest,
        "regtest",
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
    ),
];

/// Each network starts from its own first block, under its own name.
#[test]
fn passing_each_network_has_its_name_and_its_first_block() {
    for (network, name, genesis) in NETWORKS {
        let mut daemon = Daemon::start_on(network, &format!("network-{name}"));

        let chain = daemon.expect("getblockchaininfo", &json!([]));
        let mining = daemon.expect("getmininginfo", &json!([]));

        assert_eq!(chain["chain"], name);
        assert_eq!(chain["blocks"], 0);
        assert_eq!(chain["bestblockhash"], genesis);
        assert_eq!(mining["chain"], name);
        assert_eq!(mining["next"]["height"], 1);
        // The script a signet block must be signed for is told to who mines there, and to nobody else.
        assert_eq!(
            mining["signet_challenge"].is_string(),
            network == Network::Signet
        );
    }
}

/// On the real network, a node with no peer gives no work: the block would be built on an old one.
#[test]
fn breaking_no_work_is_given_without_a_peer_on_the_real_network() {
    let rules = json!([{"rules": ["segwit"]}]);
    let mut daemon = Daemon::start_on(Network::Mainnet, "template-main");

    daemon.assert_refused(
        "getblocktemplate",
        &rules,
        -9,
        "Bitcoin 2050 is not connected!",
    );
}

/// A miner who does not know the rules of the network is told so.
#[test]
fn breaking_a_miner_must_know_the_rules_of_the_network() {
    let mut signet = Daemon::start_on(Network::Signet, "template-signet");
    let mut testnet = Daemon::start_on(Network::Testnet4, "template-testnet4");

    signet.assert_refused(
        "getblocktemplate",
        &json!([{"rules": ["segwit"]}]),
        -8,
        "getblocktemplate must be called with the signet rule set (call with {\"rules\": [\"segwit\", \"signet\"]})",
    );
    testnet.assert_refused(
        "getblocktemplate",
        &json!([{"rules": ["signet"]}]),
        -8,
        "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})",
    );
}

/// Each network made for tests gives work without a peer, from its first block on: a block on an old one costs nobody anything there.
#[test]
fn passing_every_network_for_tests_gives_work_without_a_peer() {
    for (network, rules) in [
        (Network::Regtest, json!([{"rules": ["segwit"]}])),
        (Network::Testnet4, json!([{"rules": ["segwit"]}])),
        (Network::Signet, json!([{"rules": ["segwit", "signet"]}])),
    ] {
        let mut daemon = Daemon::start_on(network, &format!("template-alone-{network:?}"));

        let template = daemon.expect("getblocktemplate", &rules);

        assert_eq!(template["height"], 1, "{network:?}");
        assert_eq!(
            template["signet_challenge"].is_string(),
            network == Network::Signet
        );
    }
}

/// An address of one network is none of another's.
#[test]
fn inverse_an_address_belongs_to_its_network() {
    let real = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let test = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let regtest = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

    for (network, own) in [
        (Network::Mainnet, real),
        (Network::Testnet4, test),
        (Network::Signet, test),
        (Network::Regtest, regtest),
    ] {
        let mut daemon = Daemon::start_on(network, &format!("addresses-{network:?}"));
        for address in [real, test, regtest] {
            let answer = daemon.expect("validateaddress", &json!([address]));
            assert_eq!(answer["isvalid"], address == own, "{network:?} {address}");
        }
    }
}

/// The money made up to a block follows from the network's rules alone.
#[test]
fn derived_the_reward_of_the_next_block_is_the_one_of_the_network() {
    for (network, name, _) in NETWORKS {
        let mut daemon = Daemon::start_on(network, &format!("reward-{name}"));

        let info = daemon.expect("getblockstats", &json!([0, ["subsidy", "height"]]));

        assert_eq!(info, json!({"subsidy": 5_000_000_000_u64, "height": 0}));
    }
}
