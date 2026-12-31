//! `assumevalid` in a `bitcoin.conf`: the scripts of a block and of its ancestors are taken for valid, and nothing else
//! is. The chain given holds a payment whose script is false.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut};
use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{NODE_SERVICES, complete_handshake_offering};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{HeadersMessage, MessageFrame, NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::{BlockHeader, ByteReader};
use daemon::{Daemon, fresh_directory};
use serde_json::json;
use support::local_ports::unused_local_port;
use support::{CoinbaseClaim, RegtestChain, anyone_can_spend, rpc_client, spend};

const WITHIN: Duration = Duration::from_secs(120);
const PING: PingNonce = PingNonce(0x2050);
const COIN_SATS: u64 = 5_000_000_000;
const FALSE_SCRIPT_HEIGHT: u32 = 102;
/// Two weeks of blocks, and some more: what must lie above a block for its scripts to be spared.
const BLOCKS_ABOVE: u32 = 2_100;
const MOST_HEADERS_OF_A_MESSAGE: usize = 2_000;
const UNKNOWN_BLOCK: &str = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

/// A chain whose first coin is mature.
fn chain_with_a_coin() -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(FALSE_SCRIPT_HEIGHT - 1);
    chain
}

/// A block whose last payment spends an output that nobody can spend: `OP_FALSE`.
fn mine_a_false_script(chain: &mut RegtestChain) {
    let unspendable = TxOut {
        value: Amount::from_sat(COIN_SATS),
        script_pubkey: ScriptBuf::from_bytes(vec![0x00]),
    };
    let first = spend(&[chain.coinbase_outpoint(1)], vec![unspendable]);
    let spent = OutPoint {
        txid: first.compute_txid(),
        vout: 0,
    };
    let false_one = spend(&[spent], vec![anyone_can_spend(COIN_SATS)]);
    chain.mine(vec![first, false_one], CoinbaseClaim::Subsidy);
}

/// The chain with a false script at [`FALSE_SCRIPT_HEIGHT`], and `blocks_above` over it.
fn chain_with_a_false_script(blocks_above: u32) -> RegtestChain {
    let mut chain = chain_with_a_coin();
    mine_a_false_script(&mut chain);
    chain.mine_empty_blocks(blocks_above);
    chain
}

fn hash_at(chain: &RegtestChain, height: u32) -> String {
    chain.tip_at(height).block_hash.to_string()
}

/// A node that reads `assumevalid=<value>` in its `bitcoin.conf`, and a peer that called it.
struct Pair {
    node: Daemon,
    link: PeerLink,
}

impl Pair {
    fn configured(name: &str, assumed: &str) -> Pair {
        let directory = fresh_directory(name);
        let port = unused_local_port();
        // Regtest looks through the whole tree of the headers again after each block: with two thousand of them, that is nearly
        // all of the time, and nothing that these tests are about.
        let settings = format!(
            "regtest=1\nassumevalid={assumed}\ncheckblockindex=0\n[regtest]\nlisten=1\nbind=127.0.0.1:{port}\n"
        );
        std::fs::write(directory.join("bitcoin.conf"), settings).unwrap();
        let node = Daemon::start_in(&directory, &["-listen=1"]);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let choice = TransportChoice::V1Plaintext;
        let mut link = PeerLink::connect_with(address, Network::Regtest, WITHIN, choice).unwrap();
        complete_handshake_offering(&mut link, 0, WITHIN, NODE_SERVICES).unwrap();
        Pair { node, link }
    }

    /// Gives every header of `chain`, then its blocks one by one, until the node has judged them or has left.
    /// Returns the height it stands at.
    fn height_once_given(mut self, chain: &RegtestChain) -> u32 {
        let blocks = chain.block_bytes();
        let header_of = |block: &Vec<u8>| BlockHeader::decode(&mut ByteReader::new(block)).unwrap();
        let headers: Vec<BlockHeader> = blocks[1..].iter().map(header_of).collect();
        for part in headers.chunks(MOST_HEADERS_OF_A_MESSAGE) {
            let message = HeadersMessage::new(part.to_vec()).unwrap();
            self.link.send(&NetworkMessage::Headers(message)).unwrap();
        }
        for payload in blocks.into_iter().skip(1) {
            let command = CommandName::from_text("block").unwrap();
            let frame = MessageFrame { command, payload };
            if self.link.send(&NetworkMessage::Unknown(frame)).is_err() {
                break;
            }
        }
        self.wait_until_judged();
        let height = self.node.expect("getblockcount", &json!([]));
        u32::try_from(height.as_u64().unwrap()).unwrap()
    }

    /// The answer to a ping comes after the judgement of all that was sent before it, unless the node leaves.
    fn wait_until_judged(&mut self) {
        if self.link.send(&NetworkMessage::Ping(PING)).is_err() {
            return;
        }
        let deadline = Instant::now() + WITHIN;
        while let Ok(heard) = self.link.receive_before(deadline) {
            assert!(Instant::now() < deadline, "the node says nothing more");
            if let Some(PeerMessage::Decoded(NetworkMessage::Pong(PING))) = heard {
                return;
            }
        }
    }
}

#[test]
fn passing_the_scripts_of_the_block_named_and_of_its_ancestors_are_taken_for_valid() {
    let chain = chain_with_a_false_script(BLOCKS_ABOVE);
    let named = hash_at(&chain, FALSE_SCRIPT_HEIGHT);

    let height = Pair::configured("assumed-named", &named).height_once_given(&chain);

    assert_eq!(height, chain.tip_height());
}

#[test]
fn breaking_a_false_script_above_the_block_named_is_refused() {
    let chain = chain_with_a_false_script(BLOCKS_ABOVE);
    let named = hash_at(&chain, FALSE_SCRIPT_HEIGHT - 1);

    let height = Pair::configured("assumed-below", &named).height_once_given(&chain);

    assert_eq!(height, FALSE_SCRIPT_HEIGHT - 1);
}

/// Neither a block that no header leads to, nor none at all, spares a script.
#[test]
fn breaking_a_block_nobody_knows_spares_nothing() {
    let chain = chain_with_a_false_script(BLOCKS_ABOVE);
    for (name, value) in [
        ("assumed-unknown", UNKNOWN_BLOCK),
        ("assumed-nothing", "0"),
        ("assumed-empty", ""),
        ("assumed-zero", "0x00"),
    ] {
        let height = Pair::configured(name, value).height_once_given(&chain);

        assert_eq!(height, FALSE_SCRIPT_HEIGHT - 1, "assumevalid={value}");
    }
}

/// With less than two weeks of work above it, the word of the operator is not enough.
#[test]
fn inverse_a_block_too_recent_has_its_scripts_run_though_it_is_named() {
    let chain = chain_with_a_false_script(BLOCKS_ABOVE / 2);
    let named = hash_at(&chain, FALSE_SCRIPT_HEIGHT);

    let height = Pair::configured("assumed-recent", &named).height_once_given(&chain);

    assert_eq!(height, FALSE_SCRIPT_HEIGHT - 1);
}

/// A miner that pays itself too much is refused under the block named as anywhere else.
#[test]
fn neutral_every_other_rule_is_checked_on_the_blocks_spared() {
    let mut chain = chain_with_a_coin();
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(BLOCKS_ABOVE);
    let named = hash_at(&chain, FALSE_SCRIPT_HEIGHT + 10);

    let height = Pair::configured("assumed-other-rules", &named).height_once_given(&chain);

    assert_eq!(height, FALSE_SCRIPT_HEIGHT - 1);
}

/// The ways of writing one block that a `bitcoin.conf` may have been kept with.
#[test]
fn derived_the_block_may_be_written_as_everywhere() {
    let chain = chain_with_a_false_script(BLOCKS_ABOVE);
    let named = hash_at(&chain, FALSE_SCRIPT_HEIGHT);
    let without_zeros = named.trim_start_matches('0');
    for (name, value) in [
        ("assumed-prefixed", format!("0x{named}")),
        ("assumed-short", without_zeros.to_owned()),
        ("assumed-capitals", named.to_uppercase()),
    ] {
        let height = Pair::configured(name, &value).height_once_given(&chain);

        assert_eq!(height, chain.tip_height(), "assumevalid={value}");
    }
}
