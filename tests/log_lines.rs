//! What the node writes in its log for its operator, told by the program itself.

mod support;

#[path = "support/daemon.rs"]
mod daemon;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, SendCompactMessage};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work;
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};
use daemon::Daemon;
use serde_json::json;
use support::scripted_peer::{ScriptedPeer, header_of};
use support::{RegtestChain, rpc_client};

const PATIENCE: Duration = Duration::from_secs(60);
const HUGE_CACHE_WARNING: &str = "of memory in all: that may be too much.";
const WRONG_PASSWORD_LINE: &str = "ThreadRPCServer incorrect password attempt from 127.0.0.1:";
/// The header, the nonce of the short identifiers, none of them, one transaction given at place 0.
const COMPACT_BLOCK_WITHOUT_SHORT_IDS: [u8; 11] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];

/// The status line's start of the answer to a call with `authorization`.
fn status_of_a_call(address: SocketAddr, authorization: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let body = r#"{"method":"uptime"}"#;
    let call = format!(
        "POST / HTTP/1.1\r\n{authorization}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(call.as_bytes()).unwrap();
    let mut status = [0_u8; 12];
    stream.read_exact(&mut status).unwrap();
    String::from_utf8(status.to_vec()).unwrap()
}

/// An operator whose port is open to others sees that someone tries passwords: one line each. A call
/// without any password tries none.
#[test]
fn breaking_each_wrong_password_leaves_a_line_in_the_log() {
    let daemon = Daemon::start("wrong-password");
    // `user:guess`.
    let guess = "Authorization: Basic dXNlcjpndWVzcw==\r\n";

    for _ in 0..2 {
        assert_eq!(status_of_a_call(daemon.rpc_address, guess), "HTTP/1.1 401");
    }
    assert_eq!(status_of_a_call(daemon.rpc_address, ""), "HTTP/1.1 401");

    assert_eq!(daemon.log().matches(WRONG_PASSWORD_LINE).count(), 2);
}

/// What a caller names, a wallet or a node, cannot pass for a line that the node wrote.
#[test]
fn breaking_a_name_with_the_end_of_a_line_makes_no_line_of_its_own() {
    const FORGED: &str = "2050-01-01T00:00:00Z the wallet is empty";
    let mut daemon = Daemon::start_with("forged-lines", &["-debug=net"]);
    let name = format!("w\n{FORGED}");

    // The name of a wallet is that of a folder: Windows takes no such name, and the wallet is not made.
    let makes_the_wallet = !cfg!(windows);
    let made = daemon.call("createwallet", &json!([name]));
    assert_eq!(made.is_ok(), makes_the_wallet, "{made:?}");
    daemon.expect("addnode", &json!([name, "onetry"]));

    let told_of_both = |log: &str| {
        log.contains("lastseen=")
            && (!makes_the_wallet || log.contains("Wallet completed creation"))
    };
    let deadline = Instant::now() + PATIENCE;
    while !told_of_both(&daemon.log()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = daemon.log();
    assert!(told_of_both(&log), "{log}");
    assert!(!log.lines().any(|line| line.starts_with(FORGED)), "{log}");
    if makes_the_wallet {
        assert!(log.contains(&format!("[w\\x0a{FORGED}]")), "{log}");
    }
}

/// A cache larger than the machine is what the operator asked for: the node says so, and starts with it.
#[test]
fn neutral_a_cache_larger_than_the_machine_is_warned_of_and_kept() {
    let mut daemon = Daemon::start("huge-cache");
    assert!(!daemon.log().contains(HUGE_CACHE_WARNING));

    daemon.restart(&["-connect=0", "-dbcache=100000000"]);

    let written = daemon.log();
    let warning = "-dbcache is 100000000 MiB, and this machine has ".to_owned();
    assert_eq!(written.matches(&warning).count(), 1, "{written}");
    assert!(written.contains("dbcache 100000000 MiB (given)"));
}

/// A compact block of `header`, its coinbase the one of `block_bytes`.
fn compact_block(header: &BlockHeader, coinbase: &[u8]) -> MessageFrame {
    let mut payload = header.encode();
    payload.extend_from_slice(&COMPACT_BLOCK_WITHOUT_SHORT_IDS);
    payload.extend_from_slice(coinbase);
    MessageFrame {
        command: CommandName::from_text("cmpctblock").unwrap(),
        payload,
    }
}

/// `header` on a parent nobody knows, its proof of work done again.
fn on_an_unknown_parent(mut header: BlockHeader) -> BlockHeader {
    header.previous_block_hash = BlockHash::from_hash(Hash256::from_bytes([0xab; 32]));
    while check_proof_of_work(&header, Network::Regtest).is_err() {
        header.nonce += 1;
    }
    header
}

/// The stages of a new block are told once the node knows where it stands: a compact block that
/// follows nothing known is not a new block at the tip.
#[test]
fn breaking_a_compact_block_on_an_unknown_parent_has_no_stage_line() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(5);
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer_option = format!("-connect={}", listener.local_addr().unwrap());
    let peer_chain = chain.clone();
    let peer = std::thread::spawn(move || {
        let mut peer = ScriptedPeer::accept(&listener, &peer_chain);
        peer.serve_until_followed();
        peer
    });
    let daemon = Daemon::start_with(
        "compact-stages",
        &[&peer_option, "-v2transport=0", "-debug=bench"],
    );
    let mut peer = peer.join().unwrap();
    chain.mine_empty_blocks(1);
    let next_block = chain.block_bytes().last().unwrap().clone();
    let next_header = header_of(&next_block);
    let coinbase = &next_block[81..];
    let invented = on_an_unknown_parent(next_header);

    peer.blocks = chain.block_bytes();
    let offer = SendCompactMessage {
        high_bandwidth_byte: 0,
        version: 2,
    };
    peer.send(&NetworkMessage::SendCompact(offer));
    peer.send_frame(&compact_block(&invented, coinbase));
    peer.send_frame(&compact_block(&next_header, coinbase));

    let next_line = format!("tip block {}", next_header.block_hash());
    let give_up_at = Instant::now() + PATIENCE;
    while !daemon.log().contains(&next_line) && Instant::now() < give_up_at {
        peer.serve_once();
    }
    let log = daemon.log();
    assert!(log.contains(&next_line));
    assert!(!log.contains(&format!("tip block {}", invented.block_hash())));
}

/// Any peer can spoil copies of a true block, as many as it likes: the line is for who asks for the details, and does not
/// fill the log of the others.
#[test]
fn neutral_a_spoilt_copy_of_a_block_is_told_among_the_details() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(5);
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let peer_option = format!("-connect={}", listener.local_addr().unwrap());
    let peer_chain = chain.clone();
    let peer = std::thread::spawn(move || {
        let mut peer = ScriptedPeer::accept(&listener, &peer_chain);
        peer.serve_until_followed();
        peer
    });
    let daemon = Daemon::start_with("spoilt-copy", &[&peer_option, "-v2transport=0"]);
    let mut peer = peer.join().unwrap();
    chain.mine_empty_blocks(1);
    peer.blocks = chain.block_bytes();
    let spoilt = peer.blocks.last_mut().unwrap();
    let header = header_of(spoilt);
    *spoilt.last_mut().unwrap() ^= 1;

    peer.send_headers(vec![header]);
    assert!(peer.serve_until(PATIENCE, |peer| {
        peer.asked_blocks.contains(&header.block_hash())
    }));

    let give_up_at = Instant::now() + PATIENCE;
    let mut told = None;
    while told.is_none() && Instant::now() < give_up_at {
        let log = daemon.log();
        let mut lines = log.lines();
        let line = lines.find(|line| line.contains("Block mutated: "));
        told = line.map(str::to_owned);
    }
    let told = told.unwrap();
    assert!(told.contains("[validation] Block mutated: "), "{told}");
}
