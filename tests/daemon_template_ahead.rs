//! The template on a new block is made while the node checks that block, once somebody mines on the node: asked here with
//! the very questions of a pool.

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::time::{Duration, Instant};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::opcodes::OP_TRUE;
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut};
use bitcoin2050::compact_block::{BlockTransactions, ReceivedTransaction};
use bitcoin2050::compact_relay::{bip152_message, compact_block_from};
use bitcoin2050_primitives::{Block, ByteReader};
use daemon::Daemon;
use serde_json::{Value, json};
use support::recent_chain::recent_base_chain;
use support::running_node::listener;
use support::scripted_peer::{ScriptedPeer, header_of};
use support::{CoinbaseClaim, FEE_SATS, RegtestChain, rpc_client, spend};

/// The line of the log for a template made ahead, and the one for a template made when it is asked for.
const MADE_AHEAD: &str = "  - Template ahead: ";
const MADE_ON_REQUEST: &str = "[bench] template on tip block ";
/// Far more than a loaded machine needs, in milliseconds: a pool waits for the next block with it.
const PATIENCE_MS: u32 = 60_000;
const WITHIN: Duration = Duration::from_secs(60);
/// What each of the three payments has to spend.
const SHARE_SATS: u64 = 1_000_000_000;
/// The line of a template started before its block is here.
const STARTED_ON_THE_ANNOUNCEMENT: &str = "template started on the announcement of block ";

/// A node at the tip of a chain whose next blocks come from elsewhere: a block that the node makes for itself counts as
/// asked for.
struct NodeOnAChain {
    daemon: Daemon,
    chain: RegtestChain,
}

impl NodeOnAChain {
    fn start(name: &str) -> NodeOnAChain {
        let chain = recent_base_chain();
        let mut daemon = Daemon::start_with(name, &["-connect=0", "-debug=bench"]);
        for block in &chain.blocks[1..] {
            give(&mut daemon, block);
        }
        NodeOnAChain { daemon, chain }
    }

    /// The next block, found by somebody else; its hash.
    fn take_a_block(&mut self) -> String {
        self.chain.mine_empty_blocks(1);
        let block = self.chain.blocks.last().unwrap();
        give(&mut self.daemon, block);
        block.block_hash().to_string()
    }

    /// Asks for the first work, which nobody could foresee, and waits until the log tells that it was made.
    fn first_work(&mut self, question: &Value) -> Value {
        let work = self.daemon.expect("getblocktemplate", question);
        let started = Instant::now();
        while self.made_ahead_and_on_request() != (0, 1) {
            assert!(started.elapsed() < WITHIN, "{}", self.daemon.log());
        }
        work
    }

    /// How many templates were made ahead, and how many when they were asked for.
    fn made_ahead_and_on_request(&self) -> (usize, usize) {
        let log = self.daemon.log();
        let count = |line: &str| log.matches(line).count();
        (count(MADE_AHEAD), count(MADE_ON_REQUEST))
    }
}

fn give(daemon: &mut Daemon, block: &bitcoin::Block) {
    let verdict = daemon.expect("submitblock", &json!([serialize_hex(block)]));
    assert_eq!(verdict, Value::Null);
}

/// What a client asks for: every transaction, as most do, or their branch alone, as a pool of this node does.
fn questions() -> [Value; 2] {
    [
        json!([{"rules": ["segwit"]}]),
        json!([{"rules": ["segwit", "signet"], "capabilities": ["merklebranch"]}]),
    ]
}

/// A pool asks for work, waits for a block, then asks for the work on it: that work was made ahead, and is the one given.
#[test]
fn passing_the_questions_of_a_pool_have_the_next_work_made_ahead() {
    for (position, question) in questions().iter().enumerate() {
        let mut node = NodeOnAChain::start(&format!("template-ahead-{position}"));
        let first_work = node.first_work(question);

        let block_hash = node.take_a_block();
        let known_tip = &first_work["previousblockhash"];
        let wait = json!([PATIENCE_MS, known_tip, true]);
        let told = node.daemon.expect("waitforminingtip", &wait);
        let work = node.daemon.expect("getblocktemplate", question);

        assert_eq!(told["previousblockhash"], block_hash);
        assert_eq!(work["previousblockhash"], block_hash);
        assert_eq!(node.made_ahead_and_on_request(), (1, 1), "{question}");
    }
}

#[test]
fn neutral_a_node_nobody_mines_on_makes_no_work_ahead() {
    let mut node = NodeOnAChain::start("no-template-ahead");

    node.take_a_block();

    assert_eq!(node.made_ahead_and_on_request(), (0, 0));
}

/// The payload of the short announcement of `block`, which names all its transactions but the coinbase.
fn announcement_of(block: &Block) -> Vec<u8> {
    let nonce = 7;
    compact_block_from(block, nonce).unwrap().encode()
}

/// `OP_TRUE`, behind the hash of a script: anybody spends it, in a payment that every node relays and without any witness,
/// which the blocks of these tests do not commit to.
fn free_script() -> ScriptBuf {
    Builder::new().push_opcode(OP_TRUE).into_script()
}

fn free_share(amount_sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(amount_sats),
        script_pubkey: free_script().to_p2sh(),
    }
}

fn spend_of_share(share: OutPoint) -> Transaction {
    let mut payment = spend(&[share], vec![free_share(SHARE_SATS - FEE_SATS)]);
    let shown = PushBytesBuf::try_from(free_script().into_bytes()).unwrap();
    payment.input[0].script_sig = Builder::new().push_slice(shown).into_script();
    payment
}

/// A peer announces a block of two payments, one of which the node has never heard of. The work on that block is started
/// before the node has the other, and is the one the pool is given: without what the block took, with what stays.
#[test]
fn derived_the_work_on_a_block_is_started_before_its_last_payments_are_here() {
    let mut base = recent_base_chain();
    let shares = vec![free_share(SHARE_SATS); 3];
    let sharing = spend(&[base.coinbase_outpoint(1)], shares);
    base.mine(vec![sharing.clone()], CoinbaseClaim::Subsidy);
    let payment = |vout: u32| spend_of_share(OutPoint::new(sharing.compute_txid(), vout));
    let (held, unheard, staying) = (payment(0), payment(1), payment(2));
    let mut chain = base.clone();
    chain.mine_empty_blocks(1);
    let first_bytes = chain.block_bytes().pop().unwrap();
    chain.mine(vec![held.clone(), unheard], CoinbaseClaim::Subsidy);
    let bytes = chain.block_bytes().pop().unwrap();
    let block = Block::decode(&mut ByteReader::new(&bytes)).unwrap();
    let block_hash = block.header.block_hash();
    let (listener, address) = listener();
    let served = base.clone();
    let serving = std::thread::spawn(move || {
        let mut peer = ScriptedPeer::accept(&listener, &served);
        peer.offers_compact_blocks = true;
        peer.serve_until_followed();
        peer
    });
    let connect = format!("-connect={address}");
    let options = [connect.as_str(), "-v2transport=0", "-debug=bench"];
    let mut node = Daemon::start_with("started-on-the-announcement", &options);
    let mut peer = serving.join().unwrap();
    // The node takes short announcements from who gave it a block.
    peer.blocks.push(first_bytes.clone());
    peer.send_headers(vec![header_of(&first_bytes)]);
    assert!(peer.serve_until(WITHIN, |peer| peer.is_announcer));
    for waiting in [&held, &staying] {
        node.expect("sendrawtransaction", &json!([serialize_hex(waiting)]));
    }
    let question = &questions()[1];
    node.expect("getblocktemplate", question);

    let announcement = bip152_message("cmpctblock", announcement_of(&block)).unwrap();
    peer.send(&announcement);
    assert!(peer.serve_until(WITHIN, |peer| !peer.asked_transactions.is_empty()));
    let is_started_without_it = node.log().contains(STARTED_ON_THE_ANNOUNCEMENT);
    let missing = BlockTransactions {
        block_hash,
        transactions: vec![ReceivedTransaction::from_transaction(
            block.transactions[2].clone(),
        )],
    };
    peer.send(&bip152_message("blocktxn", missing.encode()).unwrap());
    let known_tip = header_of(&first_bytes).block_hash().to_string();
    let wait = json!([PATIENCE_MS, known_tip]);
    let told = node.expect("waitfornewblock", &wait);
    let whole = node.expect("getblocktemplate", &questions()[0]);

    assert!(is_started_without_it);
    assert_eq!(told["hash"], block_hash.to_string());
    assert_eq!(whole["previousblockhash"], block_hash.to_string());
    let transactions = whole["transactions"].as_array().unwrap();
    let txids: Vec<&Value> = transactions.iter().map(|entry| &entry["txid"]).collect();
    assert_eq!(txids, [&json!(staying.compute_txid().to_string())]);
    let log = node.log();
    assert_eq!(log.matches(MADE_AHEAD).count(), 1);
    assert_eq!(log.matches("made anew").count(), 0);
}
