//! A pool works on a template that the node gave without its transactions, and gives the block back by its header and its
//! coinbase: the peers hear of it at once, and the node connects it as any other.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[allow(
    dead_code,
    reason = "each test program uses its part of the coins that anybody may spend"
)]
#[path = "support/free_coins.rs"]
mod free_coins;
mod support;

use std::str::FromStr;
use std::time::Duration;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize_hex, serialize, serialize_hex};
use bitcoin::script::Builder;
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, Block, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    VarInt, Witness,
};
use bitcoin2050::compact_block::{BlockTransactions, BlockTransactionsRequest, HeaderAndShortIds};
use bitcoin2050::compact_relay::{BandwidthMode, GET_BLOCK_TRANSACTIONS_COMMAND, bip152_message};
use bitcoin2050_p2p::message::{InventoryEntry, InventoryKind, InventoryList, NetworkMessage};
use bitcoin2050_primitives::{BlockHash, ByteReader, Hash256};
use daemon::Daemon;
use free_coins::{COIN_SATS, free_output, free_script, output_of, payment, simple};
use serde_json::{Value, json};
use support::recent_chain::recent_base_chain;
use support::rpc_client;
use support::running_node::listener;
use support::scripted_peer::{ScriptedPeer, header_of};

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long the node is watched for a word it must not say.
const LISTENED_FOR: Duration = Duration::from_millis(500);
const FEE_SATS: u64 = 1_000;
/// The payments that wait in the mempool.
const PAYMENT_COUNT: usize = 4;
/// Enough for a block that takes the node longer to put together than its peer to ask for it.
const PAYMENTS_OF_A_LARGE_BLOCK: u32 = 1_500;
/// What the payment that makes their coins pays: more than a node asks for.
const SPLIT_FEE_SATS: u64 = 400_000;
/// What a request calls the short form of a block (BIP152).
const SHORT_BLOCK_KIND: InventoryKind = InventoryKind::from_bits(4);
/// The most significant byte of a hash that meets regtest's target.
const LARGEST_FIRST_BYTE: u8 = 0x7f;

/// What the coinbase of a solution claims.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// What the template lets it.
    Everything,
    /// A satoshi more.
    TooMuch,
    /// A satoshi less.
    Less,
}

/// What of the header a solution gets wrong.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderFault {
    Nothing,
    /// Its hash is above the target.
    TooEasy,
    /// Its root is that of another coinbase.
    OtherRoot,
}

/// A header, a number of transactions and a coinbase, in hexadecimal, with the hash of the block.
struct Found {
    abbreviated_hex: String,
    block_hash: String,
    coinbase: Transaction,
}

/// A node with four payments that wait, and its one peer, that wants each block as soon as it is found.
struct PoolNode {
    daemon: Daemon,
    peer: ScriptedPeer,
}

impl PoolNode {
    fn start(name: &str) -> PoolNode {
        let (listener, address) = listener();
        let accepting = std::thread::spawn(move || {
            let mut peer = ScriptedPeer::accept(&listener, &recent_base_chain());
            peer.serve_until_followed();
            peer
        });
        let connect = format!("-connect={address}");
        let mut daemon = Daemon::start_with(name, &[&connect, "-v2transport=0"]);
        let peer = accepting.join().unwrap();
        let script_address = Address::p2wsh(&free_script(), Network::Regtest).to_string();
        let parameters = json!([100 + PAYMENT_COUNT, script_address]);
        let hashes = daemon.expect("generatetoaddress", &parameters);
        for hash in &hashes.as_array().unwrap()[..PAYMENT_COUNT] {
            let block = daemon.expect("getblock", &json!([hash]));
            let coin = OutPoint {
                txid: Txid::from_str(block["tx"][0].as_str().unwrap()).unwrap(),
                vout: 0,
            };
            let payment = simple(2, coin, COIN_SATS, FEE_SATS);
            daemon.expect("sendrawtransaction", &json!([serialize_hex(&payment)]));
        }
        let mut node = PoolNode { daemon, peer };
        node.peer.send(&BandwidthMode::High.send_compact_message());
        node.tell_the_tip();
        node
    }

    /// The peer says that it has the node's tip: a node pushes a block to whoever has the one before.
    fn tell_the_tip(&mut self) {
        let tip = self.daemon.expect("getbestblockhash", &json!([]));
        let header = self.daemon.expect("getblockheader", &json!([tip, false]));
        let header_bytes: Vec<u8> = deserialize_bytes(header.as_str().unwrap());
        self.peer.send_headers(vec![header_of(&header_bytes)]);
        // Its chain ends below the tip: only this height says that the node has read the header just sent.
        let tip_height = self.daemon.expect("getblockcount", &json!([]));
        let has_the_tip = |peers: &Value| peers[0]["synced_headers"] == tip_height;
        for _ in 0..WITHIN.as_millis() / 20 {
            self.peer.serve_once();
            let peers = self.daemon.expect("getpeerinfo", &json!([]));
            if has_the_tip(&peers) && peers[0]["bip152_hb_from"] == json!(true) {
                return;
            }
        }
        panic!("the node did not hear the peer");
    }

    /// As many payments wait as a large block holds.
    fn fill_the_mempool(&mut self) {
        let each_sats =
            (COIN_SATS - FEE_SATS - SPLIT_FEE_SATS) / u64::from(PAYMENTS_OF_A_LARGE_BLOCK);
        let waiting = self.daemon.expect("getrawmempool", &json!([]));
        let coin = OutPoint {
            txid: Txid::from_str(waiting[0].as_str().unwrap()).unwrap(),
            vout: 0,
        };
        let shares = (0..PAYMENTS_OF_A_LARGE_BLOCK).map(|_| free_output(each_sats));
        let split = payment(2, &[(coin, false)], 1, shares.collect());
        self.daemon
            .expect("sendrawtransaction", &json!([serialize_hex(&split), 0]));
        let script_address = Address::p2wsh(&free_script(), Network::Regtest).to_string();
        while self.daemon.expect("getrawmempool", &json!([])) != json!([]) {
            self.daemon
                .expect("generatetoaddress", &json!([1, script_address]));
        }
        let first_share = output_of(&split, 0);
        for vout in 0..PAYMENTS_OF_A_LARGE_BLOCK {
            let share = OutPoint {
                vout,
                ..first_share
            };
            let spent = simple(2, share, each_sats, FEE_SATS);
            self.daemon
                .expect("sendrawtransaction", &json!([serialize_hex(&spent)]));
        }
    }

    fn work(&mut self) -> Value {
        let request = json!([{"rules": ["segwit"], "capabilities": ["merklebranch"]}]);
        self.daemon.expect("getblocktemplate", &request)
    }

    fn give(&mut self, found: &Found, work: &Value) -> Value {
        let parameters = json!([found.abbreviated_hex, {"workid": work["workid"]}]);
        self.daemon.expect("submitblock", &parameters)
    }

    /// What the journal says of the block found, each line after its hash.
    fn told_in_the_journal(&self, block_hash: &str) -> Vec<String> {
        let start = format!("Block found here {block_hash}: ");
        let log = self.daemon.log();
        let lines = log.lines().filter_map(|line| line.split_once(&start));
        lines.map(|(_time, story)| story.to_owned()).collect()
    }

    /// The first block the peer is pushed, if there is one `within`.
    fn pushed(&mut self, within: Duration) -> Option<HeaderAndShortIds> {
        self.peer
            .serve_until(within, |peer| !peer.short_blocks.is_empty());
        let payload = self.peer.short_blocks.first()?;
        Some(HeaderAndShortIds::decode(&mut ByteReader::new(payload)).unwrap())
    }
}

fn deserialize_bytes(text: &str) -> Vec<u8> {
    let digits = text.as_bytes().chunks(2);
    digits
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The coinbase of a pool: its own mark, and a payment to a script that is not the template's.
fn coinbase_on(work: &Value, claim: Claim) -> Transaction {
    let height = work["height"].as_u64().unwrap();
    let most_sats = work["coinbasevalue"].as_u64().unwrap();
    let value_sats = match claim {
        Claim::Everything => most_sats,
        Claim::TooMuch => most_sats + 1,
        Claim::Less => most_sats - 1,
    };
    let commitment = deserialize_bytes(work["default_witness_commitment"].as_str().unwrap());
    Transaction {
        version: Version(2),
        lock_time: LockTime::from_consensus(u32::try_from(height).unwrap() - 1),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new()
                .push_int(i64::try_from(height).unwrap())
                .push_slice(b"a pool")
                .into_script(),
            sequence: Sequence(0xffff_fffe),
            witness: Witness::from_slice(&[[0_u8; 32]]),
        }],
        output: vec![
            free_output(value_sats),
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(commitment),
            },
        ],
    }
}

fn root_of(coinbase: &Transaction, work: &Value) -> Hash256 {
    let mut stripped = coinbase.clone();
    stripped.input[0].witness = Witness::new();
    let mut hash = Hash256::double_sha256(&serialize(&stripped));
    for beside in work["merklebranch"].as_array().unwrap() {
        let both = [
            hash.as_bytes().to_vec(),
            deserialize_bytes(beside.as_str().unwrap()),
        ];
        hash = Hash256::double_sha256(&both.concat());
    }
    hash
}

/// A block of `work`, its proof of work made.
fn found_on(work: &Value, claim: Claim, fault: HeaderFault) -> Found {
    let coinbase = coinbase_on(work, claim);
    let mut root = *root_of(&coinbase, work).as_bytes();
    if fault == HeaderFault::OtherRoot {
        root[0] ^= 1;
    }
    let mut parent = deserialize_bytes(work["previousblockhash"].as_str().unwrap());
    parent.reverse();
    let bits = u32::from_str_radix(work["bits"].as_str().unwrap(), 16).unwrap();
    let small = |field: &str| u32::try_from(work[field].as_u64().unwrap()).unwrap();
    let mut header = small("version").to_le_bytes().to_vec();
    header.extend_from_slice(&parent);
    header.extend_from_slice(&root);
    header.extend_from_slice(&small("curtime").to_le_bytes());
    header.extend_from_slice(&bits.to_le_bytes());
    let mut nonce: u32 = 0;
    let (header, block_hash) = loop {
        let whole = [header.as_slice(), &nonce.to_le_bytes()].concat();
        let hash = Hash256::double_sha256(&whole);
        let is_too_easy = hash.as_bytes()[31] > LARGEST_FIRST_BYTE;
        if is_too_easy == (fault == HeaderFault::TooEasy) {
            break (whole, hash.to_display_hex());
        }
        nonce += 1;
    };
    let count = VarInt(work["transactioncount"].as_u64().unwrap() + 1);
    let abbreviated = [header, serialize(&count), serialize(&coinbase)].concat();
    Found {
        abbreviated_hex: serialize_hex(&abbreviated)[2 * length_prefix(abbreviated.len())..]
            .to_owned(),
        block_hash,
        coinbase,
    }
}

/// `serialize_hex` of bytes writes their number first.
fn length_prefix(length: usize) -> usize {
    if length < 0xfd { 1 } else { 3 }
}

#[test]
fn passing_a_block_given_by_its_coinbase_is_pushed_and_connected() {
    let mut node = PoolNode::start("solution");
    let work = node.work();
    let found = found_on(&work, Claim::Everything, HeaderFault::Nothing);

    let verdict = node.give(&found, &work);

    assert_eq!(work["transactioncount"], json!(PAYMENT_COUNT));
    assert_eq!(verdict, Value::Null);
    let pushed = node.pushed(WITHIN).unwrap();
    assert_eq!(pushed.header.block_hash().to_string(), found.block_hash);
    assert_eq!(pushed.transaction_count(), PAYMENT_COUNT + 1);
    let best = node.daemon.expect("getbestblockhash", &json!([]));
    assert_eq!(best, json!(found.block_hash));
    let left = node.daemon.expect("getrawmempool", &json!([]));
    assert_eq!(left, json!([]));
    // The announcement made once the block is connected writes a line of its own: only this one says that the push was early.
    let early_push = format!(
        "PeerManager::NewPoWValidBlock sending header-and-ids {}",
        found.block_hash
    );
    let is_early = node.daemon.log().contains(&early_push);
    assert!(is_early, "pushed before its connection");
}

/// A peer that did not ask for blocks at once is told by the header and asks for the short form in the same millisecond, long
/// before the node has put the block together: it waits a moment, and is given it.
#[test]
fn passing_a_large_block_told_by_its_header_is_given_to_whoever_asks_at_once() {
    let mut node = PoolNode::start("solution-asked-at-once");
    node.fill_the_mempool();
    node.tell_the_tip();
    node.peer.send(&BandwidthMode::Low.send_compact_message());
    node.peer.send(&NetworkMessage::SendHeaders);
    node.peer.serve_until(LISTENED_FOR, |_peer| false);
    node.peer.short_blocks.clear();
    let work = node.work();
    let found = found_on(&work, Claim::Everything, HeaderFault::Nothing);
    let solution = json!([found.abbreviated_hex, {"workid": work["workid"]}]);
    let (daemon, peer) = (&mut node.daemon, &mut node.peer);

    std::thread::scope(|scope| {
        let asking = scope.spawn(|| {
            let is_found = |told: &BlockHash| told.to_string() == found.block_hash;
            assert!(peer.serve_until(WITHIN, |peer| peer.told_blocks.iter().any(is_found)));
            let short_form = InventoryEntry {
                kind: SHORT_BLOCK_KIND,
                hash: *peer.told_blocks.last().unwrap().as_hash(),
            };
            let request = InventoryList::new(vec![short_form]).unwrap();
            peer.send(&NetworkMessage::GetData(request));
            peer.serve_until(WITHIN, |peer| !peer.short_blocks.is_empty())
        });
        assert_eq!(daemon.expect("submitblock", &solution), Value::Null);
        assert!(asking.join().unwrap(), "asked for, and never given");
    });

    let given = &node.peer.short_blocks[0];
    let given = HeaderAndShortIds::decode(&mut ByteReader::new(given)).unwrap();
    let transaction_count = usize::try_from(PAYMENTS_OF_A_LARGE_BLOCK).unwrap() + 1;
    assert_eq!(given.transaction_count(), transaction_count);
    assert_eq!(given.header.block_hash().to_string(), found.block_hash);
}

/// A peer is told of none that its header or its root condemns. One whose coinbase pays too much goes the way of any block
/// given whole: its amounts are added up when it is connected, after it is pushed.
#[test]
fn breaking_a_block_that_is_wrong_is_refused_and_told_to_nobody() {
    let mut node = PoolNode::start("solution-wrong");
    let work = node.work();
    let faults = [
        (Claim::TooMuch, HeaderFault::Nothing, "bad-cb-amount"),
        (Claim::Everything, HeaderFault::TooEasy, "high-hash"),
        (Claim::Everything, HeaderFault::OtherRoot, "bad-txnmrklroot"),
    ];
    for (claim, fault, reason) in faults {
        let found = found_on(&work, claim, fault);
        let verdict = node.give(&found, &work);
        assert_eq!(verdict, json!(reason));
        let is_told = match claim {
            Claim::Everything | Claim::Less => node.pushed(LISTENED_FOR).is_some(),
            Claim::TooMuch => node.pushed(WITHIN).is_some(),
        };
        assert_eq!(is_told, claim == Claim::TooMuch, "{reason}");
        node.peer.short_blocks.clear();
    }
    let still_good = found_on(&work, Claim::Everything, HeaderFault::Nothing);
    assert_eq!(node.give(&still_good, &work), Value::Null);
}

#[test]
fn breaking_a_work_the_node_does_not_have_is_said_to_be_unknown() {
    let mut node = PoolNode::start("solution-unknown");
    let work = node.work();
    let found = found_on(&work, Claim::Everything, HeaderFault::Nothing);
    for work_id in ["0000000000000000", "no name"] {
        let verdict = node.give(&found, &json!({"workid": work_id}));
        assert_eq!(verdict, json!("unknown-work"));
    }
    let parameters = json!([&found.abbreviated_hex[..200], {"workid": work["workid"]}]);
    let refusal = node.daemon.call("submitblock", &parameters).unwrap_err();
    assert!(refusal.to_string().contains("Block decode failed"));
    let unknown_work = node
        .daemon
        .call("getworktransactions", &json!(["0000000000000000"]))
        .unwrap_err();
    let expected = "The node keeps no work of this workid";
    assert!(
        unknown_work.to_string().contains(expected),
        "{unknown_work}"
    );
}

/// Mining software that never heard of this gets what it always got, and what it sends is read as it always was.
#[test]
fn neutral_a_client_that_asks_for_nothing_else_gets_every_transaction() {
    let mut node = PoolNode::start("solution-neutral");
    let work = node.work();
    let request = json!([{"rules": ["segwit"], "capabilities": ["longpoll", "workid"]}]);

    let whole = node.daemon.expect("getblocktemplate", &request);

    assert_eq!(
        whole["transactions"].as_array().unwrap().len(),
        PAYMENT_COUNT
    );
    assert_eq!(whole.get("workid"), None);
    assert_eq!(whole.get("merklebranch"), None);
    for field in ["previousblockhash", "coinbasevalue", "bits", "height"] {
        assert_eq!(whole[field], work[field], "{field}");
    }
    let refusal = node
        .daemon
        .call("submitblock", &json!(["00", "anything"]))
        .unwrap_err();
    assert!(refusal.to_string().contains("Block decode failed"));
}

/// The block put together by whoever kept the transactions too is the one the node has.
#[test]
fn inverse_the_transactions_kept_make_the_same_block() {
    let mut node = PoolNode::start("solution-inverse");
    let work = node.work();
    let found = found_on(&work, Claim::Everything, HeaderFault::Nothing);
    let kept = node
        .daemon
        .expect("getworktransactions", &json!([work["workid"]]));

    assert_eq!(node.give(&found, &work), Value::Null);

    let whole_hex = format!("{}{}", found.abbreviated_hex, kept.as_str().unwrap());
    let given_back = node
        .daemon
        .expect("getblock", &json!([found.block_hash, 0]));
    assert_eq!(given_back, json!(whole_hex));
    let block: Block = deserialize_hex(&whole_hex).unwrap();
    assert_eq!(block.txdata[0], found.coinbase);
    let again = node.daemon.expect("submitblock", &json!([whole_hex]));
    assert_eq!(again, json!("duplicate"));
}

/// The peer lacks two of the transactions and asks for them as soon as it reads the short form.
#[test]
fn derived_a_peer_is_given_the_transactions_it_lacks() {
    let mut node = PoolNode::start("solution-asked");
    let work = node.work();
    let found = found_on(&work, Claim::Everything, HeaderFault::Nothing);
    assert_eq!(node.give(&found, &work), Value::Null);
    let pushed = node.pushed(WITHIN).unwrap();
    let request = BlockTransactionsRequest {
        block_hash: pushed.header.block_hash(),
        indexes: vec![1, 4],
    };

    let message = bip152_message(GET_BLOCK_TRANSACTIONS_COMMAND, request.encode()).unwrap();
    node.peer.send(&message);
    let is_answered = node
        .peer
        .serve_until(WITHIN, |peer| !peer.given_transactions.is_empty());

    assert!(is_answered);
    let payload = &node.peer.given_transactions[0];
    let answer = BlockTransactions::decode(&mut ByteReader::new(payload)).unwrap();
    let given_back = node
        .daemon
        .expect("getblock", &json!([found.block_hash, 0]));
    let block: Block = deserialize_hex(given_back.as_str().unwrap()).unwrap();
    let ids: Vec<String> = answer
        .transactions
        .iter()
        .map(|transaction| transaction.identifiers.txid.to_string())
        .collect();
    let expected: Vec<String> = [1, 4]
        .map(|position: usize| output_of(&block.txdata[position], 0).txid.to_string())
        .to_vec();
    assert_eq!(ids, expected);
}

/// The operator reads why a block was late: one line for each, given again or not.
#[test]
fn derived_the_journal_tells_each_block_found_once_and_why_one_was_not_told_at_once() {
    let mut node = PoolNode::start("solution-journal");
    let work = node.work();
    let first = found_on(&work, Claim::Everything, HeaderFault::Nothing);
    let rival = found_on(&work, Claim::Less, HeaderFault::Nothing);

    let verdicts = [
        node.give(&first, &work),
        node.give(&first, &work),
        node.give(&rival, &work),
    ];

    assert_eq!(
        verdicts,
        [Value::Null, json!("duplicate"), json!("inconclusive")]
    );
    let told = node.told_in_the_journal(&first.block_hash);
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].starts_with("received at 20"), "{told:?}");
    assert!(told[0].contains("Z, told to 1 peer after "), "{told:?}");
    assert!(told[0].contains(" ms, accepted after "), "{told:?}");
    let told_of_the_rival = node.told_in_the_journal(&rival.block_hash);
    assert_eq!(told_of_the_rival.len(), 1, "{told_of_the_rival:?}");
    let too_late = "Z, not told at once (it does not extend the tip), kept beside the chain after ";
    assert!(
        told_of_the_rival[0].contains(too_late),
        "{told_of_the_rival:?}"
    );
}

/// The block of `found` with the payments the node kept, in hexadecimal.
fn whole_block_of(node: &mut PoolNode, found: &Found, work: &Value) -> String {
    let work_id = json!([work["workid"]]);
    let kept = node.daemon.expect("getworktransactions", &work_id);
    format!("{}{}", found.abbreviated_hex, kept.as_str().unwrap())
}

/// A pool that has the payments may give them back: the node checked each when it came.
#[test]
fn passing_a_block_given_whole_whose_payments_all_waited_is_told_at_once() {
    let mut node = PoolNode::start("whole-known");
    let work = node.work();
    let found = found_on(&work, Claim::Everything, HeaderFault::Nothing);
    let whole_hex = whole_block_of(&mut node, &found, &work);

    let verdict = node.daemon.expect("submitblock", &json!([whole_hex]));

    assert_eq!(verdict, Value::Null);
    assert_eq!(node.pushed(WITHIN).unwrap().transaction_count(), 5);
    let told = node.told_in_the_journal(&found.block_hash);
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].contains("Z, told to 1 peer after "), "{told:?}");
}

/// The last payment pays more than the one that waited: a good block, that nobody hears of before its check.
#[test]
fn breaking_a_block_given_whole_with_an_unknown_payment_is_checked_before_it_is_told() {
    let mut node = PoolNode::start("whole-unknown");
    let work = node.work();
    let found = found_on(&work, Claim::Everything, HeaderFault::Nothing);
    let mut block: Block = deserialize_hex(&whole_block_of(&mut node, &found, &work)).unwrap();
    let replaced = block.txdata.last_mut().unwrap();
    replaced.output[0].value -= Amount::from_sat(1);
    let reserved_value = [0; 32];
    let witness_root = block.witness_root().unwrap();
    let commitment = Block::compute_witness_commitment(&witness_root, &reserved_value);
    let mut script = block.txdata[0].output[1].script_pubkey.to_bytes();
    script[6..38].copy_from_slice(commitment.as_ref());
    block.txdata[0].output[1].script_pubkey = ScriptBuf::from_bytes(script);
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while !block.header.target().is_met_by(block.block_hash()) {
        block.header.nonce += 1;
    }

    let verdict = node
        .daemon
        .expect("submitblock", &json!([serialize_hex(&block)]));

    assert_eq!(verdict, Value::Null);
    assert!(node.pushed(WITHIN).is_some());
    let told = node.told_in_the_journal(&block.block_hash().to_string());
    assert_eq!(told.len(), 1, "{told:?}");
    let reason =
        "not told at once (it was given whole and holds a payment that the node never checked)";
    assert!(told[0].contains(reason), "{told:?}");
}
