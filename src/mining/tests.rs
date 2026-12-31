//! The mining service on the node's own chain and coins: templates on every chain, testnet4's
//! 20-minute rule (BIP94), and the `proposal` mode with its reasons.

use bitcoin2050_block_template::coinbase::witness_commitment_script_with;
use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry, UnixTimeSeconds};
use bitcoin2050_primitives::{
    Block, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionInput, TransactionOutput, Txid, Witness, compute_merkle_root,
};
use bitcoin2050_utxo_store::{Coin, OutPoint as SetOutPoint};
use bitcoin2050_validation::check::WITNESS_COMMITMENT_HEADER;
use bitcoin2050_validation::prepared_set::PreparedSet;
use serde_json::Value;

use super::node_chain::NodeTemplateChain;
use super::proposal::ProposalVerdict;
use super::*;
use crate::active_chain::ActiveChain;

/// A clock reading after every genesis block the node knows.
const NOW_SECONDS: i64 = 2_000_000_000;
/// Testnet4's minimum difficulty, as compact bits.
const TESTNET4_MINIMUM_DIFFICULTY_BITS: u32 = 0x1d00_ffff;
/// Bits harder than the minimum, for a testnet4 block mined at the real difficulty.
const TESTNET4_HARDER_BITS: u32 = 0x1c00_ffff;
/// BIP94's window: a block more than twice the 600-second spacing after its parent may carry the
/// minimum difficulty.
const TWENTY_MINUTES_SECONDS: u32 = 1_200;

fn request_at(seconds: i64) -> TemplateRequest {
    TemplateRequest {
        now: UnixTimeSeconds::new(seconds),
        client_rules: vec!["segwit".to_owned()],
    }
}

fn genesis_only(chain: ChainName) -> ActiveChain {
    let mut active = ActiveChain::default();
    active.push(chain.p2p_network().genesis_header());
    active
}

/// The active chain's headers, for the JSON written on the RPC threads.
struct ActiveAncestry<'chain> {
    active: &'chain ActiveChain,
}

impl HeaderAncestry for ActiveAncestry<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let header = self.active.header_at(height.value())?;
        Some(AncestorHeader::from_header(header))
    }
}

fn template_on(
    chain: ChainName,
    active: &ActiveChain,
    set: &PreparedSet,
    now_seconds: i64,
) -> (MiningService, Value) {
    let service = MiningService::new(chain, None);
    let template = template_of(&service, active, set, now_seconds);
    (service, template)
}

fn template_of(
    service: &MiningService,
    active: &ActiveChain,
    set: &PreparedSet,
    now_seconds: i64,
) -> Value {
    let node_chain = NodeTemplateChain::new(service.parameters(), active, set);
    service
        .refresh_template(&node_chain, UnixTimeSeconds::new(now_seconds))
        .unwrap();
    let ancestry = ActiveAncestry { active };
    let json = service
        .template_json(&request_at(now_seconds), &ancestry)
        .unwrap();
    serde_json::from_slice(&json).unwrap()
}

/// A block made for a network that others follow keeps the version of that network, whatever `-blockversion` says.
#[test]
fn neutral_only_a_chain_made_for_tests_takes_the_version_asked_for() {
    const ASKED: i32 = 0x6000_0000;
    let set = PreparedSet::with_capacity(0);
    for chain in ChainName::ALL {
        let active = genesis_only(chain);
        let version_of = |service: MiningService| {
            template_of(&service, &active, &set, NOW_SECONDS)["version"].clone()
        };
        let usual = version_of(MiningService::new(chain, None));
        assert_ne!(usual, ASKED, "{chain}");

        let with_the_option =
            version_of(MiningService::new(chain, None).with_block_version(Some(ASKED)));

        let expected = if chain.is_regtest() {
            Value::from(ASKED)
        } else {
            usual
        };
        assert_eq!(with_the_option, expected, "{chain}");
    }
}

/// The chain made for tests has retired the versions under 4 from its first blocks on: a miner is told so, and is not given a block that
/// nobody would take.
#[test]
fn breaking_a_version_that_the_chain_retired_gives_no_template() {
    let set = PreparedSet::with_capacity(0);
    let active = genesis_only(ChainName::Regtest);
    for (asked, shown) in [(1, "0x00000001"), (3, "0x00000003"), (-1, "0xffffffff")] {
        let service = MiningService::new(ChainName::Regtest, None).with_block_version(Some(asked));
        let node_chain = NodeTemplateChain::new(service.parameters(), &active, &set);

        let refused = service.refresh_template(&node_chain, UnixTimeSeconds::new(NOW_SECONDS));

        let reason = format!(
            "TestBlockValidity failed: bad-version({shown}), rejected nVersion={shown} block"
        );
        assert_eq!(refused.unwrap_err(), MiningError::Template(reason));
    }
}

#[test]
fn passing_every_chain_serves_a_template_on_its_genesis_from_the_node_s_state() {
    for chain in ChainName::ALL {
        let active = genesis_only(chain);
        let set = PreparedSet::with_capacity(0);
        let (service, template) = template_on(chain, &active, &set, NOW_SECONDS);
        assert_eq!(template["height"], 1, "{chain}");
        let genesis_hash = chain.p2p_network().genesis_block_hash();
        assert_eq!(
            template["previousblockhash"],
            genesis_hash.as_hash().to_display_hex(),
            "{chain}"
        );
        assert_eq!(template["transactions"], serde_json::json!([]));
        assert!(service.last_template_counts().is_some());
    }
}

#[test]
fn passing_the_signet_template_names_its_rule_and_challenge() {
    let active = genesis_only(ChainName::Signet);
    let set = PreparedSet::with_capacity(0);
    let (_service, template) = template_on(ChainName::Signet, &active, &set, NOW_SECONDS);
    let rules = template["rules"].as_array().unwrap();
    assert!(rules.contains(&Value::String("!signet".to_owned())));
    let challenge = ChainName::Signet.parameters().signet_challenge().unwrap();
    assert_eq!(
        template["signet_challenge"],
        crate::rpc::json::hex_string(challenge)
    );
}

#[test]
fn breaking_no_template_is_served_before_one_is_built() {
    let service = MiningService::new(ChainName::Regtest, None);
    let active = genesis_only(ChainName::Regtest);
    let ancestry = ActiveAncestry { active: &active };
    assert_eq!(
        service.template_json(&request_at(NOW_SECONDS), &ancestry),
        Err(MiningError::NoTemplate)
    );
}

#[test]
fn neutral_a_second_request_reuses_the_template_and_testnet4_has_no_signet_fields() {
    let active = genesis_only(ChainName::Testnet4);
    let set = PreparedSet::with_capacity(0);
    let (service, template) = template_on(ChainName::Testnet4, &active, &set, NOW_SECONDS);
    let tip = active.tip().unwrap().block_hash;
    assert!(service.is_template_fresh(&tip, UnixTimeSeconds::new(NOW_SECONDS + 60)));
    assert!(template.get("signet_challenge").is_none());
    let rules = template["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
}

#[test]
fn inverse_a_new_tip_drops_the_template() {
    let active = genesis_only(ChainName::Regtest);
    let set = PreparedSet::with_capacity(0);
    let (service, _template) = template_on(ChainName::Regtest, &active, &set, NOW_SECONDS);
    let tip = active.tip().unwrap().block_hash;
    assert!(service.is_template_fresh(&tip, UnixTimeSeconds::new(NOW_SECONDS)));
    service.tip_changed();
    assert!(!service.is_template_fresh(&tip, UnixTimeSeconds::new(NOW_SECONDS)));
    let other_tip = BlockHash::from_hash(Hash256::from_bytes([9; 32]));
    let (rebuilt, _rebuilt_template) = template_on(ChainName::Regtest, &active, &set, NOW_SECONDS);
    assert!(!rebuilt.is_template_fresh(&other_tip, UnixTimeSeconds::new(NOW_SECONDS)));
}

/// Testnet4's genesis block, then one block at a harder target, at `tip_time`.
fn testnet4_with_a_hard_block(tip_time: u32) -> ActiveChain {
    let mut active = genesis_only(ChainName::Testnet4);
    let genesis = ChainName::Testnet4.p2p_network().genesis_header();
    active.push(BlockHeader {
        previous_block_hash: genesis.block_hash(),
        time: tip_time,
        bits: TESTNET4_HARDER_BITS,
        ..genesis
    });
    active
}

#[test]
fn derived_testnet4_s_template_moves_to_the_minimum_difficulty_after_twenty_minutes() {
    let tip_time = u32::try_from(NOW_SECONDS).unwrap();
    let active = testnet4_with_a_hard_block(tip_time);
    let set = PreparedSet::with_capacity(0);
    let built_at = NOW_SECONDS + 600;
    let (service, template) = template_on(ChainName::Testnet4, &active, &set, built_at);
    assert_eq!(template["bits"], format!("{TESTNET4_HARDER_BITS:08x}"));
    assert_eq!(template["curtime"], built_at);
    let ancestry = ActiveAncestry { active: &active };
    let at_the_window = i64::from(tip_time + TWENTY_MINUTES_SECONDS);
    let still_hard = service
        .template_json(&request_at(at_the_window), &ancestry)
        .unwrap();
    let still_hard: Value = serde_json::from_slice(&still_hard).unwrap();
    assert_eq!(still_hard["bits"], format!("{TESTNET4_HARDER_BITS:08x}"));
    let past_the_window = at_the_window + 1;
    let easy = service
        .template_json(&request_at(past_the_window), &ancestry)
        .unwrap();
    let easy: Value = serde_json::from_slice(&easy).unwrap();
    assert_eq!(
        easy["bits"],
        format!("{TESTNET4_MINIMUM_DIFFICULTY_BITS:08x}")
    );
    assert_eq!(easy["curtime"], past_the_window);
    assert_eq!(
        easy["target"],
        "00000000ffff0000000000000000000000000000000000000000000000000000"
    );
}

/// A regtest chain of `block_count` empty blocks after the genesis block, each paying its coinbase
/// to `OP_TRUE`, with those coins in the set.
pub(super) struct RegtestChain {
    pub(super) active: ActiveChain,
    pub(super) set: PreparedSet,
    pub(super) coinbase_txids: Vec<Txid>,
}

pub(super) fn regtest_chain_with_coins(block_count: u32) -> RegtestChain {
    let mut active = genesis_only(ChainName::Regtest);
    let mut coins = Vec::new();
    let mut coinbase_txids = Vec::new();
    let mut parent = ChainName::Regtest.p2p_network().genesis_header();
    for height in 1..=block_count {
        let coinbase = coinbase_paying(height, 5_000_000_000);
        let txid = coinbase.txid();
        let header = BlockHeader {
            previous_block_hash: parent.block_hash(),
            merkle_root: compute_merkle_root(&[txid]).root(),
            time: parent.time.saturating_add(600),
            nonce: height,
            ..parent
        };
        active.push(header);
        coins.push((
            SetOutPoint {
                txid: *txid.as_hash().as_bytes(),
                output_index: 0,
            },
            Coin {
                height,
                is_coinbase: true,
                amount_sats: 5_000_000_000,
                script_pubkey: vec![0x51].into(),
            },
        ));
        coinbase_txids.push(txid);
        parent = header;
    }
    RegtestChain {
        active,
        set: PreparedSet::holding(&coins).unwrap(),
        coinbase_txids,
    }
}

/// A coinbase at `height` paying `value_sats` to `OP_TRUE`, with BIP34's height push.
fn coinbase_paying(height: u32, value_sats: i64) -> Transaction {
    let mut script_sig = bitcoin2050_consensus::height_push(BlockHeight::new(height));
    script_sig.push(0x00);
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(value_sats),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

/// A block on the tip of `chain` holding `coinbase` alone, as a pool assembles one: the header on
/// the tip at regtest's bits, the Merkle root filled in.
fn block_on_tip(chain: &RegtestChain, coinbase: Transaction) -> Block {
    let tip_hash = chain.active.tip().unwrap().block_hash;
    let block_transactions = vec![coinbase];
    let txids: Vec<Txid> = block_transactions.iter().map(Transaction::txid).collect();
    let header = BlockHeader {
        version: 0x2000_0000,
        previous_block_hash: tip_hash,
        merkle_root: compute_merkle_root(&txids).root(),
        time: u32::try_from(NOW_SECONDS).unwrap(),
        bits: 0x207f_ffff,
        nonce: 0,
    };
    Block {
        header,
        transactions: block_transactions,
    }
}

fn verdict_of(chain: &RegtestChain, block: &Block) -> ProposalVerdict {
    let service = MiningService::new(ChainName::Regtest, None);
    let node_chain = NodeTemplateChain::new(service.parameters(), &chain.active, &chain.set);
    service.check_proposal(&node_chain, block, UnixTimeSeconds::new(NOW_SECONDS))
}

fn rejected(reason: &str) -> ProposalVerdict {
    ProposalVerdict::Rejected {
        reason: reason.to_owned(),
    }
}

#[test]
fn passing_a_block_built_on_the_tip_is_a_valid_proposal() {
    let chain = regtest_chain_with_coins(3);
    let block = block_on_tip(&chain, coinbase_paying(4, 5_000_000_000));
    assert_eq!(verdict_of(&chain, &block), ProposalVerdict::Valid);
}

#[test]
fn breaking_proposals_are_refused_with_the_reasons() {
    let chain = regtest_chain_with_coins(3);
    let valid = block_on_tip(&chain, coinbase_paying(4, 5_000_000_000));

    let mut wrong_root = valid.clone();
    wrong_root.header.merkle_root = MerkleRoot::default();
    assert_eq!(verdict_of(&chain, &wrong_root), rejected("bad-txnmrklroot"));

    let mut elsewhere = valid.clone();
    elsewhere.header.previous_block_hash = BlockHash::from_hash(Hash256::from_bytes([3; 32]));
    assert_eq!(
        verdict_of(&chain, &elsewhere),
        rejected("inconclusive-not-best-prevblk")
    );

    let greedy = block_on_tip(&chain, coinbase_paying(4, 5_000_000_001));
    assert_eq!(verdict_of(&chain, &greedy), rejected("bad-cb-amount"));

    let mut wrong_bits = valid.clone();
    wrong_bits.header.bits = 0x1d00_ffff;
    assert_eq!(verdict_of(&chain, &wrong_bits), rejected("bad-diffbits"));

    let wrong_height = block_on_tip(&chain, coinbase_paying(5, 5_000_000_000));
    assert_eq!(verdict_of(&chain, &wrong_height), rejected("bad-cb-height"));
}

#[test]
fn breaking_a_block_without_a_coinbase_first_or_without_transactions_is_refused() {
    let chain = regtest_chain_with_coins(3);
    let spend = spending(chain.coinbase_txids[0], 4_999_000_000);
    let mut no_coinbase = block_on_tip(&chain, spend);
    let txids: Vec<Txid> = no_coinbase
        .transactions
        .iter()
        .map(Transaction::txid)
        .collect();
    no_coinbase.header.merkle_root = compute_merkle_root(&txids).root();
    assert_eq!(verdict_of(&chain, &no_coinbase), rejected("bad-cb-missing"));

    let mut empty = no_coinbase.clone();
    empty.transactions.clear();
    empty.header.merkle_root = MerkleRoot::default();
    assert_eq!(verdict_of(&chain, &empty), rejected("bad-blk-length"));
}

/// A transaction spending output 0 of `txid` to `OP_TRUE`.
pub(super) fn spending(txid: Txid, value_sats: i64) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid,
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(value_sats),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

#[test]
fn inverse_a_spend_of_a_mature_coin_passes_and_of_an_immature_one_is_refused() {
    let chain = regtest_chain_with_coins(101);
    let mature = spending(chain.coinbase_txids[0], 4_999_000_000);
    let mature_block = block_with(&chain, mature, 1_000_000);
    assert_eq!(verdict_of(&chain, &mature_block), ProposalVerdict::Valid);
    let immature = spending(chain.coinbase_txids[100], 4_999_000_000);
    let immature_block = block_with(&chain, immature, 1_000_000);
    assert_eq!(
        verdict_of(&chain, &immature_block),
        rejected("bad-txns-premature-spend-of-coinbase")
    );
    let unknown = spending(Txid::from_hash(Hash256::from_bytes([5; 32])), 1);
    let unknown_block = block_with(&chain, unknown, 0);
    assert_eq!(
        verdict_of(&chain, &unknown_block),
        rejected("bad-txns-inputs-missingorspent")
    );
}

/// A block on the tip with a coinbase claiming the subsidy plus `fee_sats`, and `transaction`.
pub(super) fn block_with(chain: &RegtestChain, transaction: Transaction, fee_sats: i64) -> Block {
    let height = chain.active.tip_height() + 1;
    let subsidy = i64::try_from(bitcoin2050_consensus::block_subsidy_sats(
        BlockHeight::new(height),
        ChainName::Regtest.parameters().consensus(),
    ))
    .unwrap();
    let mut block = block_on_tip(
        chain,
        coinbase_paying(height, subsidy.saturating_add(fee_sats)),
    );
    block.transactions.push(transaction);
    let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
    block.header.merkle_root = compute_merkle_root(&txids).root();
    block
}

#[test]
fn neutral_a_commitment_with_any_reserved_value_is_checked_with_that_value() {
    let chain = regtest_chain_with_coins(3);
    let mut coinbase = coinbase_paying(4, 5_000_000_000);
    let reserved_value = [7_u8; 32];
    coinbase.outputs.push(TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: witness_commitment_script_with(&[], &reserved_value).into(),
    });
    coinbase.inputs[0].witness = Witness::from_items(vec![reserved_value.to_vec()]);
    let committed = block_on_tip(&chain, coinbase.clone());
    assert_eq!(verdict_of(&chain, &committed), ProposalVerdict::Valid);
    coinbase.inputs[0].witness = Witness::from_items(vec![vec![0; 32]]);
    let other_value = block_on_tip(&chain, coinbase);
    assert_eq!(
        verdict_of(&chain, &other_value),
        rejected("bad-witness-merkle-match")
    );
}

#[test]
fn derived_a_witness_without_a_commitment_is_unexpected() {
    let chain = regtest_chain_with_coins(3);
    let mut coinbase = coinbase_paying(4, 5_000_000_000);
    coinbase.inputs[0].witness = Witness::from_items(vec![vec![0; 32]]);
    let block = block_on_tip(&chain, coinbase);
    assert!(
        !block.transactions[0]
            .outputs
            .iter()
            .any(|output| output.script_pubkey.starts_with(&WITNESS_COMMITMENT_HEADER))
    );
    assert_eq!(verdict_of(&chain, &block), rejected("unexpected-witness"));
}

/// The verdict on `block` with the detail, as the IPC interface's `checkBlock` asks it (no
/// proof of work, the Merkle root checked).
fn detailed_verdict_of(chain: &RegtestChain, block: &Block) -> BlockCheckVerdict {
    let service = MiningService::new(ChainName::Regtest, None);
    let node_chain = NodeTemplateChain::new(service.parameters(), &chain.active, &chain.set);
    service.check_block_with(
        &node_chain,
        block,
        UnixTimeSeconds::new(NOW_SECONDS),
        BlockChecks::PROPOSAL,
    )
}

fn refused_with(reason: &str, debug: &str) -> BlockCheckVerdict {
    BlockCheckVerdict {
        verdict: rejected(reason),
        debug: debug.to_owned(),
    }
}

/// A block on the tip whose coinbase claims the subsidy and carries `extra_outputs`, then
/// `transactions`.
fn block_with_all(
    chain: &RegtestChain,
    extra_outputs: Vec<TransactionOutput>,
    transactions: Vec<Transaction>,
) -> Block {
    let height = chain.active.tip_height() + 1;
    let mut coinbase = coinbase_paying(height, 5_000_000_000);
    coinbase.outputs.extend(extra_outputs);
    let mut block = block_on_tip(chain, coinbase);
    block.transactions.extend(transactions);
    let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
    block.header.merkle_root = compute_merkle_root(&txids).root();
    block
}

/// An output of no value whose script is `count` times `OP_CHECKSIG`: `count` legacy signature
/// operations.
fn checksig_output(count: usize) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: vec![OP_CHECKSIG; count].into(),
    }
}

const OP_CHECKSIG: u8 = 0xac;
/// The most legacy signature operations a block may have.
const LEGACY_SIGOP_LIMIT: usize = 20_000;

#[test]
fn passing_a_valid_block_s_check_has_no_detail() {
    let chain = regtest_chain_with_coins(3);
    let block = block_on_tip(&chain, coinbase_paying(4, 5_000_000_000));
    assert_eq!(
        detailed_verdict_of(&chain, &block),
        BlockCheckVerdict {
            verdict: ProposalVerdict::Valid,
            debug: String::new(),
        }
    );
}

#[test]
fn breaking_a_greedy_coinbase_names_both_amounts_in_satoshis() {
    let chain = regtest_chain_with_coins(3);
    let greedy = block_on_tip(&chain, coinbase_paying(4, 5_000_000_001));
    assert_eq!(
        detailed_verdict_of(&chain, &greedy),
        refused_with(
            "bad-cb-amount",
            "coinbase pays too much (actual=5000000001 vs limit=5000000000)"
        )
    );
}

#[test]
fn breaking_outputs_above_the_inputs_name_the_amounts_and_the_transaction() {
    let chain = regtest_chain_with_coins(101);
    let overspend = spending(chain.coinbase_txids[0], 5_000_000_001);
    let txid = overspend.txid();
    let block = block_with(&chain, overspend, 0);
    assert_eq!(
        detailed_verdict_of(&chain, &block),
        refused_with(
            "bad-txns-in-belowout",
            &format!("value in (50.00) < value out (50.00000001) in transaction {txid}")
        )
    );
}

#[test]
fn breaking_a_premature_coinbase_spend_names_its_depth_and_an_unknown_coin_its_transaction() {
    let chain = regtest_chain_with_coins(101);
    let immature = spending(chain.coinbase_txids[100], 4_999_000_000);
    let immature_txid = immature.txid();
    let immature_block = block_with(&chain, immature, 1_000_000);
    assert_eq!(
        detailed_verdict_of(&chain, &immature_block),
        refused_with(
            "bad-txns-premature-spend-of-coinbase",
            &format!("tried to spend coinbase at depth 1 in transaction {immature_txid}")
        )
    );
    let unknown = spending(Txid::from_hash(Hash256::from_bytes([5; 32])), 1);
    let unknown_txid = unknown.txid();
    let unknown_block = block_with(&chain, unknown, 0);
    assert_eq!(
        detailed_verdict_of(&chain, &unknown_block),
        refused_with(
            "bad-txns-inputs-missingorspent",
            &format!("CheckTxInputs: inputs missing/spent in transaction {unknown_txid}")
        )
    );
}

#[test]
fn breaking_a_transaction_check_names_the_transaction_then_the_empty_detail() {
    let chain = regtest_chain_with_coins(101);
    let mut no_output = spending(chain.coinbase_txids[0], 1);
    no_output.outputs.clear();
    let txid = no_output.txid();
    let block = block_with(&chain, no_output, 0);
    assert_eq!(
        detailed_verdict_of(&chain, &block),
        refused_with(
            "bad-txns-vout-empty",
            &format!("Transaction check failed (tx hash {txid}) ")
        )
    );
}

#[test]
fn breaking_a_failing_script_names_the_error_and_the_input() {
    let chain = regtest_chain_with_coins(101);
    let mut returning = spending(chain.coinbase_txids[0], 4_999_000_000);
    // `OP_RETURN` in the unlocking script: valid in a block, it ends the script in error.
    returning.inputs[0].script_sig = vec![0x6a];
    let identifiers = returning.identifiers();
    let block = block_with(&chain, returning, 1_000_000);
    assert_eq!(
        detailed_verdict_of(&chain, &block),
        refused_with(
            "block-script-verify-flag-failed (OP_RETURN was encountered)",
            &format!(
                "input 0 of {} (wtxid {}), spending {}:0",
                identifiers.txid, identifiers.wtxid, chain.coinbase_txids[0]
            )
        )
    );
}

#[test]
fn neutral_a_block_off_the_tip_has_the_reason_and_no_detail() {
    let chain = regtest_chain_with_coins(3);
    let mut elsewhere = block_on_tip(&chain, coinbase_paying(4, 5_000_000_000));
    elsewhere.header.previous_block_hash = BlockHash::from_hash(Hash256::from_bytes([3; 32]));
    assert_eq!(
        detailed_verdict_of(&chain, &elsewhere),
        refused_with("inconclusive-not-best-prevblk", "")
    );
}

#[test]
fn inverse_a_spend_of_the_block_s_own_coinbase_is_at_depth_zero() {
    let chain = regtest_chain_with_coins(101);
    let coinbase = coinbase_paying(102, 5_000_000_000);
    let own_coinbase = spending(coinbase.txid(), 4_999_000_000);
    let own_txid = own_coinbase.txid();
    let mut block = block_on_tip(&chain, coinbase);
    block.transactions.push(own_coinbase);
    let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
    block.header.merkle_root = compute_merkle_root(&txids).root();
    assert_eq!(
        detailed_verdict_of(&chain, &block),
        refused_with(
            "bad-txns-premature-spend-of-coinbase",
            &format!("tried to spend coinbase at depth 0 in transaction {own_txid}")
        )
    );
}

#[test]
fn derived_a_relative_lock_and_a_lock_time_give_the_two_non_final_texts() {
    let chain = regtest_chain_with_coins(101);
    let mut relative = spending(chain.coinbase_txids[0], 4_999_000_000);
    // BIP68: 200 blocks after the coin's block, height 1, is past the block's 102.
    relative.inputs[0].sequence = 200;
    let relative_txid = relative.txid();
    let relative_block = block_with(&chain, relative, 1_000_000);
    assert_eq!(
        detailed_verdict_of(&chain, &relative_block),
        refused_with(
            "bad-txns-nonfinal",
            &format!("contains a non-BIP68-final transaction {relative_txid}")
        )
    );
    let mut locked = spending(chain.coinbase_txids[0], 4_999_000_000);
    locked.lock_time = 500;
    locked.inputs[0].sequence = 0;
    let locked_block = block_with(&chain, locked, 1_000_000);
    assert_eq!(
        detailed_verdict_of(&chain, &locked_block),
        refused_with("bad-txns-nonfinal", "non-final transaction")
    );
}

#[test]
fn derived_the_two_sigop_counts_give_the_two_texts() {
    let chain = regtest_chain_with_coins(101);
    let over_legacy = block_with_all(
        &chain,
        vec![checksig_output(LEGACY_SIGOP_LIMIT + 1)],
        vec![],
    );
    assert_eq!(
        detailed_verdict_of(&chain, &over_legacy),
        refused_with("bad-blk-sigops", "out-of-bounds SigOpCount")
    );
    // At the legacy limit the block passes; one P2SH operation then crosses the full count's limit.
    let redeem_script = vec![OP_CHECKSIG];
    let mut pay_to_script_hash = spending(chain.coinbase_txids[0], 4_999_000_000);
    pay_to_script_hash.outputs[0].script_pubkey = p2sh_of_checksig().into();
    let mut redeeming = spending(pay_to_script_hash.txid(), 4_998_000_000);
    redeeming.inputs[0].script_sig = [vec![1], redeem_script].concat();
    let over_full_count = block_with_all(
        &chain,
        vec![checksig_output(LEGACY_SIGOP_LIMIT)],
        vec![pay_to_script_hash, redeeming],
    );
    assert_eq!(
        detailed_verdict_of(&chain, &over_full_count),
        refused_with("bad-blk-sigops", "too many sigops")
    );
}

/// `OP_HASH160 <HASH160(OP_CHECKSIG)> OP_EQUAL` (BIP16); the hash computed with `openssl dgst
/// -sha256 -binary | openssl dgst -rmd160` on the byte `0xac`.
fn p2sh_of_checksig() -> Vec<u8> {
    const SCRIPT_HASH: [u8; 20] = [
        0x17, 0xbe, 0x79, 0xcf, 0x51, 0xaa, 0x88, 0xfe, 0xeb, 0xb0, 0xa2, 0x5e, 0x9d, 0x6a, 0x15,
        0x3e, 0xad, 0x58, 0x5e, 0x59,
    ];
    const OP_HASH160: u8 = 0xa9;
    const OP_EQUAL: u8 = 0x87;
    const PUSH_20_BYTES: u8 = 20;
    [
        vec![OP_HASH160, PUSH_20_BYTES],
        SCRIPT_HASH.to_vec(),
        vec![OP_EQUAL],
    ]
    .concat()
}

/// The node reads its script threads' verdict after the loop and the coinbase's reward.
#[test]
fn derived_a_failing_script_gives_way_to_a_greedy_coinbase() {
    let chain = regtest_chain_with_coins(101);
    let mut returning = spending(chain.coinbase_txids[0], 4_999_000_000);
    returning.inputs[0].script_sig = vec![0x6a];
    let block = block_with(&chain, returning, 1_000_001);
    assert_eq!(
        detailed_verdict_of(&chain, &block),
        refused_with(
            "bad-cb-amount",
            "coinbase pays too much (actual=5001000001 vs limit=5001000000)"
        )
    );
}

/// A way to ask for work, and its name.
type WayToAsk<'way> = (&'way str, &'way dyn Fn(&MiningService));

/// The work on the next block is made ahead only once somebody mines here: whichever way it asks.
#[test]
fn derived_every_way_to_ask_for_work_tells_that_somebody_mines() {
    let chain = ChainName::Regtest;
    let active = genesis_only(chain);
    let coins = PreparedSet::with_capacity(0);
    let ancestry = ActiveAncestry { active: &active };
    let request = request_at(NOW_SECONDS);
    let ask_for_the_transactions = |service: &MiningService| {
        service.template_json(&request, &ancestry).unwrap();
    };
    let ask_for_their_branch = |service: &MiningService| {
        service.work_json(&request, &ancestry).unwrap();
    };
    let ask_on_the_direct_link = |service: &MiningService| {
        let node_chain = NodeTemplateChain::new(service.parameters(), &active, &coins);
        let options = AssemblerOptions::DEFAULT;
        service
            .build_ipc_template(&node_chain, request.now, options)
            .unwrap();
    };
    let ways: [WayToAsk<'_>; 3] = [
        ("the transactions", &ask_for_the_transactions),
        ("their branch", &ask_for_their_branch),
        ("the direct link", &ask_on_the_direct_link),
    ];

    for (name, ask) in ways {
        let service = MiningService::at_genesis(chain, None).unwrap();
        assert!(!service.is_in_use(), "{name}: nobody asked yet");

        ask(&service);

        assert!(service.is_in_use(), "{name}");
    }
}
