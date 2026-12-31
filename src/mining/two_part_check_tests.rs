//! A proposed block judged in two parts: the follower says what the chain says of it, and whoever asked runs its scripts. The
//! verdict is that of one judgement, and the follower runs no script.

use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_primitives::{Block, MerkleRoot, Transaction};

use super::node_chain::NodeTemplateChain;
use super::proposal::{BlockCheckVerdict, BlockChecks, ChainCheck, ProposalVerdict};
use super::tests::{RegtestChain, block_with, regtest_chain_with_coins, spending};
use super::{MiningService, NonZeroUsize};
use crate::chain::ChainName;
use crate::mempool::Mempool;
use crate::mempool::options::MempoolOptions;
use crate::mempool::service::SharedMempool;

const NOW: UnixTimeSeconds = UnixTimeSeconds::new(2_000_000_000);
const OP_RETURN: u8 = 0x6a;
const PAID_SATS: i64 = 4_999_000_000;
const FEE_SATS: i64 = 1_000_000;

fn service() -> MiningService {
    let mempool = SharedMempool::new(Mempool::new(MempoolOptions::default()));
    MiningService::new(ChainName::Regtest, Some(mempool))
        .sharing_scripts(NonZeroUsize::new(8).unwrap())
}

fn chain_with_a_mature_coin() -> RegtestChain {
    regtest_chain_with_coins(101)
}

fn payment(chain: &RegtestChain) -> Transaction {
    spending(chain.coinbase_txids[0], PAID_SATS)
}

/// The same payment, whose script ends the evaluation as failed.
fn payment_that_fails(chain: &RegtestChain) -> Transaction {
    let mut failing = payment(chain);
    failing.inputs[0].script_sig = vec![OP_RETURN];
    failing
}

fn first_part(service: &MiningService, chain: &RegtestChain, block: &Block) -> ChainCheck {
    let node_chain = NodeTemplateChain::new(service.parameters(), &chain.active, &chain.set);
    service.check_on_the_chain(&node_chain, block.clone(), NOW, BlockChecks::PROPOSAL)
}

fn verdict_in_one_part(chain: &RegtestChain, block: &Block) -> BlockCheckVerdict {
    let service = service();
    let node_chain = NodeTemplateChain::new(service.parameters(), &chain.active, &chain.set);
    service.check_block_with(&node_chain, block, NOW, BlockChecks::PROPOSAL)
}

#[test]
fn passing_a_block_whose_scripts_pass_is_valid_once_they_ran() {
    let chain = chain_with_a_mature_coin();
    let block = block_with(&chain, payment(&chain), FEE_SATS);
    let service = service();

    let judged = service.judge_the_rest(first_part(&service, &chain, &block));

    assert_eq!(judged.verdict, ProposalVerdict::Valid);
    assert_eq!(judged, verdict_in_one_part(&chain, &block));
}

#[test]
fn breaking_a_script_that_fails_is_refused_in_the_same_words() {
    let chain = chain_with_a_mature_coin();
    let block = block_with(&chain, payment_that_fails(&chain), FEE_SATS);
    let service = service();

    let judged = service.judge_the_rest(first_part(&service, &chain, &block));

    let expected = "block-script-verify-flag-failed (OP_RETURN was encountered)".to_owned();
    assert_eq!(
        judged.verdict,
        ProposalVerdict::Rejected { reason: expected }
    );
    assert_eq!(judged, verdict_in_one_part(&chain, &block));
}

/// Another rule is broken: the follower has said it all.
#[test]
fn neutral_a_block_that_another_rule_refuses_has_its_verdict_from_the_chain() {
    let chain = chain_with_a_mature_coin();
    let mut block = block_with(&chain, payment(&chain), FEE_SATS);
    block.header.merkle_root = MerkleRoot::default();

    let ChainCheck::Judged(judged) = first_part(&service(), &chain, &block) else {
        unreachable!("the scripts are left though the Merkle root is wrong");
    };

    assert_eq!(judged, verdict_in_one_part(&chain, &block));
}

/// The follower runs no script, not even one that fails: it gives them back with the block.
#[test]
fn inverse_the_chain_gives_the_scripts_back_without_running_them() {
    let chain = chain_with_a_mature_coin();
    let block = block_with(&chain, payment_that_fails(&chain), FEE_SATS);

    let ChainCheck::ScriptsLeft {
        block: given_back,
        scripts,
    } = first_part(&service(), &chain, &block)
    else {
        unreachable!("the chain has judged a script");
    };

    assert_eq!(given_back, block);
    assert_eq!(scripts.wtxids_in(&block).len(), 1);
}

/// Scripts that passed are known the next time, when the block is submitted for good; those of a refused block are not.
#[test]
fn derived_only_scripts_that_passed_are_known_the_next_time() {
    let chain = chain_with_a_mature_coin();
    let service = service();
    for (transaction, is_known_after) in
        [(payment_that_fails(&chain), false), (payment(&chain), true)]
    {
        let block = block_with(&chain, transaction, FEE_SATS);
        let judged = service.judge_the_rest(first_part(&service, &chain, &block));
        assert_eq!(judged.verdict == ProposalVerdict::Valid, is_known_after);

        let again = first_part(&service, &chain, &block);

        assert_eq!(matches!(again, ChainCheck::Judged(_)), is_known_after);
    }
}
