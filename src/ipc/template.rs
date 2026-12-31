//! `BlockTemplate`: one template built by the follower with the client's options, its accessors,
//! `submitSolution` and `waitNext`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bitcoin2050_block_template::{AssemblerOptions, BlockTemplate};
use bitcoin2050_consensus::MinimumDifficultyBlocks;
use bitcoin2050_ipc::rpc::ExceptionInfo;
use bitcoin2050_ipc::rpc::server::{
    Cancellation, Capability, IncomingCall, METHOD_NOT_IMPLEMENTED,
};
use bitcoin2050_ipc::schema::mining::{
    BLOCK_TEMPLATE, DESTROY, GET_BLOCK, GET_BLOCK_HEADER, GET_COINBASE_MERKLE_PATH,
    GET_COINBASE_TX, GET_TX_FEES, GET_TX_SIGOPS, INTERRUPT_WAIT, MAX_MONEY_SATS, SUBMIT_SOLUTION,
    SUBMIT_SOLUTION_OLD_7, SUBMIT_SOLUTION_OLD_7_ERROR, WAIT_NEXT, block_wait_options, coinbase_tx,
    submit_solution_params, wait_next_params,
};
use bitcoin2050_ipc::schema::{InterfaceId, Method, pointer_result};
use bitcoin2050_primitives::{
    BlockHash, BlockHeader, ByteReader, Hash256, MerkleRoot, Transaction, TransactionEncoding,
    Txid, compute_merkle_root, write_compact_size,
};

use super::IpcServices;
use super::init::{read, return_capability, written};
use super::mining::{cxx_exception, end_of_data, now, request_failure, return_verdict, submit};
use super::verdicts::{Verdict, of_submission};
use super::waits::{
    WaitInterrupt, WaitOutcome, deadline_after_milliseconds, wait_for_tip, watch_cancellation,
};
use crate::clock::Instant;
use crate::services::requests::{LocalRequest, RequestFailure};

/// The tick of `waitNext`'s loop: fees are compared at most once a second.
const WAIT_NEXT_TICK: Duration = Duration::from_secs(1);
/// On a chain with minimum-difficulty blocks, a tip older than this gets a new template.
const MINIMUM_DIFFICULTY_DELAY_SECONDS: i64 = 20 * 60;
/// The heights whose BIP34 push is a single opcode, after which the coinbase carries an extra
/// `OP_0` that `script_sig_prefix` leaves out.
const LAST_SINGLE_OPCODE_HEIGHT: u32 = 16;
/// The start of a witness commitment's script (BIP141): `OP_RETURN`, a push of 36 bytes, then the
/// commitment header `aa21a9ed`.
const WITNESS_COMMITMENT_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
/// The shortest witness commitment script: the prefix, then 32 bytes.
const WITNESS_COMMITMENT_MINIMUM_BYTES: usize = 38;

/// What a template is built from: the node, and the client's options, kept for the templates
/// `waitNext` builds after it.
#[derive(Debug, Clone)]
pub(super) struct TemplateOrigin {
    /// The node.
    pub(super) services: Arc<IpcServices>,
    /// The options, checked.
    pub(super) options: AssemblerOptions,
}

/// The block of a template as `submitSolution` leaves it
#[derive(Debug, Clone)]
struct TemplateBlock {
    header: BlockHeader,
    coinbase: Transaction,
}

/// A method of `BlockTemplate` served by [`BlockTemplateServer`].
type TemplateHandler = fn(&BlockTemplateServer, &mut IncomingCall<'_>) -> Result<(), ExceptionInfo>;

/// A template served to a client.
pub(super) struct BlockTemplateServer {
    origin: TemplateOrigin,
    template: BlockTemplate,
    block: Mutex<TemplateBlock>,
    /// `interruptWait` ends `waitNext`.
    interrupt_wait: WaitInterrupt,
}

impl BlockTemplateServer {
    /// A new template from `origin` on the tip after `tip`; `None` when the call is canceled before
    /// the follower takes it.
    ///
    /// # Errors
    ///
    /// The error when the template cannot be built.
    pub(super) fn build(
        origin: TemplateOrigin,
        tip: &BlockHash,
        cancellation: &Cancellation,
    ) -> Result<Option<BlockTemplateServer>, ExceptionInfo> {
        let no_interrupt = WaitInterrupt::default();
        loop {
            let options = origin.options;
            let built =
                origin
                    .services
                    .requests
                    .ask_at_once(|reply| LocalRequest::IpcBlockTemplate {
                        now: now(),
                        options,
                        reply,
                    });
            match built {
                Ok(Ok(template)) => return Ok(Some(BlockTemplateServer::new(origin, template))),
                Ok(Err(error)) => return Err(cxx_exception(&error.to_string())),
                // The chain is published before the follower takes requests: wait for it.
                Err(RequestFailure::WarmingUp) => {
                    let deadline = Instant::now().checked_add(WAIT_NEXT_TICK);
                    let chain = &origin.services.chain;
                    if wait_for_tip(chain, Some(tip), deadline, &no_interrupt, cancellation)
                        == WaitOutcome::Interrupted
                    {
                        return Ok(None);
                    }
                }
                Err(failure) => return Err(request_failure(failure)),
            }
        }
    }

    fn new(origin: TemplateOrigin, template: BlockTemplate) -> BlockTemplateServer {
        let block = TemplateBlock {
            header: template.header,
            coinbase: template.coinbase.clone(),
        };
        BlockTemplateServer {
            origin,
            template,
            block: Mutex::new(block),
            interrupt_wait: WaitInterrupt::default(),
        }
    }

    fn lock_block(&self) -> MutexGuard<'_, TemplateBlock> {
        // The block is replaced in whole steps; a panicked writer leaves a whole block.
        self.block.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The block's bytes with witnesses: the header, the count, the coinbase, then each transaction
    /// as the mempool holds it.
    fn block_bytes(&self, block: &TemplateBlock) -> Vec<u8> {
        let mut bytes = block.header.encode();
        let count = u64::try_from(self.template.transactions.len() + 1).unwrap_or(u64::MAX);
        write_compact_size(&mut bytes, count);
        block
            .coinbase
            .encode_into(&mut bytes, TransactionEncoding::WithWitness);
        for entry in &self.template.transactions {
            bytes.extend_from_slice(&entry.raw_bytes);
        }
        bytes
    }

    /// The txids of the template's block, its coinbase `coinbase` first.
    fn txids(&self, coinbase: &Transaction) -> Vec<Txid> {
        let mut txids = Vec::with_capacity(self.template.transactions.len() + 1);
        txids.push(coinbase.txid());
        for entry in &self.template.transactions {
            txids.push(entry.identifiers.txid);
        }
        txids
    }
}

impl Capability for BlockTemplateServer {
    fn interface(&self) -> InterfaceId {
        BLOCK_TEMPLATE
    }

    fn call(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let method = call.method();
        if method == INTERRUPT_WAIT {
            self.interrupt_wait.raise(&self.origin.services.chain);
            return Ok(());
        }
        if method == DESTROY {
            return Ok(());
        }
        if method == SUBMIT_SOLUTION_OLD_7 {
            return Err(cxx_exception(SUBMIT_SOLUTION_OLD_7_ERROR));
        }
        let handlers: [(Method, TemplateHandler); 8] = [
            (GET_BLOCK_HEADER, BlockTemplateServer::get_block_header),
            (GET_BLOCK, BlockTemplateServer::get_block),
            (GET_TX_FEES, BlockTemplateServer::get_tx_fees),
            (GET_TX_SIGOPS, BlockTemplateServer::get_tx_sigops),
            (GET_COINBASE_TX, BlockTemplateServer::get_coinbase_tx),
            (
                GET_COINBASE_MERKLE_PATH,
                BlockTemplateServer::get_coinbase_merkle_path,
            ),
            (SUBMIT_SOLUTION, BlockTemplateServer::submit_solution),
            (WAIT_NEXT, BlockTemplateServer::wait_next),
        ];
        for (handled, handler) in handlers {
            if handled == method {
                return handler(self, call);
            }
        }
        Err(ExceptionInfo::unimplemented(METHOD_NOT_IMPLEMENTED))
    }
}

/// Writes `bytes` as the call's `result @0:Data`.
fn return_data(call: &mut IncomingCall<'_>, bytes: &[u8]) -> Result<(), ExceptionInfo> {
    let results = call.results();
    let root = results.init_root(pointer_result::SIZE).map_err(written)?;
    results
        .set_data(root, pointer_result::RESULT, bytes)
        .map_err(written)
}

/// Writes `values` as the call's `result @0:List(Int64)`.
fn return_eight_byte_list(
    call: &mut IncomingCall<'_>,
    values: &[i64],
) -> Result<(), ExceptionInfo> {
    let results = call.results();
    let root = results.init_root(pointer_result::SIZE).map_err(written)?;
    results
        .set_eight_byte_list(root, pointer_result::RESULT, values)
        .map_err(written)
}

/// An output serialized: the value, little-endian, then the script with its length.
fn serialized_output(value_sats: i64, script: &[u8]) -> Vec<u8> {
    let mut bytes = value_sats.to_le_bytes().to_vec();
    write_compact_size(&mut bytes, u64::try_from(script.len()).unwrap_or(u64::MAX));
    bytes.extend_from_slice(script);
    bytes
}

/// The witness commitment output of `coinbase`, the last one, serialized.
fn required_outputs(coinbase: &Transaction) -> Vec<Vec<u8>> {
    let commitment = coinbase.outputs.iter().rev().find(|output| {
        output.script_pubkey.len() >= WITNESS_COMMITMENT_MINIMUM_BYTES
            && output.script_pubkey.starts_with(&WITNESS_COMMITMENT_PREFIX)
    });
    commitment.map_or_else(Vec::new, |output| {
        vec![serialized_output(output.value.0, &output.script_pubkey)]
    })
}

/// The coinbase path to the Merkle root, deepest first: at each level the coinbase's sibling, the
/// node itself when the level ends on it.
fn coinbase_merkle_path(txids: &[Txid]) -> Vec<Vec<u8>> {
    let mut level: Vec<Hash256> = txids.iter().map(|txid| *txid.as_hash()).collect();
    let mut path = Vec::new();
    while level.len() > 1 {
        if let Some(sibling) = level.get(1) {
            path.push(sibling.as_bytes().to_vec());
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair
                .first()
                .copied()
                .unwrap_or_else(|| Hash256::from_bytes([0; 32]));
            let right = pair.get(1).copied().unwrap_or(left);
            let mut preimage = Vec::with_capacity(64);
            preimage.extend_from_slice(left.as_bytes());
            preimage.extend_from_slice(right.as_bytes());
            next.push(Hash256::double_sha256(&preimage));
        }
        level = next;
    }
    path
}

impl BlockTemplateServer {
    fn get_block_header(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let header = self.lock_block().header.encode();
        return_data(call, &header)
    }

    fn get_block(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let block = self.lock_block().clone();
        let bytes = self.block_bytes(&block);
        return_data(call, &bytes)
    }

    fn get_tx_fees(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let fees: Vec<i64> = self
            .template
            .transactions
            .iter()
            .map(|entry| i64::try_from(entry.fee.value()).unwrap_or(i64::MAX))
            .collect();
        return_eight_byte_list(call, &fees)
    }

    fn get_tx_sigops(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let sigops: Vec<i64> = self
            .template
            .transactions
            .iter()
            .map(|entry| i64::try_from(entry.sigop_cost.value()).unwrap_or(i64::MAX))
            .collect();
        return_eight_byte_list(call, &sigops)
    }

    /// `getCoinbaseTx`: the fields the node keeps when it builds the coinbase, from the template as
    /// built.
    fn get_coinbase_tx(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let coinbase = &self.template.coinbase;
        let Some(input) = coinbase.inputs.first() else {
            return Err(ExceptionInfo::failed(
                "the template's coinbase has no input",
            ));
        };
        let mut prefix = input.script_sig.as_slice();
        if self.template.height.value() <= LAST_SINGLE_OPCODE_HEIGHT {
            prefix = prefix.split_last().map_or(prefix, |(_, head)| head);
        }
        let reward = i64::try_from(self.template.coinbase_value.value()).unwrap_or(i64::MAX);
        let version = u32::from_ne_bytes(coinbase.version.to_ne_bytes());
        let witness = input.witness.items().next().map(<[u8]>::to_vec);
        let outputs = required_outputs(coinbase);
        let results = call.results();
        let root = results.init_root(pointer_result::SIZE).map_err(written)?;
        let fields = results
            .init_struct(root, pointer_result::RESULT, coinbase_tx::SIZE)
            .map_err(written)?;
        results
            .set(fields, coinbase_tx::VERSION, version)
            .map_err(written)?;
        results
            .set(fields, coinbase_tx::SEQUENCE, input.sequence)
            .map_err(written)?;
        results
            .set_data(fields, coinbase_tx::SCRIPT_SIG_PREFIX, prefix)
            .map_err(written)?;
        if let Some(witness) = witness {
            results
                .set_data(fields, coinbase_tx::WITNESS, &witness)
                .map_err(written)?;
        }
        results
            .set(fields, coinbase_tx::BLOCK_REWARD_REMAINING_SATS, reward)
            .map_err(written)?;
        results
            .set_data_list(fields, coinbase_tx::REQUIRED_OUTPUTS, &outputs)
            .map_err(written)?;
        results
            .set(fields, coinbase_tx::LOCK_TIME, coinbase.lock_time)
            .map_err(written)
    }

    fn get_coinbase_merkle_path(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let txids = self.txids(&self.template.coinbase);
        let path = coinbase_merkle_path(&txids);
        let results = call.results();
        let root = results.init_root(pointer_result::SIZE).map_err(written)?;
        results
            .set_data_list(root, pointer_result::RESULT, &path)
            .map_err(written)
    }

    /// `submitSolution`: the coinbase, version, time and nonce put into the template's block, its
    /// Merkle root computed, then the block submitted; an empty coinbase is refused without a
    /// reason.
    fn submit_solution(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let params = call.params();
        let coinbase_bytes = params
            .pointer(submit_solution_params::COINBASE)
            .data_or_empty()
            .map_err(read)?;
        if coinbase_bytes.is_empty() {
            let refused = Verdict {
                result: false,
                reason: String::new(),
                debug: String::new(),
            };
            return return_verdict(call, &refused);
        }
        let coinbase = Transaction::decode(&mut ByteReader::new(coinbase_bytes))
            .map_err(|_cut_short| end_of_data())?;
        let block = {
            let mut block = self.lock_block();
            block.header.version =
                i32::from_ne_bytes(params.get(submit_solution_params::VERSION).to_ne_bytes());
            block.header.time = params.get(submit_solution_params::TIMESTAMP);
            block.header.nonce = params.get(submit_solution_params::NONCE);
            let txids = self.txids(&coinbase);
            block.header.merkle_root =
                MerkleRoot::from_hash(*compute_merkle_root(&txids).root().as_hash());
            block.coinbase = coinbase;
            block.clone()
        };
        let whole = self.whole_block(&block)?;
        let submitted = submit(&self.origin.services, &whole)?;
        // `submitSolution` returns the result alone: no detail is asked for.
        let verdict = of_submission(&submitted, &whole.header.block_hash());
        return_verdict(call, &verdict)
    }

    /// The template's block as a [`bitcoin2050_primitives::Block`], for submission.
    fn whole_block(
        &self,
        block: &TemplateBlock,
    ) -> Result<bitcoin2050_primitives::Block, ExceptionInfo> {
        let bytes = self.block_bytes(block);
        bitcoin2050_primitives::Block::decode_exact(&bytes).map_err(|error| {
            ExceptionInfo::failed(format!("the template's block does not decode: {error}"))
        })
    }

    /// `waitNext`: a new template when the tip changes, or, with a fee threshold below `MAX_MONEY`,
    /// when a new template's fees exceed this one's by the threshold, checked once a second.
    fn wait_next(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let options = call
            .params()
            .pointer(wait_next_params::OPTIONS)
            .struct_value()
            .map_err(read)?;
        let deadline = deadline_after_milliseconds(options.get(block_wait_options::TIMEOUT_MS));
        let fee_threshold_sats = options.get(block_wait_options::FEE_THRESHOLD_SATS);
        let cancellation = Arc::clone(call.cancellation());
        watch_cancellation(&self.origin.services.chain, &cancellation);
        let next = self.wait_for_next(deadline, fee_threshold_sats, &cancellation)?;
        return_capability(
            call,
            next.map(|template| Arc::new(template) as Arc<dyn Capability>),
        )
    }

    fn wait_for_next(
        &self,
        deadline: Option<Instant>,
        fee_threshold_sats: i64,
        cancellation: &Cancellation,
    ) -> Result<Option<BlockTemplateServer>, ExceptionInfo> {
        let chain = &self.origin.services.chain;
        let previous = self.template.header.previous_block_hash;
        let current_fees_sats = i64::try_from(self.template.fees.value()).unwrap_or(i64::MAX);
        loop {
            let tick = Instant::now().checked_add(WAIT_NEXT_TICK);
            let tick_deadline = match (tick, deadline) {
                (Some(tick), Some(deadline)) => Some(tick.min(deadline)),
                (tick, None) => tick,
                (None, deadline) => deadline,
            };
            let WaitOutcome::Tip(tip) = wait_for_tip(
                chain,
                Some(&previous),
                tick_deadline,
                &self.interrupt_wait,
                cancellation,
            ) else {
                return Ok(None);
            };
            let is_tip_changed =
                tip.block_hash != previous || self.is_stale_for_minimum_difficulty();
            if fee_threshold_sats < MAX_MONEY_SATS || is_tip_changed {
                let Some(next) =
                    BlockTemplateServer::build(self.origin.clone(), &tip.block_hash, cancellation)?
                else {
                    return Ok(None);
                };
                if is_tip_changed {
                    return Ok(Some(next));
                }
                let next_fees_sats = i64::try_from(next.template.fees.value()).unwrap_or(i64::MAX);
                if next_fees_sats >= current_fees_sats.saturating_add(fee_threshold_sats) {
                    return Ok(Some(next));
                }
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Ok(None);
            }
        }
    }

    /// On a chain with minimum-difficulty blocks, whether the tip is more than twenty minutes old,
    /// which the node treats as a changed tip.
    fn is_stale_for_minimum_difficulty(&self) -> bool {
        let network = self.origin.services.mining.parameters().network;
        if network.minimum_difficulty_blocks() == MinimumDifficultyBlocks::Forbidden {
            return false;
        }
        let Some(tip) = self.origin.services.chain.tip() else {
            return false;
        };
        let tip_time = i64::from(tip.header.time);
        now().seconds() > tip_time.saturating_add(MINIMUM_DIFFICULTY_DELAY_SECONDS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txid(byte: u8) -> Txid {
        Txid::from_hash(Hash256::from_bytes([byte; 32]))
    }

    fn hash_pair(left: &Hash256, right: &Hash256) -> Hash256 {
        let mut preimage = left.as_bytes().to_vec();
        preimage.extend_from_slice(right.as_bytes());
        Hash256::double_sha256(&preimage)
    }

    #[test]
    fn passing_the_path_of_four_transactions_is_the_sibling_then_the_other_pair() {
        let txids = [txid(0), txid(1), txid(2), txid(3)];
        let path = coinbase_merkle_path(&txids);
        let other_pair = hash_pair(txids[2].as_hash(), txids[3].as_hash());
        assert_eq!(
            path,
            vec![
                txids[1].as_hash().as_bytes().to_vec(),
                other_pair.as_bytes().to_vec()
            ]
        );
    }

    #[test]
    fn breaking_a_coinbase_without_commitment_requires_no_output() {
        let coinbase = Transaction {
            version: 2,
            inputs: Vec::new(),
            outputs: vec![bitcoin2050_primitives::TransactionOutput {
                value: bitcoin2050_primitives::SerializedAmount(50),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        };
        assert_eq!(required_outputs(&coinbase), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn neutral_a_lone_coinbase_has_an_empty_path() {
        assert_eq!(coinbase_merkle_path(&[txid(7)]), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn inverse_the_path_rebuilds_the_root_from_the_coinbase() {
        let txids = [txid(9), txid(1), txid(2), txid(3), txid(4)];
        let path = coinbase_merkle_path(&txids);
        let mut node = *txids[0].as_hash();
        for sibling in &path {
            node = hash_pair(
                &node,
                &Hash256::from_bytes(sibling.clone().try_into().unwrap()),
            );
        }
        assert_eq!(node, *compute_merkle_root(&txids).root().as_hash());
    }

    #[test]
    fn derived_an_output_is_serialized_to_the_known_bytes() {
        let bytes = serialized_output(0, &[0x6a, 0x24]);
        assert_eq!(bytes, vec![0, 0, 0, 0, 0, 0, 0, 0, 2, 0x6a, 0x24]);
    }
}
