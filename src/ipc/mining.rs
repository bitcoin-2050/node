//! `Mining`, on the node's published chain, its follower and its mempool.

use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_block_template::units::{SigopCost, WeightUnits};
use bitcoin2050_block_template::{AssemblerOptions, TemplateContents};
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_ipc::rpc::ExceptionInfo;
use bitcoin2050_ipc::rpc::server::{
    Cancellation, Capability, IncomingCall, METHOD_NOT_IMPLEMENTED,
};
use bitcoin2050_ipc::schema::common::block_ref;
use bitcoin2050_ipc::schema::mining::{
    CHECK_BLOCK, CREATE_NEW_BLOCK, GET_TIP, GET_TRANSACTIONS_BY_TXID,
    GET_TRANSACTIONS_BY_WITNESS_ID, INTERRUPT, IS_INITIAL_BLOCK_DOWNLOAD, IS_TEST_CHAIN, MINING,
    SUBMIT_BLOCK, WAIT_TIP_CHANGED, block_check_options, block_create_options, check_block_params,
    create_new_block_params, get_tip_results, get_transactions_params, submit_block_params,
    wait_tip_changed_params,
};
use bitcoin2050_ipc::schema::{InterfaceId, Method, bool_result, pointer_result, verdict_results};
use bitcoin2050_ipc::wire::builder::StructSlot;
use bitcoin2050_ipc::wire::reader::StructReader;
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_primitives::{Block, BlockHash, ByteReader, Hash256, Txid, Wtxid};
use bitcoin2050_script::sigops::MAX_BLOCK_SIGOPS_COST;

use super::IpcServices;
use super::init::{read, return_capability, written};
use super::template::{BlockTemplateServer, TemplateOrigin};
use super::verdicts::{Verdict, of_check, of_rule_refusal, of_submission};
use super::waits::{
    WaitInterrupt, WaitOutcome, deadline_after_milliseconds, wait_for_tip, wait_tip_changed,
    watch_cancellation,
};
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::mining::proposal::{BlockChecks, CheckChoice};
use crate::mining::refusal_detail::refusal_of_block_alone;
use crate::mining::{MINIMUM_BLOCK_RESERVED_WEIGHT, clock_now};
use crate::services::chain_view::{ChainPlace, OffChainStatus, TipReference};
use crate::services::requests::{LocalRequest, RequestFailure, SubmitVerdict};

/// What every error starts with on the wire: mining programs look for it.
pub(super) const CXX_EXCEPTION_PREFIX: &str = "std::exception: ";
/// The step of `createNewBlock`'s wait for the end of the initial download.
const INITIAL_DOWNLOAD_POLL: Duration = Duration::from_secs(1);
/// The bounds of each cooldown wait, in seconds.
const COOLDOWN_SECONDS: (u64, u64) = (3, 20);
/// Bytes of a transaction id (a `uint256`).
const IDENTIFIER_BYTES: usize = 32;

/// The error a client sees with `message`.
pub(super) fn cxx_exception(message: &str) -> ExceptionInfo {
    ExceptionInfo::failed(format!("{CXX_EXCEPTION_PREFIX}{message}"))
}

/// The error of a block or transaction that does not decode, in the words mining programs read.
pub(super) fn end_of_data() -> ExceptionInfo {
    cxx_exception("SpanReader::read(): end of data: unspecified iostream_category error")
}

/// A method of `Mining` served by [`MiningServer`].
type MiningHandler = fn(&MiningServer, &mut IncomingCall<'_>) -> Result<(), ExceptionInfo>;

/// A connection's `Mining`.
pub(super) struct MiningServer {
    services: Arc<IpcServices>,
    /// `interrupt` ends `createNewBlock` and `waitTipChanged`.
    interrupt: WaitInterrupt,
}

impl MiningServer {
    /// The `Mining` of a node serving `services`.
    pub(super) fn new(services: Arc<IpcServices>) -> MiningServer {
        MiningServer {
            services,
            interrupt: WaitInterrupt::default(),
        }
    }

    fn chain_name(&self) -> ChainName {
        self.services.chain.chain()
    }
}

impl Capability for MiningServer {
    fn interface(&self) -> InterfaceId {
        MINING
    }

    fn call(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let method = call.method();
        if method == INTERRUPT {
            self.interrupt.raise(&self.services.chain);
            return Ok(());
        }
        let handlers: [(Method, MiningHandler); 9] = [
            (IS_TEST_CHAIN, MiningServer::is_test_chain),
            (
                IS_INITIAL_BLOCK_DOWNLOAD,
                MiningServer::is_initial_block_download,
            ),
            (GET_TIP, MiningServer::get_tip),
            (WAIT_TIP_CHANGED, MiningServer::wait_tip_changed),
            (CREATE_NEW_BLOCK, MiningServer::create_new_block),
            (CHECK_BLOCK, MiningServer::check_block),
            (SUBMIT_BLOCK, MiningServer::submit_block),
            (
                GET_TRANSACTIONS_BY_TXID,
                MiningServer::get_transactions_by_txid,
            ),
            (
                GET_TRANSACTIONS_BY_WITNESS_ID,
                MiningServer::get_transactions_by_wtxid,
            ),
        ];
        for (handled, handler) in handlers {
            if handled == method {
                return handler(self, call);
            }
        }
        Err(ExceptionInfo::unimplemented(METHOD_NOT_IMPLEMENTED))
    }
}

/// Writes `value` as the call's `result @0:Bool`.
fn return_bool(call: &mut IncomingCall<'_>, value: bool) -> Result<(), ExceptionInfo> {
    let results = call.results();
    let root = results.init_root(bool_result::SIZE).map_err(written)?;
    results
        .set(root, bool_result::RESULT, value)
        .map_err(written)
}

/// Writes `tip` in pointer `field` of `slot`: its hash's 32 bytes in internal order, then its
/// height.
fn write_block_ref(
    call: &mut IncomingCall<'_>,
    slot: StructSlot,
    field: bitcoin2050_ipc::wire::PointerField,
    tip: &TipReference,
) -> Result<(), ExceptionInfo> {
    let results = call.results();
    let block = results
        .init_struct(slot, field, block_ref::SIZE)
        .map_err(written)?;
    let hash = tip.block_hash.as_hash().as_bytes();
    results
        .set_data(block, block_ref::HASH, hash)
        .map_err(written)?;
    let height = i32::try_from(tip.height)
        .map_err(|_beyond| ExceptionInfo::failed("height beyond Int32"))?;
    results
        .set(block, block_ref::HEIGHT, height)
        .map_err(written)
}

/// Writes `verdict` as the call's `reason`, `debug` and `result`.
pub(super) fn return_verdict(
    call: &mut IncomingCall<'_>,
    verdict: &Verdict,
) -> Result<(), ExceptionInfo> {
    let results = call.results();
    let root = results.init_root(verdict_results::SIZE).map_err(written)?;
    results
        .set_text(root, verdict_results::REASON, &verdict.reason)
        .map_err(written)?;
    results
        .set_text(root, verdict_results::DEBUG, &verdict.debug)
        .map_err(written)?;
    results
        .set(root, verdict_results::RESULT, verdict.result)
        .map_err(written)
}

/// A block of a `Data` parameter, decoded: bytes after the block are ignored, a block cut short is
/// the end-of-data error.
pub(super) fn decode_block_parameter(bytes: &[u8]) -> Result<Block, ExceptionInfo> {
    Block::decode(&mut ByteReader::new(bytes)).map_err(|_cut_short| end_of_data())
}

/// A 32-byte identifier of a `Data` parameter; `uint256` takes exactly 32 bytes.
fn identifier_of(bytes: &[u8]) -> Result<Hash256, ExceptionInfo> {
    let array = <[u8; IDENTIFIER_BYTES]>::try_from(bytes).map_err(|_wrong_length| {
        ExceptionInfo::failed(format!("an identifier of {} bytes, not 32", bytes.len()))
    })?;
    Ok(Hash256::from_bytes(array))
}

/// The options of `createNewBlock`, checked.
fn assembler_options_of(
    options: &StructReader<'_>,
    limits: AssemblerOptions,
) -> Result<AssemblerOptions, ExceptionInfo> {
    let reserved_weight = options.get(block_create_options::BLOCK_RESERVED_WEIGHT);
    let additional_sigops =
        options.get(block_create_options::COINBASE_OUTPUT_MAX_ADDITIONAL_SIGOPS);
    if reserved_weight < MINIMUM_BLOCK_RESERVED_WEIGHT {
        return Err(cxx_exception(&format!(
            "block_reserved_weight ({reserved_weight}) is lower than minimum safety value of ({MINIMUM_BLOCK_RESERVED_WEIGHT})"
        )));
    }
    if reserved_weight > MAX_BLOCK_WEIGHT_UNITS {
        return Err(cxx_exception(&format!(
            "block_reserved_weight ({reserved_weight}) exceeds consensus maximum block weight ({MAX_BLOCK_WEIGHT_UNITS})"
        )));
    }
    if additional_sigops > MAX_BLOCK_SIGOPS_COST {
        return Err(cxx_exception(&format!(
            "coinbase_output_max_additional_sigops ({additional_sigops}) exceeds consensus maximum block sigops cost ({MAX_BLOCK_SIGOPS_COST})"
        )));
    }
    let contents = if options.get(block_create_options::USE_MEMPOOL) {
        TemplateContents::FromMempool
    } else {
        TemplateContents::CoinbaseOnly
    };
    Ok(AssemblerOptions {
        reserved_weight: WeightUnits::new(reserved_weight),
        coinbase_sigops_reserved: SigopCost::new(additional_sigops),
        contents,
        ..limits
    })
}

impl MiningServer {
    fn is_test_chain(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        // Every chain but the main one.
        let is_test_chain = self.chain_name() != ChainName::Mainnet;
        return_bool(call, is_test_chain)
    }

    fn is_initial_block_download(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let is_downloading = self.is_downloading();
        return_bool(call, is_downloading)
    }

    /// Whether the node is still catching up; true before the chain is published.
    fn is_downloading(&self) -> bool {
        match self.services.chain.tip() {
            Some(tip) => self.services.chain.is_catching_up(&tip),
            None => true,
        }
    }

    fn get_tip(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let tip = self.services.chain.tip();
        let results = call.results();
        let root = results.init_root(get_tip_results::SIZE).map_err(written)?;
        let Some(tip) = tip else {
            return Ok(());
        };
        results
            .set(root, get_tip_results::HAS_RESULT, true)
            .map_err(written)?;
        let reference = TipReference {
            block_hash: tip.block_hash,
            height: tip.height,
        };
        write_block_ref(call, root, get_tip_results::RESULT, &reference)
    }

    fn wait_tip_changed(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let params = call.params();
        let current = params
            .pointer(wait_tip_changed_params::CURRENT_TIP)
            .data_or_empty()
            .map_err(read)?;
        let current_tip = BlockHash::from_hash(identifier_of(current)?);
        let deadline = deadline_after_milliseconds(params.get(wait_tip_changed_params::TIMEOUT_MS));
        let cancellation = Arc::clone(call.cancellation());
        let chain = &self.services.chain;
        watch_cancellation(chain, &cancellation);
        let outcome = wait_tip_changed(
            chain,
            &current_tip,
            deadline,
            &self.interrupt,
            &cancellation,
        );
        let results = call.results();
        let root = results.init_root(pointer_result::SIZE).map_err(written)?;
        let WaitOutcome::Tip(tip) = outcome else {
            return Ok(());
        };
        write_block_ref(call, root, pointer_result::RESULT, &tip)
    }

    /// `createNewBlock`: a tip waited for, then with `cooldown` the end of the initial download and
    /// the headers' catch-up, then a new template; a null capability when interrupted.
    fn create_new_block(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let params = call.params();
        let options_struct = params
            .pointer(create_new_block_params::OPTIONS)
            .struct_value()
            .map_err(read)?;
        let is_cooldown = params.get(create_new_block_params::COOLDOWN);
        let cancellation = Arc::clone(call.cancellation());
        watch_cancellation(&self.services.chain, &cancellation);
        let Some(tip) = self.wait_until_minable(is_cooldown, &cancellation) else {
            return return_capability(call, None);
        };
        let options = assembler_options_of(&options_struct, self.services.mining.limits())?;
        let origin = TemplateOrigin {
            services: Arc::clone(&self.services),
            options,
        };
        let Some(template) = BlockTemplateServer::build(origin, &tip.block_hash, &cancellation)?
        else {
            return return_capability(call, None);
        };
        return_capability(call, Some(Arc::new(template)))
    }

    /// The waits before a template: `None` when interrupted, canceled or shut down.
    fn wait_until_minable(
        &self,
        is_cooldown: bool,
        cancellation: &Cancellation,
    ) -> Option<TipReference> {
        let chain = &self.services.chain;
        let zero = BlockHash::from_hash(Hash256::from_bytes([0; IDENTIFIER_BYTES]));
        let WaitOutcome::Tip(mut tip) =
            wait_tip_changed(chain, &zero, None, &self.interrupt, cancellation)
        else {
            return None;
        };
        if !is_cooldown {
            return Some(tip);
        }
        while self.is_downloading() {
            let deadline = Instant::now().checked_add(INITIAL_DOWNLOAD_POLL);
            let WaitOutcome::Tip(next) = wait_tip_changed(
                chain,
                &tip.block_hash,
                deadline,
                &self.interrupt,
                cancellation,
            ) else {
                return None;
            };
            tip = next;
        }
        self.cool_down_while_headers_ahead(tip, cancellation)
    }

    /// While the best header extends the tip, waits 3 to 20 seconds (one per block behind) for the
    /// tip to catch up, the window starting again at each new tip.
    fn cool_down_while_headers_ahead(
        &self,
        mut tip: TipReference,
        cancellation: &Cancellation,
    ) -> Option<TipReference> {
        let chain = &self.services.chain;
        while let Some(remaining) = self.blocks_ahead_of_tip() {
            let seconds = remaining.clamp(COOLDOWN_SECONDS.0, COOLDOWN_SECONDS.1);
            let deadline = Instant::now().checked_add(Duration::from_secs(seconds));
            let outcome = wait_for_tip(
                chain,
                Some(&tip.block_hash),
                deadline,
                &self.interrupt,
                cancellation,
            );
            let WaitOutcome::Tip(next) = outcome else {
                return None;
            };
            if next.block_hash == tip.block_hash {
                break;
            }
            tip = next;
        }
        Some(tip)
    }

    /// How far the best header, with more work, extends the active tip.
    fn blocks_ahead_of_tip(&self) -> Option<u64> {
        let chain = &self.services.chain;
        let tip = chain.tip()?;
        let mut best = None;
        for entry in chain.off_chain_entries() {
            let is_invalid = entry.place == ChainPlace::OffChain(OffChainStatus::Invalid);
            let is_better = best.as_ref().map_or(
                entry.chain_work > tip.chain_work,
                |known: &crate::services::chain_view::ChainEntry| {
                    entry.chain_work > known.chain_work
                },
            );
            if !is_invalid && is_better {
                best = Some(entry);
            }
        }
        let best = best?;
        let extends_tip = chain
            .ancestor_at(&best, tip.height)
            .is_some_and(|ancestor| ancestor.block_hash == tip.block_hash);
        if !extends_tip {
            return None;
        }
        Some(u64::from(best.height.saturating_sub(tip.height)))
    }

    fn check_block(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let params = call.params();
        let bytes = params
            .pointer(check_block_params::BLOCK)
            .data_or_empty()
            .map_err(read)?;
        let block = decode_block_parameter(bytes)?;
        let options = params
            .pointer(check_block_params::OPTIONS)
            .struct_value()
            .map_err(read)?;
        let choice = |is_made: bool| {
            if is_made {
                CheckChoice::Made
            } else {
                CheckChoice::Skipped
            }
        };
        let checks = BlockChecks {
            proof_of_work: choice(options.get(block_check_options::CHECK_POW)),
            merkle_root: choice(options.get(block_check_options::CHECK_MERKLE_ROOT)),
        };
        let now = clock_now();
        let verdict = self
            .services
            .requests
            .judge_block(Some(&self.services.mining), |reply| {
                LocalRequest::IpcBlockCheck {
                    block,
                    checks,
                    now,
                    reply,
                }
            })
            .map_err(request_failure)?;
        return_verdict(call, &of_check(&verdict))
    }

    fn submit_block(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let bytes = call
            .params()
            .pointer(submit_block_params::BLOCK)
            .data_or_empty()
            .map_err(read)?;
        let block = decode_block_parameter(bytes)?;
        let verdict = match submit(&self.services, &block)? {
            SubmitVerdict::Rejected { reason } => self.rule_refusal(block, &reason)?,
            other => of_submission(&other, &block.header.block_hash()),
        };
        return_verdict(call, &verdict)
    }

    /// A block the follower refused for `reason`, with the detail: judged with every
    /// check, on the tip the block was refused on.
    fn rule_refusal(&self, block: Block, reason: &str) -> Result<Verdict, ExceptionInfo> {
        let now = clock_now();
        let alone = refusal_of_block_alone(&block, self.services.mining.chain().rule_chain());
        let checked = self
            .services
            .requests
            .judge_block(Some(&self.services.mining), |reply| {
                LocalRequest::IpcBlockCheck {
                    block,
                    checks: BlockChecks::ALL,
                    now,
                    reply,
                }
            })
            .map_err(request_failure)?;
        Ok(of_rule_refusal(reason, &checked, alone))
    }

    fn get_transactions_by_txid(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        self.get_transactions(call, TransactionLookup::ByTxid)
    }

    fn get_transactions_by_wtxid(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        self.get_transactions(call, TransactionLookup::ByWtxid)
    }

    /// One entry per identifier: the mempool's transaction with its witness, or empty.
    fn get_transactions(
        &self,
        call: &mut IncomingCall<'_>,
        lookup: TransactionLookup,
    ) -> Result<(), ExceptionInfo> {
        let identifiers = call
            .params()
            .pointer(get_transactions_params::IDENTIFIERS)
            .pointer_list()
            .map_err(read)?;
        let mut found = FoundTransactions::default();
        if let (Some(identifiers), Some(mempool)) = (identifiers, self.services.mempool.as_ref()) {
            let mempool = mempool.read();
            for index in 0..identifiers.len() {
                let Some(pointer) = identifiers.get(index) else {
                    break;
                };
                let identifier = identifier_of(pointer.data_or_empty().map_err(read)?)?;
                let entry = match lookup {
                    TransactionLookup::ByTxid => mempool.entry(&Txid::from_hash(identifier)),
                    TransactionLookup::ByWtxid => {
                        mempool.entry_by_wtxid(&Wtxid::from_hash(identifier))
                    }
                };
                found.push(entry.map(|entry| Arc::clone(&entry.raw_bytes)))?;
            }
        }
        let results = call.results();
        let root = results.init_root(pointer_result::SIZE).map_err(written)?;
        results
            .set_data_list(root, pointer_result::RESULT, &found.as_bytes())
            .map_err(written)
    }
}

/// The transactions an answer gives, shared with the mempool until the answer is written: a list of
/// identifiers may name the same one thousands of times.
#[derive(Default)]
struct FoundTransactions {
    raw_transactions: Vec<Option<Arc<Vec<u8>>>>,
    total_bytes: u64,
}

impl FoundTransactions {
    /// Adds the transaction found for the next identifier, if any. Those a client asks for are a
    /// block's: past the size of one, the call is refused.
    fn push(&mut self, raw_transaction: Option<Arc<Vec<u8>>>) -> Result<(), ExceptionInfo> {
        let size_bytes = raw_transaction.as_ref().map_or(0, |bytes| bytes.len());
        let size_bytes = u64::try_from(size_bytes).unwrap_or(u64::MAX);
        self.total_bytes = self.total_bytes.saturating_add(size_bytes);
        // A byte weighs one unit at least: no block has more bytes than units.
        if self.total_bytes > MAX_BLOCK_WEIGHT_UNITS {
            return Err(ExceptionInfo::failed(format!(
                "the transactions asked for take more than the {MAX_BLOCK_WEIGHT_UNITS} bytes a block may have"
            )));
        }
        self.raw_transactions.push(raw_transaction);
        Ok(())
    }

    /// Their bytes, none for one not found.
    fn as_bytes(&self) -> Vec<&[u8]> {
        let mut every_bytes: Vec<&[u8]> = Vec::with_capacity(self.raw_transactions.len());
        for raw_transaction in &self.raw_transactions {
            every_bytes.push(raw_transaction.as_deref().map_or(&[], Vec::as_slice));
        }
        every_bytes
    }
}

/// Which identifier a transaction lookup reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionLookup {
    /// The txid.
    ByTxid,
    /// The wtxid.
    ByWtxid,
}

/// The error of a request the follower could not take.
pub(super) fn request_failure(failure: RequestFailure) -> ExceptionInfo {
    ExceptionInfo::failed(format!("the node cannot answer now: {failure}"))
}

/// `block` validated and connected by the follower; the follower's verdict.
pub(super) fn submit(
    services: &IpcServices,
    block: &Block,
) -> Result<SubmitVerdict, ExceptionInfo> {
    let block_bytes = block.encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
    let verdict = services.requests.submit_block(block_bytes);
    verdict.map_err(request_failure)
}

/// The clock now, for the requests made on a client's behalf.
pub(super) fn now() -> UnixTimeSeconds {
    clock_now()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A few bytes of request must not have hundreds of megabytes copied: the same transaction named
    /// over and over.
    #[test]
    fn breaking_an_answer_larger_than_a_block_is_refused() {
        let transaction = Arc::new(vec![0x02; 400_000]);
        let mut found = FoundTransactions::default();
        for _ in 0..10 {
            found.push(Some(Arc::clone(&transaction))).unwrap();
        }

        let refused = found.push(Some(transaction)).unwrap_err();

        assert!(refused.to_string().contains("4000000 bytes"), "{refused}");
    }

    #[test]
    fn neutral_a_transaction_not_found_is_an_empty_answer_at_its_place() {
        let mut found = FoundTransactions::default();
        found.push(None).unwrap();
        found.push(Some(Arc::new(vec![1, 2]))).unwrap();

        assert_eq!(found.as_bytes(), vec![&[][..], &[1, 2][..]]);
    }
}
