//! Serving miners: `getblocktemplate` by the `block-template` crate, on the node's own chain state
//! and mempool, on every chain the node follows.

pub mod assembler;
pub mod awaited;
mod beside;
pub mod chain_after_block;
pub mod given_work;
pub mod known_block;
mod newest_transactions;
pub mod node_chain;
pub mod parameters;
pub mod proposal;
pub(crate) mod refusal_detail;
pub mod solution;
pub mod young_payments;

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bitcoin2050_block_template::identifier_tables::IdentifierSet;
use bitcoin2050_block_template::json::JsonWriter;
use bitcoin2050_block_template::script_checks::ScriptExecutionCache;
use bitcoin2050_block_template::template_json::{
    ChainTemplateFields, KeptTransactions, ResponseContext, write_template_result,
    write_work_result,
};
use bitcoin2050_block_template::versionbits::{GbtStatus, gbt_status};
use bitcoin2050_block_template::{
    AssemblerOptions, BlockTemplate, BuiltTemplate, ScriptRunCounts, TemplateChain, TemplateError,
    ValidityError,
};
use bitcoin2050_consensus::{
    BlockHeight, HeaderAncestry, HeaderCheckError, HeaderContext, MinimumDifficultyBlocks,
    UnixTimeSeconds, check_minimum_version,
};
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, IdentifiedBlock, OutPoint, Txid, Witness, Wtxid,
};
use bitcoin2050_script::{ScriptFlags, SignatureVerifier};

use crate::chain::ChainName;
use crate::clock::Instant;
use crate::mempool::Mempool;
use crate::mempool::after_block::MempoolAfterBlock;
use crate::mempool::arguments::FeeRateLog;
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::service::SharedMempool;
use assembler::{build_template, create_new_block_with, refused_payment, template_request};
use awaited::{AskedAhead, WhileAwaited};
pub use beside::MadeBeside;
use chain_after_block::{ChainAfterBlock, height_after};
use given_work::{GivenWork, WorkId, WorkShelf};
use newest_transactions::newest_transactions;
use node_chain::{ChainWithMempoolCoins, NodeTemplateChain};
use parameters::TemplateParameters;
use proposal::{
    BlockCheckVerdict, BlockChecks, ChainCheck, ProposalVerdict, ScriptCheckers,
    check_on_the_chain, invalid_template, judge_scripts, test_block_with,
};
use young_payments::{WithoutTheYoungest, YoungPayments};

/// A template made for a request is made anew when the tip changed, or when the mempool changed and more than this many whole
/// seconds passed since.
const TEMPLATE_REUSE_SECONDS: i64 = 5;
/// The same for a template made ahead that a miner was waiting for: long enough for it to come and take it, and the
/// payments that came meanwhile are in the next one.
const AWAITED_TEMPLATE_REUSE_SECONDS: i64 = 1;
/// The same for a pool, which asks for the work alone every other second and judges itself whether the fees that came since are
/// worth a job: it is given those fees, not a template of five seconds ago.
const POOL_TEMPLATE_REUSE_SECONDS: i64 = 1;
/// How long a request waits for the template on its way: a hundred times what a full one takes.
const LONGEST_WAY_OF_A_TEMPLATE: Duration = Duration::from_secs(1);
/// How long after the last request for a template nobody is taken to mine on this node any more: miners ask at each
/// block, and blocks may be an hour apart.
const MINER_SILENCE: Duration = Duration::from_hours(2);
/// Bytes reserved for a template's JSON: 1.7 MB for 3,000 transactions, with room.
const TEMPLATE_JSON_CAPACITY_BYTES: usize = 4 * 1024 * 1024;
/// Bytes reserved for the JSON of a template without its transactions: thirteen hashes, and every other field.
const WORK_JSON_CAPACITY_BYTES: usize = 4 * 1024;

/// Why the mining service gave no template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiningError {
    /// The template could not be built, or is not valid.
    Template(String),
    /// A coin of the node's state could not be read: the template was not built on it.
    CoinRead(String),
    /// No template was built for the tip yet: the follower has not answered.
    NoTemplate,
}

impl std::fmt::Display for MiningError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MiningError::Template(reason) => write!(formatter, "{reason}"),
            MiningError::CoinRead(reason) => write!(formatter, "the chain state: {reason}"),
            MiningError::NoTemplate => formatter.write_str("no template was built"),
        }
    }
}

impl std::error::Error for MiningError {}

/// The last template built, and what it was built on.
#[derive(Debug)]
struct CachedTemplate {
    work: Arc<GivenWork>,
    gbt_status: GbtStatus,
    /// The mempool's update counter read before the build.
    transactions_updated: u64,
    /// The whole second at which it was made.
    made_at_seconds: i64,
    /// The last whole second at which it is served although payments came since; `None` for one made ahead that nobody was
    /// waiting for: whoever asks after a payment came is given that payment.
    served_despite_payments_until_seconds: Option<i64>,
}

/// What `getmininginfo` reports of the last template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateCounts {
    /// Its weight while selecting, the reserved weight included.
    pub weight_units: u64,
    /// Its transactions, the coinbase excluded.
    pub transaction_count: u64,
}

impl TemplateCounts {
    fn from_template(template: &BlockTemplate) -> TemplateCounts {
        TemplateCounts {
            weight_units: template.selection_weight.value(),
            transaction_count: u64::try_from(template.transactions.len()).unwrap_or(u64::MAX),
        }
    }
}

/// A template made of the mempool as it is.
struct MadeOfTheMempool {
    built: BuiltTemplate,
    /// The update counter it is kept under ([`WithoutTheYoungest::updates_taken_in`]).
    transactions_updated: u64,
}

/// A `getblocktemplate` request, its checks already made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateRequest {
    /// The clock's time.
    pub now: UnixTimeSeconds,
    /// The rules the client named (`segwit` at least).
    pub client_rules: Vec<String>,
}

/// A template made on a block before the verdict on it.
#[derive(Debug, Clone)]
pub struct PreparedTemplate {
    work: Arc<GivenWork>,
    gbt_status: GbtStatus,
    must_be_absent: Vec<OutPoint>,
    /// How many transactions the block takes out of the mempool.
    leaving_count: usize,
    /// The update counter of the mempool it was made from, once the block has left it.
    transactions_updated: u64,
    /// The clock when it was made, in whole seconds.
    made_at_seconds: i64,
}

impl PreparedTemplate {
    /// The template, once the block it stands on is connected to the state that `chain` reads; `None` when that
    /// state holds a coin the template would create again (BIP30), or could not be read.
    #[must_use]
    pub fn confirmed_by(self, chain: &NodeTemplateChain<'_>) -> Option<ConfirmedTemplate> {
        let mut created = self.must_be_absent.iter();
        let has_one_already = created.any(|outpoint| chain.has_unspent_coin(outpoint));
        let is_sound = !has_one_already && chain.read_failure().is_none();
        is_sound.then_some(ConfirmedTemplate(self))
    }

    /// Whether it spends one of the coins `spent_elsewhere`: it is then worth nothing.
    #[must_use]
    pub fn spends_any(&self, spent_elsewhere: &[OutPoint]) -> bool {
        if spent_elsewhere.is_empty() {
            return false;
        }
        let spent_elsewhere: IdentifierSet<OutPoint> = spent_elsewhere.iter().copied().collect();
        let transactions = self.work.template().transactions.iter();
        let mut inputs = transactions.flat_map(|entry| &entry.transaction.inputs);
        inputs.any(|input| spent_elsewhere.contains(&input.previous_output))
    }
}

/// A template made before the verdict, on a block that is valid.
#[derive(Debug, Clone)]
pub struct ConfirmedTemplate(PreparedTemplate);

impl ConfirmedTemplate {
    /// The template.
    #[must_use]
    pub fn template(&self) -> &BlockTemplate {
        self.0.work.template()
    }

    /// How many transactions its block takes out of the mempool.
    #[must_use]
    pub fn leaving_count(&self) -> usize {
        self.0.leaving_count
    }
}

/// A block told before its template is made.
#[derive(Debug, Clone, Copy)]
struct TemplateOnItsWay {
    tip: BlockHash,
    /// Whether a miner was waiting for that block when it was told.
    is_awaited: bool,
}

#[derive(Debug)]
struct MiningState {
    /// When a template was last asked for.
    last_asked_at: Option<Instant>,
    /// When the tip last moved, or the node started: a template made beside the follower is timed from then.
    tip_moved_at: Instant,
    cached: Option<CachedTemplate>,
    /// The block told whose template is not made yet, but will be in a moment.
    on_its_way: Option<TemplateOnItsWay>,
    last_counts: Option<TemplateCounts>,
    /// The templates given without their transactions, for the blocks that come back.
    given: WorkShelf,
}

impl Default for MiningState {
    fn default() -> MiningState {
        MiningState {
            last_asked_at: None,
            tip_moved_at: Instant::now(),
            cached: None,
            on_its_way: None,
            last_counts: None,
            given: WorkShelf::numbered_from(first_work_id()),
        }
    }
}

/// Another number at each start of the node: a pool that names a work of the last run is told that it is unknown. Without the
/// system's random source, the Merkle root of the block still tells the two apart.
fn first_work_id() -> u64 {
    let mut bytes = [0; size_of::<u64>()];
    match getrandom::fill(&mut bytes) {
        Ok(()) => u64::from_le_bytes(bytes),
        Err(_no_source) => 0,
    }
}

/// The least weight kept in a block for its header and its coinbase.
pub const MINIMUM_BLOCK_RESERVED_WEIGHT: u64 = 2_000;

/// The block templates, served on the node's chain state and mempool.
#[derive(Debug)]
pub struct MiningService {
    chain: ChainName,
    parameters: TemplateParameters,
    state: Mutex<MiningState>,
    mempool: Option<SharedMempool>,
    verifier: SignatureVerifier,
    /// The limits of the templates, unless the caller says others.
    assembler: AssemblerOptions,
    fee_rate_log: FeeRateLog,
    /// The version of its blocks, when it is not the one that says what the node is ready for.
    block_version: Option<i32>,
    /// How many threads run the scripts of a proposed block.
    script_threads: NonZeroUsize,
    /// What its templates do with the payments that have just come.
    young_payments: YoungPayments,
    waiting_miners: Arc<AtomicUsize>,
    /// Told when the template on its way is there, or will not come.
    template_came: Condvar,
    /// Held by who makes a template beside the follower.
    making: Mutex<()>,
    /// How many times the tip moved, counted under the lock of the state: a template made beside the follower is kept if this
    /// did not change meanwhile.
    tip_moves: AtomicU64,
}

/// A miner that waits for the next block, for as long as this is held: the work made ahead is made for somebody.
#[derive(Debug)]
pub struct WaitingMiner(Arc<AtomicUsize>);

impl Drop for WaitingMiner {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl MiningService {
    /// The service of `chain`, reading `mempool` when there is one.
    #[must_use]
    pub fn new(chain: ChainName, mempool: Option<SharedMempool>) -> MiningService {
        MiningService {
            chain,
            parameters: parameters::template_parameters(chain),
            state: Mutex::new(MiningState::default()),
            mempool,
            verifier: SignatureVerifier::new(),
            assembler: AssemblerOptions::DEFAULT,
            fee_rate_log: FeeRateLog::Silent,
            block_version: None,
            script_threads: NonZeroUsize::MIN,
            young_payments: YoungPayments::Taken,
            waiting_miners: Arc::default(),
            template_came: Condvar::new(),
            making: Mutex::new(()),
            tip_moves: AtomicU64::new(0),
        }
    }

    /// Notes a miner that waits for the next block to ask for its work.
    #[must_use]
    pub fn note_waiting_miner(&self) -> WaitingMiner {
        self.waiting_miners.fetch_add(1, Ordering::AcqRel);
        WaitingMiner(Arc::clone(&self.waiting_miners))
    }

    /// The same, its templates made within `assembler`.
    #[must_use]
    pub fn with_limits(self, assembler: AssemblerOptions) -> MiningService {
        MiningService { assembler, ..self }
    }

    /// The same, whose templates do this with the payments that have just come.
    #[must_use]
    pub fn leaving_young_payments(self, young_payments: YoungPayments) -> MiningService {
        MiningService {
            young_payments,
            ..self
        }
    }

    /// The same, which logs the fee rate of each payment of a template or keeps it to itself.
    #[must_use]
    pub fn telling_fee_rates(self, fee_rate_log: FeeRateLog) -> MiningService {
        MiningService {
            fee_rate_log,
            ..self
        }
    }

    /// The same, the scripts of a proposed block shared between half of the `validation_threads`: the block that comes from the
    /// network meanwhile has the others.
    #[must_use]
    pub fn sharing_scripts(self, validation_threads: NonZeroUsize) -> MiningService {
        let half = validation_threads.get().div_ceil(2);
        MiningService {
            script_threads: NonZeroUsize::new(half).unwrap_or(NonZeroUsize::MIN),
            ..self
        }
    }

    /// The same, its blocks under `version`: on regtest only, where a test looks at what other nodes make of it.
    #[must_use]
    pub fn with_block_version(self, version: Option<i32>) -> MiningService {
        let block_version = version.filter(|_version| self.chain.is_regtest());
        MiningService {
            block_version,
            ..self
        }
    }

    /// The limits of its templates.
    #[must_use]
    pub const fn limits(&self) -> AssemblerOptions {
        self.assembler
    }

    /// The service of `chain` with a template already kept on its genesis block, for the
    /// interfaces' tests, which run without a follower to make one.
    #[cfg(test)]
    pub(crate) fn at_genesis(
        chain: ChainName,
        mempool: Option<SharedMempool>,
    ) -> Option<MiningService> {
        let service = MiningService::new(chain, mempool);
        let mut active = crate::active_chain::ActiveChain::default();
        active.push(chain.p2p_network().genesis_header());
        let coins = bitcoin2050_validation::prepared_set::PreparedSet::with_capacity(0);
        let node_chain = NodeTemplateChain::new(service.parameters(), &active, &coins);
        service.refresh_template(&node_chain, clock_now()).ok()?;
        service.lock().last_counts = None;
        Some(service)
    }

    /// The chain served.
    #[must_use]
    pub fn chain(&self) -> ChainName {
        self.chain
    }

    /// The template rules of the chain served.
    #[must_use]
    pub fn parameters(&self) -> TemplateParameters {
        self.parameters
    }

    fn lock(&self) -> MutexGuard<'_, MiningState> {
        // A thread that panicked under the lock leaves at worst a stale template, which the next
        // request replaces.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The same, to answer a miner: every way to ask for work goes through here, so that the next work is made ahead for
    /// whoever asks ([`MiningService::is_in_use`]).
    fn lock_for_a_miner(&self) -> MutexGuard<'_, MiningState> {
        let mut state = self.lock();
        state.last_asked_at = Some(Instant::now());
        state
    }

    /// The mempool's update counter, for the long poll; 0 without a mempool.
    #[must_use]
    pub fn transactions_updated(&self) -> u64 {
        match &self.mempool {
            Some(mempool) => mempool.transactions_updated(),
            None => 0,
        }
    }

    /// What the last template held, once one was built.
    #[must_use]
    pub fn last_template_counts(&self) -> Option<TemplateCounts> {
        self.lock().last_counts
    }

    /// Whether somebody mines on this node: a template was asked for not long ago.
    #[must_use]
    pub fn is_in_use(&self) -> bool {
        let last_asked_at = self.lock().last_asked_at;
        last_asked_at.is_some_and(|asked_at| asked_at.elapsed() < MINER_SILENCE)
    }

    /// The tip moved to the block that `confirmed` was made on: it is served from now on, until a payment comes, and a
    /// moment longer to a miner that was waiting for it.
    pub fn serve_confirmed(&self, confirmed: ConfirmedTemplate) {
        let ConfirmedTemplate(PreparedTemplate {
            work,
            gbt_status,
            transactions_updated,
            made_at_seconds,
            ..
        }) = confirmed;
        let counts = TemplateCounts::from_template(work.template());
        let mut state = self.lock();
        let was_awaited = state.on_its_way.take().is_some_and(|told| told.is_awaited);
        let is_awaited = was_awaited || self.is_a_miner_waiting();
        state.last_counts = Some(counts);
        state.cached = Some(CachedTemplate {
            work,
            gbt_status,
            transactions_updated,
            made_at_seconds,
            served_despite_payments_until_seconds: is_awaited
                .then(|| made_at_seconds.saturating_add(AWAITED_TEMPLATE_REUSE_SECONDS)),
        });
        drop(state);
        self.template_came.notify_all();
    }

    fn is_a_miner_waiting(&self) -> bool {
        self.waiting_miners.load(Ordering::Acquire) > 0
    }

    fn count_a_move_of_the_tip(&self, state: &mut MiningState) {
        self.tip_moves.fetch_add(1, Ordering::AcqRel);
        state.tip_moved_at = Instant::now();
    }

    /// The tip is about to leave the last block told: the template being made on it beside the follower ends at once, and
    /// whoever asked for it is given one on the next.
    pub fn tip_is_leaving(&self) {
        let _state = self.lock();
        self.tip_moves.fetch_add(1, Ordering::AcqRel);
    }

    /// The tip moved: the template is made anew at the next request.
    pub fn tip_changed(&self) {
        let mut state = self.lock();
        self.count_a_move_of_the_tip(&mut state);
        state.cached = None;
        state.on_its_way = None;
        drop(state);
        self.template_came.notify_all();
    }

    /// The tip moves to `tip`, whose template comes in a moment: [`MiningService::serve_confirmed`], or
    /// [`MiningService::tip_changed`] if it does not.
    pub fn expect_template_on(&self, tip: BlockHash) {
        let mut state = self.lock();
        self.count_a_move_of_the_tip(&mut state);
        state.cached = None;
        state.on_its_way = Some(TemplateOnItsWay {
            tip,
            is_awaited: self.is_a_miner_waiting(),
        });
    }

    /// Waits for the template on `tip` when it is on its way: another one, made meanwhile, would come later.
    pub fn wait_for_template_on_its_way(&self, tip: &BlockHash) {
        let is_on_its_way =
            |state: &mut MiningState| state.on_its_way.is_some_and(|told| told.tip == *tip);
        let waited = self.template_came.wait_timeout_while(
            self.lock(),
            LONGEST_WAY_OF_A_TEMPLATE,
            is_on_its_way,
        );
        // Past that time, or after a panic of whoever makes it, the template is made as any other.
        drop(waited);
    }

    /// A pool asks at `now`: a template more than a second old is no longer served to anyone once payments came since.
    pub fn let_go_of_what_is_old_for_a_pool(&self, now: UnixTimeSeconds) {
        let mut state = self.lock();
        let Some(cached) = state.cached.as_mut() else {
            return;
        };
        let last_second = cached
            .made_at_seconds
            .saturating_add(POOL_TEMPLATE_REUSE_SECONDS);
        if now.seconds() > last_second {
            cached.served_despite_payments_until_seconds = None;
        }
    }

    /// Whether the template kept can be served for the tip `tip` at `now`: built on it, and the mempool unchanged since, or
    /// built for somebody a moment ago.
    #[must_use]
    pub fn is_template_fresh(&self, tip: &BlockHash, now: UnixTimeSeconds) -> bool {
        let transactions_updated = self.transactions_updated();
        let state = self.lock();
        let Some(cached) = state.cached.as_ref() else {
            return false;
        };
        let template = cached.work.template();
        let is_same_tip = template.header.previous_block_hash == *tip;
        let is_mempool_unchanged = cached.transactions_updated == transactions_updated;
        let is_served_despite_payments = cached
            .served_despite_payments_until_seconds
            .is_some_and(|until| now.seconds() <= until);
        is_same_tip && (is_mempool_unchanged || is_served_despite_payments)
    }

    /// On the follower: makes the template on the tip of `chain` at `now`, unless the one kept is
    /// still fresh.
    ///
    /// # Errors
    ///
    /// [`MiningError::Template`] when no template can be built, [`MiningError::CoinRead`] when a coin
    /// could not be read on the way.
    pub fn refresh_template(
        &self,
        chain: &NodeTemplateChain<'_>,
        now: UnixTimeSeconds,
    ) -> Result<Option<ScriptRunCounts>, MiningError> {
        let tip = chain.tip();
        if self.is_template_fresh(&tip.block_hash, now) {
            return Ok(None);
        }
        self.lock().cached = None;
        let made = self.build(chain, now);
        if let Some(failure) = chain.read_failure() {
            return Err(MiningError::CoinRead(failure));
        }
        let MadeOfTheMempool {
            built,
            transactions_updated,
        } = made?;
        let BuiltTemplate {
            template,
            coinbase_branch,
            scripts,
            ..
        } = built;
        let status = gbt_status(chain, BlockHeight::new(tip.height))
            .map_err(|error| MiningError::Template(error.to_string()))?;
        let counts = TemplateCounts::from_template(&template);
        let sent_whole = self.mempool.as_ref().map_or_else(Vec::new, |mempool| {
            newest_transactions(&mempool.read(), &template, now)
        });
        let mut state = self.lock();
        state.last_counts = Some(counts);
        state.cached = Some(CachedTemplate {
            work: Arc::new(GivenWork::new(template, coinbase_branch, sent_whole)),
            gbt_status: status,
            transactions_updated,
            made_at_seconds: now.seconds(),
            served_despite_payments_until_seconds: Some(
                now.seconds().saturating_add(TEMPLATE_REUSE_SECONDS),
            ),
        });
        Ok(Some(scripts))
    }

    /// The template on `block`, which is about to stand on the last of `headers`, those of the active chain in the chunks
    /// that it shares, and may still be refused: made from
    /// memory alone, beside the validation, the mempool only read. `None` when the memory is not enough: the
    /// template is then made once the block is connected, as any other. `None` too when nobody waits for it any more.
    ///
    /// # Errors
    ///
    /// [`MiningError::Template`] when no template can be built.
    pub fn template_after_block(
        &self,
        headers: &ChunkedHeaders,
        block: &IdentifiedBlock,
        block_hash: BlockHash,
        asked: AskedAhead<'_>,
    ) -> Result<Option<PreparedTemplate>, MiningError> {
        let Some(shared) = self.mempool.as_ref().filter(|_| asked.awaited.is_awaited()) else {
            return Ok(None);
        };
        let height = height_after(headers);
        let mempool = shared.read_for_a_template();
        let after_block = mempool
            .after_block(block, height)
            .map_err(|fault| MiningError::Template(fault.to_string()))?;
        let header = block.block().header;
        let chain =
            ChainAfterBlock::new(self.parameters, headers, &after_block, header, block_hash);
        self.template_after(chain, &mempool, &after_block, asked)
    }

    /// [`MiningService::template_after_block`], from the short announcement of the block: `confirmed` are its transactions that
    /// the mempool holds. It is that very template when nothing else in the block spends what the mempool spends.
    ///
    /// # Errors
    ///
    /// [`MiningError::Template`] when no template can be built.
    pub fn template_after_announcement(
        &self,
        headers: &ChunkedHeaders,
        header: BlockHeader,
        confirmed: IdentifierSet<Txid>,
        asked: AskedAhead<'_>,
    ) -> Result<Option<PreparedTemplate>, MiningError> {
        let Some(shared) = self.mempool.as_ref().filter(|_| asked.awaited.is_awaited()) else {
            return Ok(None);
        };
        let height = height_after(headers);
        let mempool = shared.read_for_a_template();
        let after_block = mempool
            .after_confirmed(confirmed, height)
            .map_err(|fault| MiningError::Template(fault.to_string()))?;
        let block_hash = header.block_hash();
        let chain =
            ChainAfterBlock::new(self.parameters, headers, &after_block, header, block_hash);
        self.template_after(chain, &mempool, &after_block, asked)
    }

    /// The template on the last block of `chain`, which leaves `after_block` of `mempool`.
    fn template_after(
        &self,
        chain: ChainAfterBlock<'_>,
        mempool: &Mempool,
        after_block: &MempoolAfterBlock<'_>,
        asked: AskedAhead<'_>,
    ) -> Result<Option<PreparedTemplate>, MiningError> {
        let AskedAhead { now, awaited } = asked;
        let script_cache = mempool.script_cache();
        let while_awaited = WhileAwaited {
            source: after_block,
            awaited,
        };
        let source = self.without_the_youngest(&while_awaited, Some(mempool));
        let built = build_template(
            &chain,
            &source,
            &script_cache,
            &self.verifier,
            &template_request(now, self.assembler),
        );
        // Made of the first transactions alone when it was awaited no more: never given.
        if chain.has_unanswered() || !awaited.is_awaited() {
            return Ok(None);
        }
        let built = built.map_err(|error| MiningError::Template(error.to_string()))?;
        let status = gbt_status(&chain, BlockHeight::new(chain.tip().height))
            .map_err(|error| MiningError::Template(error.to_string()))?;
        let leaving_count = after_block.leaving_count();
        let updates_after_block = updates_once_left(mempool.transactions_updated(), leaving_count);
        let sent_whole = newest_transactions(mempool, &built.template, now);
        let work = self.work_of(built.template, built.coinbase_branch, sent_whole);
        Ok(Some(PreparedTemplate {
            work: Arc::new(work),
            gbt_status: status,
            leaving_count,
            transactions_updated: source.updates_taken_in(updates_after_block),
            made_at_seconds: now.seconds(),
            must_be_absent: chain.into_must_be_absent(),
        }))
    }

    fn build(
        &self,
        chain: &NodeTemplateChain<'_>,
        now: UnixTimeSeconds,
    ) -> Result<MadeOfTheMempool, MiningError> {
        self.build_with(chain, now, self.assembler)
    }

    fn build_with(
        &self,
        chain: &NodeTemplateChain<'_>,
        now: UnixTimeSeconds,
        options: AssemblerOptions,
    ) -> Result<MadeOfTheMempool, MiningError> {
        let guard = self.mempool.as_ref().map(SharedMempool::read);
        let mempool = guard.as_deref();
        let source = self.without_the_youngest(&mempool, mempool);
        // The coins the mempool's transactions spend are read from memory.
        let chain_with_coins = ChainWithMempoolCoins::new(chain, mempool);
        let request = template_request(now, options);
        let built = create_new_block_with(
            &chain_with_coins,
            &source,
            mempool,
            &self.verifier,
            &request,
        );
        let mut built = built.map_err(|error| match error {
            TemplateError::Invalid(error) => {
                let refused =
                    refused_payment(&chain_with_coins, &source, &self.verifier, &request, &error);
                invalid_template(&error, refused.as_deref())
            }
            TemplateError::ChainContext => {
                MiningError::Template("the chain state lacks an ancestor".to_owned())
            }
            TemplateError::Overflow => MiningError::Template("a sum overflowed".to_owned()),
            clock @ TemplateError::ClockOutOfRange { .. } => {
                MiningError::Template(clock.to_string())
            }
            TemplateError::InconsistentMempool(missing) => {
                MiningError::Template(missing.to_string())
            }
        })?;
        self.fit_to_the_chain(&mut built.template);
        self.check_version_asked_for(&built.template)?;
        if self.fee_rate_log == FeeRateLog::Written {
            log_fee_rates(&built.template);
        }
        let transactions_updated = mempool.map_or(0, Mempool::transactions_updated);
        Ok(MadeOfTheMempool {
            built,
            transactions_updated: source.updates_taken_in(transactions_updated),
        })
    }

    /// What a template made now takes of `source`, whose payments `mempool` holds.
    fn without_the_youngest<'source, Source>(
        &self,
        source: &'source Source,
        mempool: Option<&'source Mempool>,
    ) -> WithoutTheYoungest<'source, Source> {
        WithoutTheYoungest::new(source, mempool, self.young_payments, Instant::now())
    }

    /// What the miners are given of a template made elsewhere than in the thread that follows the chain.
    fn work_of(
        &self,
        mut template: BlockTemplate,
        coinbase_branch: Vec<Hash256>,
        sent_whole: Vec<usize>,
    ) -> GivenWork {
        self.fit_to_the_chain(&mut template);
        GivenWork::new(template, coinbase_branch, sent_whole)
    }

    /// What a chain made for tests changes in a template: the version its operator chose, and no witness, not even that
    /// of the coinbase, before the block from which witnesses are allowed.
    fn fit_to_the_chain(&self, template: &mut BlockTemplate) {
        if let Some(version) = self.block_version {
            template.header.version = version;
        }
        let takes_witnesses = template.height >= self.parameters.network.segwit_height();
        if let (false, Some(input)) = (takes_witnesses, template.coinbase.inputs.first_mut()) {
            input.witness = Witness::default();
        }
    }

    /// Refuses the version that the operator chose when the chain has retired it: a miner would work on a block that nobody takes.
    fn check_version_asked_for(&self, template: &BlockTemplate) -> Result<(), MiningError> {
        if self.block_version.is_none() {
            return Ok(());
        }
        check_minimum_version(&template.header, template.height, self.parameters.network).map_err(
            |violation| {
                let error = ValidityError::Header(HeaderCheckError::Invalid(violation));
                invalid_template(&error, None)
            },
        )
    }

    /// On the follower: a new template on the tip of `chain` at `now` with `options`, for the IPC
    /// interface.
    ///
    /// # Errors
    ///
    /// [`MiningError::Template`] when no template can be built, [`MiningError::CoinRead`] when a coin
    /// could not be read on the way.
    pub fn build_ipc_template(
        &self,
        chain: &NodeTemplateChain<'_>,
        now: UnixTimeSeconds,
        options: AssemblerOptions,
    ) -> Result<BlockTemplate, MiningError> {
        drop(self.lock_for_a_miner());
        let built = self.build_with(chain, now, options);
        if let Some(failure) = chain.read_failure() {
            return Err(MiningError::CoinRead(failure));
        }
        built.map(|made| made.built.template)
    }

    /// On the follower: what the tip of `chain` says of `block` with `checks`, without a lookup of the blocks the node knows.
    /// Its scripts are left to whoever asked ([`MiningService::judge_the_rest`]): the chain goes on meanwhile.
    #[must_use]
    pub fn check_on_the_chain(
        &self,
        chain: &NodeTemplateChain<'_>,
        block: Block,
        now: UnixTimeSeconds,
        checks: BlockChecks,
    ) -> ChainCheck {
        let checked = self
            .with_script_checkers(|scripts| check_on_the_chain(chain, block, now, scripts, checks));
        match chain.read_failure() {
            Some(reason) => ChainCheck::Judged(BlockCheckVerdict::not_judged(reason)),
            None => checked,
        }
    }

    /// On the thread of whoever asked, and on others when it takes long: the verdict on a block whose `check` the follower
    /// made. The transactions whose scripts pass are known from then on, for the block that is submitted after it was proposed.
    #[must_use]
    pub fn judge_the_rest(&self, check: ChainCheck) -> BlockCheckVerdict {
        let (block, scripts) = match check {
            ChainCheck::Judged(verdict) => return verdict,
            ChainCheck::ScriptsLeft { block, scripts } => (block, scripts),
        };
        let judged = judge_scripts(&block, &scripts, &self.verifier, self.script_threads);
        if judged.verdict == ProposalVerdict::Valid {
            self.note_scripts_passed(&scripts.wtxids_in(&block), scripts.rules());
        }
        judged
    }

    fn note_scripts_passed(&self, wtxids: &[Wtxid], rules: ScriptFlags) {
        let Some(mempool) = &self.mempool else {
            return;
        };
        let script_cache = mempool.read().shared_script_cache();
        let mut script_cache = script_cache.write();
        for wtxid in wtxids {
            script_cache.insert(*wtxid, rules);
        }
    }

    /// On the follower: `block` checked on the tip of `chain` with `checks`, as the IPC interface's
    /// `checkBlock` judges the block itself: no lookup of the blocks the node knows, unlike a
    /// proposal.
    #[must_use]
    pub fn check_block_with(
        &self,
        chain: &NodeTemplateChain<'_>,
        block: &Block,
        now: UnixTimeSeconds,
        checks: BlockChecks,
    ) -> BlockCheckVerdict {
        let verdict = self
            .with_script_checkers(|scripts| test_block_with(chain, block, now, scripts, checks));
        match chain.read_failure() {
            Some(reason) => BlockCheckVerdict::not_judged(reason),
            None => verdict,
        }
    }

    /// On the follower: `block` checked on the tip of `chain` without its proof of work, as
    /// `getblocktemplate` checks a proposal; the caller has already answered the blocks it knows
    /// (`duplicate`…).
    #[must_use]
    pub fn check_proposal(
        &self,
        chain: &NodeTemplateChain<'_>,
        block: &Block,
        now: UnixTimeSeconds,
    ) -> ProposalVerdict {
        self.check_block_with(chain, block, now, BlockChecks::PROPOSAL)
            .verdict
    }

    /// `check` given what runs the scripts: with the mempool's script execution cache, read under the mempool's lock, or an
    /// empty cache without a mempool.
    fn with_script_checkers<Checked>(
        &self,
        check: impl FnOnce(ScriptCheckers<'_>) -> Checked,
    ) -> Checked {
        let guard = self.mempool.as_ref().map(SharedMempool::read);
        let cache_guard = guard.as_deref().map(Mempool::script_cache);
        let without_mempool = ScriptExecutionCache::with_budget(0);
        let script_cache = cache_guard.as_deref().unwrap_or(&without_mempool);
        check(ScriptCheckers {
            verifier: &self.verifier,
            script_cache,
            thread_count: self.script_threads,
        })
    }

    /// The `getblocktemplate` result for the template kept.
    ///
    /// # Errors
    ///
    /// [`MiningError::NoTemplate`] before a template was built, and [`MiningError::Template`] when
    /// the bits cannot be worked out.
    pub fn template_json<Ancestry: HeaderAncestry + ?Sized>(
        &self,
        request: &TemplateRequest,
        ancestry: &Ancestry,
    ) -> Result<Vec<u8>, MiningError> {
        let (work, status, transactions_updated) = {
            let state = self.lock_for_a_miner();
            let cached = state.cached.as_ref().ok_or(MiningError::NoTemplate)?;
            (
                Arc::clone(&cached.work),
                cached.gbt_status.clone(),
                cached.transactions_updated,
            )
        };
        let header = self.updated_header(work.template(), request.now, ancestry)?;
        let mut answered = work.template().clone();
        answered.header = header;
        let client_rules: Vec<&str> = request.client_rules.iter().map(String::as_str).collect();
        let context = ResponseContext {
            gbt_status: &status,
            client_rules: &client_rules,
            transactions_updated,
            current_time: i64::from(header.time),
        };
        let fields = ChainTemplateFields {
            signet_challenge: self.chain.parameters().signet_challenge(),
        };
        let mut json = JsonWriter::with_capacity(TEMPLATE_JSON_CAPACITY_BYTES);
        write_template_result(&mut json, &answered, &context, fields);
        Ok(json.into_bytes())
    }

    /// The `getblocktemplate` result for the template kept, for a client that asked for the branch of the coinbase instead of
    /// the transactions: the node keeps those until the block comes back ([`MiningService::given_work`]).
    ///
    /// # Errors
    ///
    /// Those of [`MiningService::template_json`].
    pub fn work_json<Ancestry: HeaderAncestry + ?Sized>(
        &self,
        request: &TemplateRequest,
        ancestry: &Ancestry,
    ) -> Result<Vec<u8>, MiningError> {
        let (work, work_id, status, transactions_updated) = {
            let mut state = self.lock_for_a_miner();
            let state = &mut *state;
            let cached = state.cached.as_ref().ok_or(MiningError::NoTemplate)?;
            (
                Arc::clone(&cached.work),
                state.given.give(&cached.work),
                cached.gbt_status.clone(),
                cached.transactions_updated,
            )
        };
        let template = work.template();
        let header = self.updated_header(template, request.now, ancestry)?;
        // Without the thousands of transactions, which the answer does not name.
        let answered = BlockTemplate {
            header,
            transactions: Vec::new(),
            coinbase: template.coinbase.clone(),
            witness_commitment_script: template.witness_commitment_script.clone(),
            ..*template
        };
        let client_rules: Vec<&str> = request.client_rules.iter().map(String::as_str).collect();
        let context = ResponseContext {
            gbt_status: &status,
            client_rules: &client_rules,
            transactions_updated,
            current_time: i64::from(header.time),
        };
        let fields = ChainTemplateFields {
            signet_challenge: self.chain.parameters().signet_challenge(),
        };
        let kept = KeptTransactions {
            work_id: &work_id.to_string(),
            coinbase_branch: work.coinbase_branch(),
            transaction_count: template.transactions.len(),
        };
        let mut json = JsonWriter::with_capacity(WORK_JSON_CAPACITY_BYTES);
        write_work_result(&mut json, &answered, &context, fields, kept);
        Ok(json.into_bytes())
    }

    /// The work given as `work_id`, unless the node has let it go.
    #[must_use]
    pub fn given_work(&self, work_id: WorkId) -> Option<Arc<GivenWork>> {
        self.lock().given.find(work_id)
    }

    /// How many miners wait for the next block, for the tests.
    #[cfg(test)]
    pub(crate) fn waiting_miner_count(&self) -> usize {
        self.waiting_miners.load(Ordering::Acquire)
    }

    /// The template kept, for the tests.
    #[cfg(test)]
    pub(crate) fn last_work(&self) -> Option<Arc<GivenWork>> {
        let state = self.lock();
        state.cached.as_ref().map(|cached| Arc::clone(&cached.work))
    }

    /// The later of the header's time and of the clock or the minimum time; the bits again when
    /// minimum-difficulty blocks are allowed.
    fn updated_header<Ancestry: HeaderAncestry + ?Sized>(
        &self,
        template: &BlockTemplate,
        now: UnixTimeSeconds,
        ancestry: &Ancestry,
    ) -> Result<BlockHeader, MiningError> {
        let mut header = template.header;
        let new_time = now.seconds().max(template.minimum_time.seconds());
        let new_time = u32::try_from(new_time)
            .map_err(|_overflow| MiningError::Template("the clock is past 2106".to_owned()))?;
        // A clock moved back by hand is believed: the template was made ahead, at a time that is not any more.
        let is_time_chosen = crate::clock::time_set_by_hand().is_some();
        header.time = if is_time_chosen {
            new_time
        } else {
            header.time.max(new_time)
        };
        let network = self.parameters.network;
        match network.minimum_difficulty_blocks() {
            MinimumDifficultyBlocks::Forbidden => {}
            MinimumDifficultyBlocks::AllowedAfterTwiceTheSpacing => {
                let parent_height = BlockHeight::new(template.height.value().saturating_sub(1));
                let context = HeaderContext {
                    network,
                    parent_height,
                    ancestry,
                    current_time: now,
                };
                header.bits = bitcoin2050_consensus::expected_bits(header.time, &context)
                    .map_err(|error| MiningError::Template(format!("the next target: {error}")))?;
            }
        }
        Ok(header)
    }
}

/// Writes what each payment of `template` pays by weight, as miners who sort them by hand want it.
fn log_fee_rates(template: &BlockTemplate) {
    for entry in &template.transactions {
        let size_vbytes = entry.weight.value().div_ceil(WITNESS_SCALE_FACTOR);
        let fee_rate = FeeRate::from_fee_and_size(
            i64::try_from(entry.fee.value()).unwrap_or(i64::MAX),
            i64::try_from(size_vbytes).unwrap_or(i64::MAX),
        );
        crate::log_info!("fee rate {fee_rate} txid {}", entry.identifiers.txid);
    }
}

/// The clock, in seconds since 1970, as `NodeClock::now()` gives it.
#[must_use]
pub fn clock_now() -> UnixTimeSeconds {
    UnixTimeSeconds::new(crate::clock::signed_unix_seconds())
}

/// The update counter of a mempool at `transactions_updated` once a block has taken `leaving_count` transactions out of it: one
/// for each, and one for the new tip.
pub(crate) fn updates_once_left(transactions_updated: u64, leaving_count: usize) -> u64 {
    let leaving_count = u64::try_from(leaving_count).unwrap_or(u64::MAX);
    transactions_updated
        .saturating_add(leaving_count)
        .saturating_add(1)
}

#[cfg(test)]
mod after_block_tests;
#[cfg(test)]
mod beside_tests;
#[cfg(test)]
mod refused_template_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod two_part_check_tests;
