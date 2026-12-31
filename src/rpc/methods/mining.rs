//! The `mining` methods: the template by the `block-template` crate's path ([`crate::mining`]), the
//! long poll that returns as soon as the tip moves, and blocks submitted to the follower.

use std::time::Duration;

use bitcoin2050_block_template::coinbase::WITNESS_RESERVED_VALUE;
use bitcoin2050_block_template::minimum_time_after;
use bitcoin2050_block_template::template_json::target_hex;
use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderAncestry, HeaderContext, UnixTimeSeconds,
};
use bitcoin2050_primitives::{
    Block, BlockHash, ByteReader, Hash256, OutPoint, TransactionEncoding, Witness,
};
use bitcoin2050_validation::check::WITNESS_COMMITMENT_HEADER;
use serde_json::Value;

use super::found_block::give_block;
use super::generate::block_limits;
use super::hash_rate::{DEFAULT_LOOKUP_BLOCKS, hashes_per_second};
use super::mining_work::{MERKLE_BRANCH_CAPABILITY, named_work_id, submit_solution};
use super::{now_seconds, require_tip, shutting_down, warmup_of, warnings_of};
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::header_rules::network_parameters_of;
use crate::mining::parameters::is_test_chain;
use crate::mining::proposal::ProposalVerdict;
use crate::mining::{MadeBeside, MiningService, TemplateRequest, clock_now};
use crate::receipt_check::{ReceivedCopy, decode_submitted_block};
use crate::rpc::answers::{Answer, NOTHING, amount, hex, list, map, number, object, text, time};
use crate::rpc::coin_lookups::confirmed_coins;
use crate::rpc::json::{Json, JsonObject, decode_hex, hex_string};
use crate::rpc::params::{ParamSpec, ParamType, parse_hash, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::WARNINGS;
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::difficulty_of;
use crate::services::chain_view::{ChainEntry, PublishedChain};
use crate::services::requests::{LocalRequest, SubmitVerdict};
use crate::settings::CLIENT_NAME;
use crate::solution_relay::FoundHere;

/// The rule every template request must name.
const SEGWIT_RULE: &str = "segwit";
/// The rule a template request names on a signet.
const SIGNET_RULE: &str = "signet";
/// The modes of `getblocktemplate` (BIP22, BIP23).
const TEMPLATE_MODE: &str = "template";
const PROPOSAL_MODE: &str = "proposal";
/// The long poll checks the mempool after one minute, then every ten seconds.
const LONG_POLL_FIRST_CHECK: Duration = Duration::from_secs(60);
const LONG_POLL_LATER_CHECKS: Duration = Duration::from_secs(10);
/// Hexadecimal digits of the tip hash at the start of a `longpollid`.
const LONG_POLL_HASH_DIGITS: usize = 64;
/// The smallest script that can hold a witness commitment.
const MINIMUM_WITNESS_COMMITMENT_BYTES: usize = 38;

/// What a template is asked with (BIP22, BIP23).
const TEMPLATE_REQUEST: [ParamSpec; 5] = [
    ParamSpec::optional(
        "mode",
        ParamType::String,
        "\"template\", or \"proposal\" to have a block judged; \"template\" when it is left out.",
    ),
    ParamSpec::optional(
        "capabilities",
        ParamType::List(shared_params::TEXTS),
        "What the miner can do: \"longpoll\", \"coinbasevalue\", \"proposal\", \"serverlist\", \"workid\", \"merklebranch\".",
    ),
    ParamSpec::required(
        "rules",
        ParamType::List(shared_params::TEXTS),
        "The rules that the miner follows: \"segwit\" at least.",
    ),
    ParamSpec::optional(
        "longpollid",
        ParamType::String,
        "The one of the last template: the answer waits until another is better.",
    ),
    ParamSpec::optional(
        "data",
        ParamType::Hex,
        "The block to judge, with the mode \"proposal\".",
    ),
];
const GETBLOCKTEMPLATE_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "template_request",
    ParamType::Object(&TEMPLATE_REQUEST),
    "Format of the template: {\"rules\": [\"segwit\"]}, with \"mode\" and \"longpollid\". With \"capabilities\": [\"merklebranch\"], the branch of the coinbase comes instead of the transactions, with a \"workid\" to submit the block under",
)];
const SUBMITBLOCK_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "hexdata",
        ParamType::Hex,
        "The block, in hexadecimal.",
    ),
    ParamSpec::optional(
        "dummy",
        ParamType::UncheckedText,
        "No longer used (BIP22), but for {\"workid\": \"...\"}, given with the header and the coinbase alone of a block of that work.",
    ).or_else_told("nothing"),
];
const NO_PARAMS: [ParamSpec; 0] = [];

/// A block to make, up to its transactions.
const HEAD_OF_A_TEMPLATE: &[Answer] = &[
    number("version", "The version to give to the block."),
    list(
        "rules",
        &[text("", "")],
        "The changes of the rules that the block is under.",
    ),
    map(
        "vbavailable",
        &number("", ""),
        "The changes of the rules that miners may signal.",
    ),
    list(
        "capabilities",
        &[text("", "")],
        "What the node offers to the miners.",
    ),
    number("vbrequired", "The bits that the version must have."),
    text("previousblockhash", "The block before it."),
];
const TRANSACTIONS_OF_A_TEMPLATE: &[Answer] = &[list(
    "transactions",
    &[object(
        "",
        &[&[
            hex("data", "The transaction in hexadecimal."),
            hex("txid", "The identifier of the transaction."),
            hex("hash", "The transaction with its witnesses."),
            list(
                "depends",
                &[number("", "")],
                "The places, from 1, of the transactions of this list that it spends.",
            ),
            number("fee", "The fee, in satoshis."),
            number("sigops", "How many signature checks it costs."),
            number("weight", "The weight."),
        ]],
        "",
    )],
    "The transactions.",
)];
/// What stands in the place of the transactions, for a miner who asks for the branch alone.
const BRANCH_OF_A_TEMPLATE: &[Answer] = &[
    text(
        "workid",
        "What to give back to submitblock with the block found.",
    ),
    list(
        "merklebranch",
        &[hex("", "")],
        "What the coinbase is hashed with, one after the other, up to the root.",
    ),
    number("transactioncount", "How many transactions the block has."),
    number("fees", "Their fees together, in satoshis."),
];
/// A block to make, after its transactions.
const TAIL_OF_A_TEMPLATE: &[Answer] = &[
    map(
        "coinbaseaux",
        &hex("", ""),
        "What the coinbase must carry besides.",
    ),
    number(
        "coinbasevalue",
        "The most that the coinbase may pay, fees included, in satoshis.",
    ),
    text(
        "longpollid",
        "What to give to getblocktemplate for it to answer at the next change.",
    ),
    text(
        "target",
        "The number that the hash of a block may not pass.",
    ),
    time("mintime", "The earliest time that the block may have."),
    list(
        "mutable",
        &[text("", "")],
        "What the miner may change in the block.",
    ),
    hex("noncerange", "The numbers that the miner may try."),
    number("sigoplimit", "The most signature checks in a block."),
    number("sizelimit", "The most bytes in a block."),
    number("weightlimit", "The most weight in a block.").if_any(),
    time("curtime", "The time to give to the block."),
    text("bits", "The target in its short form."),
    number("height", "The height of the block to make."),
    hex(
        "signet_challenge",
        "The script that each block of the signet must satisfy.",
    )
    .if_any(),
    hex(
        "default_witness_commitment",
        "The commitment to the witnesses, for the block as it is given.",
    )
    .if_any(),
];

const GETBLOCKTEMPLATE_ANSWERS: &[Answer] = &[
    NOTHING.when("the block proposed is good"),
    text("", "What is wrong with the block (BIP22).").when("the block proposed is not"),
    object(
        "",
        &[
            HEAD_OF_A_TEMPLATE,
            TRANSACTIONS_OF_A_TEMPLATE,
            TAIL_OF_A_TEMPLATE,
        ],
        "",
    )
    .when("a block is asked for"),
    object(
        "",
        &[HEAD_OF_A_TEMPLATE, BRANCH_OF_A_TEMPLATE, TAIL_OF_A_TEMPLATE],
        "",
    )
    .when("a block is asked for with the capability \"merklebranch\""),
];

const SUBMITBLOCK_ANSWERS: &[Answer] = &[
    NOTHING.when("the block is taken"),
    text("", "What is wrong with the block (BIP22).").when("it is not"),
];

const GETMININGINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("blocks", "The height of the chain."),
        hex("bestblockhash", "The last block of the chain."),
        number(
            "currentblockweight",
            "The weight of the last block made here.",
        )
        .if_any(),
        number(
            "currentblocktx",
            "How many payments the last block made here has.",
        )
        .if_any(),
        hex("bits", "The target in its short form."),
        number(
            "difficulty",
            "How many times harder than the easiest block it is.",
        ),
        hex(
            "target",
            "The number that the hash of a block may not pass.",
        ),
        number(
            "networkhashps",
            "How many hashes the whole network calculates each second.",
        ),
        number("pooledtx", "How many payments wait in the mempool."),
        amount(
            "blockmintxfee",
            "The least fee rate that a block made here takes, in BTC/kvB.",
        ),
        text(
            "chain",
            "The network: main, test, testnet4, signet or regtest.",
        ),
        hex(
            "signet_challenge",
            "The script that each block of the signet must satisfy.",
        )
        .if_any(),
        object(
            "next",
            &[&[
                number("height", "The height of the block to come."),
                hex("bits", "The target in its short form."),
                number(
                    "difficulty",
                    "How many times harder than the easiest block it is.",
                ),
                hex(
                    "target",
                    "The number that the hash of a block may not pass.",
                ),
            ]],
            "The block to come.",
        ),
        WARNINGS,
    ]],
    "",
)];

/// The methods of this category.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getblocktemplate",
        category: Category::Mining,
        params: &GETBLOCKTEMPLATE_PARAMS,
        answers: GETBLOCKTEMPLATE_ANSWERS,
        summary: "Returns data needed to construct a block to work on (BIP22, BIP23, BIP9, BIP145).",
        handler: getblocktemplate,
    },
    MethodSpec {
        name: "submitblock",
        category: Category::Mining,
        params: &SUBMITBLOCK_PARAMS,
        answers: SUBMITBLOCK_ANSWERS,
        summary: "Attempts to submit new block to network (BIP22).",
        handler: submitblock,
    },
    MethodSpec {
        name: "getmininginfo",
        category: Category::Mining,
        params: &NO_PARAMS,
        answers: GETMININGINFO_ANSWERS,
        summary: "Tells what a miner wants to know.",
        handler: getmininginfo,
    },
];

/// What a `getblocktemplate` request asks.
enum TemplateMode {
    /// `template`: a template, after a long poll when one is asked.
    Template(ParsedTemplateRequest),
    /// `proposal` (BIP23): the verdict on a block.
    Proposal {
        /// The block's bytes, hexadecimal.
        block_hex: String,
    },
}

/// What a template request asks.
struct ParsedTemplateRequest {
    long_poll: Option<Value>,
    client_rules: Vec<String>,
    transactions: TransactionsAsked,
}

/// What a client wants of the transactions of its template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionsAsked {
    /// Each one: what every client gets that asks for nothing else.
    Listed,
    /// The branch of the coinbase: the node keeps them.
    BranchOfTheCoinbase,
}

/// What `capabilities`, a list of BIP22, asks: anything the node does not know is ignored.
fn transactions_asked(capabilities: Option<&Value>) -> TransactionsAsked {
    let Some(Value::Array(capabilities)) = capabilities else {
        return TransactionsAsked::Listed;
    };
    let wants_the_branch = capabilities
        .iter()
        .any(|capability| capability == MERKLE_BRANCH_CAPABILITY);
    if wants_the_branch {
        TransactionsAsked::BranchOfTheCoinbase
    } else {
        TransactionsAsked::Listed
    }
}

fn parse_template_request(scope: &CallScope<'_>) -> Result<TemplateMode, RpcError> {
    let mut parsed = ParsedTemplateRequest {
        long_poll: None,
        client_rules: Vec::new(),
        transactions: TransactionsAsked::Listed,
    };
    let Some(Value::Object(request)) = scope.params.get(0) else {
        return Ok(TemplateMode::Template(parsed));
    };
    let mode = match request.get("mode") {
        None | Some(Value::Null) => TEMPLATE_MODE,
        Some(Value::String(mode)) => mode.as_str(),
        Some(_) => return Err(invalid_mode()),
    };
    if mode == PROPOSAL_MODE {
        let Some(Value::String(block_hex)) = request.get("data") else {
            return Err(RpcError::new(
                RpcErrorCode::TypeError,
                "Missing data String key for proposal",
            ));
        };
        return Ok(TemplateMode::Proposal {
            block_hex: block_hex.clone(),
        });
    }
    if let Some(Value::Array(rules)) = request.get("rules") {
        for rule in rules {
            let Value::String(rule) = rule else {
                return Err(type_error(rule, "string"));
            };
            parsed.client_rules.push(rule.clone());
        }
    }
    if mode != TEMPLATE_MODE {
        return Err(invalid_mode());
    }
    parsed.transactions = transactions_asked(request.get("capabilities"));
    parsed.long_poll = request
        .get("longpollid")
        .filter(|value| !value.is_null())
        .cloned();
    Ok(TemplateMode::Template(parsed))
}

fn invalid_mode() -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, "Invalid mode")
}

fn getblocktemplate(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let mode = parse_template_request(scope)?;
    let mining = scope.context.mining.as_ref().ok_or_else(|| {
        RpcError::new(
            RpcErrorCode::MiscError,
            "this node runs without its mining service",
        )
    })?;
    match mode {
        TemplateMode::Proposal { block_hex } => propose_block(scope, &block_hex),
        TemplateMode::Template(request) => serve_template(scope, mining, request),
    }
}

/// `getblocktemplate` in `template` mode.
fn serve_template(
    scope: &CallScope<'_>,
    mining: &MiningService,
    request: ParsedTemplateRequest,
) -> Result<Json, RpcError> {
    let chain_name = scope.context.chain_name();
    if is_test_chain(chain_name) {
        let started = scope.context.requests.wait_for_a_start_alone();
        started.map_err(warmup_of)?;
    } else {
        require_connected_and_synced(scope)?;
    }
    let mut tip = require_tip(scope.context)?;
    if let Some(long_poll) = &request.long_poll {
        wait_for_long_poll(scope, long_poll, tip.block_hash, mining)?;
        tip = require_tip(scope.context)?;
    }
    check_client_rules(chain_name, &request.client_rules)?;
    let now = clock_now();
    mining.wait_for_template_on_its_way(&tip.block_hash);
    if matches!(request.transactions, TransactionsAsked::BranchOfTheCoinbase) {
        mining.let_go_of_what_is_old_for_a_pool(now);
    }
    if !mining.is_template_fresh(&tip.block_hash, now)
        && make_template_beside(scope, mining, now) == MadeBeside::LeftToTheFollower
    {
        let built = scope
            .context
            .requests
            .ask(|reply| LocalRequest::BlockTemplate { now, reply })
            .map_err(warmup_of)?;
        built.map_err(|error| RpcError::new(RpcErrorCode::MiscError, &error.to_string()))?;
    }
    let template_request = TemplateRequest {
        now,
        client_rules: request.client_rules,
    };
    let ancestry = PublishedAncestry {
        chain: &scope.context.chain,
    };
    let answer = match request.transactions {
        TransactionsAsked::Listed => mining.template_json(&template_request, &ancestry),
        TransactionsAsked::BranchOfTheCoinbase => mining.work_json(&template_request, &ancestry),
    };
    let bytes =
        answer.map_err(|error| RpcError::new(RpcErrorCode::MiscError, &error.to_string()))?;
    let text = String::from_utf8(bytes).map_err(|_not_text| {
        RpcError::new(RpcErrorCode::InternalError, "template JSON is not text")
    })?;
    Ok(Json::verbatim(text))
}

/// Makes the template here rather than on the thread that follows the chain, which has the next block to take.
fn make_template_beside(
    scope: &CallScope<'_>,
    mining: &MiningService,
    now: UnixTimeSeconds,
) -> MadeBeside {
    let are_absent = |outpoints: &[OutPoint]| {
        let coins = confirmed_coins(scope.context, outpoints);
        coins.is_ok_and(|coins| coins.iter().all(Option::is_none))
    };
    mining.make_template_beside(&scope.context.chain, now, are_absent)
}

/// On the mainnet, a node with no peer or in its initial download serves no template
fn require_connected_and_synced(scope: &CallScope<'_>) -> Result<(), RpcError> {
    // The follower keeps the count: a miner's template never waits for it to be free.
    let peer_count = if let Some(peer_count) = scope.context.chain.peer_count() {
        peer_count
    } else {
        let requests = &scope.context.requests;
        let peers = requests.ask(|reply| LocalRequest::Peers { reply });
        peers.map_err(warmup_of)?.len()
    };
    if peer_count == 0 {
        return Err(RpcError::new(
            RpcErrorCode::ClientNotConnected,
            &format!("{CLIENT_NAME} is not connected!"),
        ));
    }
    let tip = require_tip(scope.context)?;
    if scope.context.chain.is_catching_up(&tip) {
        return Err(RpcError::new(
            RpcErrorCode::ClientInInitialDownload,
            &format!("{CLIENT_NAME} is in initial sync and waiting for blocks..."),
        ));
    }
    Ok(())
}

/// A signet template needs the client to name `signet`, every template `segwit`.
fn check_client_rules(chain: ChainName, client_rules: &[String]) -> Result<(), RpcError> {
    let names = |rule: &str| client_rules.iter().any(|named| named == rule);
    if chain.is_signet() && !names(SIGNET_RULE) {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "getblocktemplate must be called with the signet rule set (call with {\"rules\": [\"segwit\", \"signet\"]})",
        ));
    }
    if !names(SEGWIT_RULE) {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})",
        ));
    }
    Ok(())
}

/// The block that `block_hex` starts with. What follows the block is ignored: software that adds a byte must not
/// lose its miner a block.
fn decode_proposal(block_hex: &str) -> Result<Block, RpcError> {
    let bytes = decode_hex(block_hex).ok_or_else(block_decode_failed)?;
    Block::decode(&mut ByteReader::new(&bytes)).map_err(|_not_a_block| block_decode_failed())
}

/// `getblocktemplate` in `proposal` mode: the block decoded, then judged by the follower, and the
/// verdict written as `BIP22ValidationResult` writes it.
fn propose_block(scope: &CallScope<'_>, block_hex: &str) -> Result<Json, RpcError> {
    let block = decode_proposal(block_hex)?;
    let now = clock_now();
    let mining = scope.context.mining.as_deref();
    let judged = scope
        .context
        .requests
        .judge_block(mining, |reply| LocalRequest::BlockProposal {
            block,
            now,
            reply,
        })
        .map_err(warmup_of)?;
    match judged.verdict {
        ProposalVerdict::Valid => Ok(Json::Null),
        ProposalVerdict::Duplicate => Ok(Json::string("duplicate")),
        ProposalVerdict::DuplicateInvalid => Ok(Json::string("duplicate-invalid")),
        ProposalVerdict::DuplicateInconclusive => Ok(Json::string("duplicate-inconclusive")),
        ProposalVerdict::Rejected { reason } => Ok(Json::String(reason)),
        ProposalVerdict::NotJudged { reason } => {
            Err(RpcError::new(RpcErrorCode::VerifyError, &reason))
        }
    }
}

/// BIP22's long poll: waits until the tip moves, or the mempool changed after a minute, then every
/// ten seconds.
fn wait_for_long_poll(
    scope: &CallScope<'_>,
    long_poll: &Value,
    tip: BlockHash,
    mining: &MiningService,
) -> Result<(), RpcError> {
    let (watched, updates_seen) = match long_poll {
        Value::String(text) => {
            let hash_text = text.get(..LONG_POLL_HASH_DIGITS).unwrap_or(text);
            let watched =
                BlockHash::from_hash(Hash256::from_bytes(parse_hash(hash_text, "longpollid")?));
            let counter_text = text.get(LONG_POLL_HASH_DIGITS..).unwrap_or_default();
            (watched, leading_number(counter_text))
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            (tip, mining.transactions_updated())
        }
    };
    let mut wait = LONG_POLL_FIRST_CHECK;
    let _waiting = mining.note_waiting_miner();
    loop {
        let reached = scope.context.chain.wait_tip_changed(&watched, Some(wait));
        // No tip is given when the node shuts down, on a signal as on `stop`.
        let Some(reached) = reached else {
            return Err(shutting_down());
        };
        if reached.block_hash != watched || mining.transactions_updated() != updates_seen {
            break;
        }
        if scope.context.is_stop_requested() {
            return Err(shutting_down());
        }
        wait = LONG_POLL_LATER_CHECKS;
    }
    Ok(())
}

/// The leading decimal digits, 0 when there are none.
fn leading_number(text: &str) -> u64 {
    let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or(0)
}

fn submitblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    if let Some(work_id) = named_work_id(scope) {
        return submit_solution(scope, scope.params.string(0)?, work_id);
    }
    let came_at = Instant::now();
    let copy = decode_submission(scope, scope.params.string(0)?)?;
    give_block(scope, came_at, FoundHere::Whole(copy))
}

/// The block that `block_hex` starts with, as the follower takes it, its coinbase given the reserved value it may
/// lack.
fn decode_submission(scope: &CallScope<'_>, block_hex: &str) -> Result<ReceivedCopy, RpcError> {
    let bytes = decode_hex(block_hex).ok_or_else(block_decode_failed)?;
    let copy = decode_submitted_block(bytes).map_err(|_not_a_block| block_decode_failed())?;
    let block = copy.decoded.block();
    if !lacks_witness_nonce(block) || !may_carry_witnesses(scope, block) {
        return Ok(copy);
    }
    let mut completed = block.clone();
    add_witness_nonce(&mut completed);
    let completed_bytes = completed.encode(TransactionEncoding::WithWitness);
    decode_submitted_block(completed_bytes).map_err(|_not_a_block| block_decode_failed())
}

fn block_decode_failed() -> RpcError {
    RpcError::new(RpcErrorCode::DeserializationError, "Block decode failed")
}

/// What `submitblock` answers for `verdict` (BIP22).
pub(super) fn submission_result(verdict: SubmitVerdict) -> Json {
    match verdict {
        SubmitVerdict::Accepted | SubmitVerdict::GoodBesideTheChain => Json::Null,
        SubmitVerdict::Duplicate => Json::string("duplicate"),
        SubmitVerdict::DuplicateInvalid => Json::string("duplicate-invalid"),
        SubmitVerdict::Inconclusive => Json::string("inconclusive"),
        SubmitVerdict::Rejected { reason } => Json::String(reason),
    }
}

/// Whether witnesses are allowed at the height of `block`: from the first one on, but on a chain made for tests.
fn may_carry_witnesses(scope: &CallScope<'_>, block: &Block) -> bool {
    let chain = &scope.context.chain;
    let Some(parent) = chain.entry_of(&block.header.previous_block_hash) else {
        return true;
    };
    let height = BlockHeight::new(parent.height.saturating_add(1));
    height >= chain.chain().parameters().consensus().segwit_height()
}

/// Whether `block` has a witness commitment and a coinbase that carries no witness.
fn lacks_witness_nonce(block: &Block) -> bool {
    let Some(coinbase) = block.transactions.first() else {
        return false;
    };
    let has_commitment = coinbase.outputs.iter().any(|output| {
        output.script_pubkey.len() >= MINIMUM_WITNESS_COMMITMENT_BYTES
            && output.script_pubkey.starts_with(&WITNESS_COMMITMENT_HEADER)
    });
    has_commitment && !coinbase.has_witness()
}

/// The coinbase of a block that lacks it gets the 32-byte reserved value; whether it changed.
fn add_witness_nonce(block: &mut Block) -> bool {
    if !lacks_witness_nonce(block) {
        return false;
    }
    let coinbase = block.transactions.first_mut();
    let Some(first_input) = coinbase.and_then(|coinbase| coinbase.inputs.first_mut()) else {
        return false;
    };
    first_input.witness = Witness::from_items(vec![WITNESS_RESERVED_VALUE.to_vec()]);
    true
}

/// The active chain's headers, as the consensus rules read an ancestry.
pub(crate) struct PublishedAncestry<'chain> {
    pub(crate) chain: &'chain PublishedChain,
}

impl HeaderAncestry for PublishedAncestry<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let entry = self.chain.active_at(height.value())?;
        Some(AncestorHeader::from_header(&entry.header))
    }
}

/// The target of the next block, at the later of the clock and the earliest time allowed.
pub(super) fn next_bits(scope: &CallScope<'_>, tip: &ChainEntry) -> Result<u32, RpcError> {
    let chain = &scope.context.chain;
    let network = network_parameters_of(scope.context.chain_name());
    let ancestry = PublishedAncestry { chain };
    let parent_height = BlockHeight::new(tip.height);
    let minimum_time = minimum_time_after(network, parent_height, &ancestry).map_err(|error| {
        RpcError::new(
            RpcErrorCode::InternalError,
            &format!("next minimum time: {error}"),
        )
    })?;
    let time = u32::try_from(now_seconds().max(minimum_time.seconds())).unwrap_or(u32::MAX);
    let context = HeaderContext {
        network,
        parent_height,
        ancestry: &ancestry,
        current_time: UnixTimeSeconds::new(now_seconds()),
    };
    bitcoin2050_consensus::expected_bits(time, &context).map_err(|error| {
        RpcError::new(
            RpcErrorCode::InternalError,
            &format!("next target: {error}"),
        )
    })
}

/// `-blockmintxfee`, in satoshis per 1,000 virtual bytes.
fn block_min_fee_rate(scope: &CallScope<'_>) -> i64 {
    let rate = block_limits(scope).min_fee_rate_sats_per_kilo_vbyte;
    i64::try_from(rate).unwrap_or(i64::MAX)
}

fn getmininginfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let tip = require_tip(scope.context)?;
    let mut object = JsonObject::new();
    object.push("blocks", Json::unsigned(u64::from(tip.height)));
    // The tip's hash beside its height and bits, read at once, for mining software
    object.push(
        "bestblockhash",
        Json::String(tip.block_hash.as_hash().to_display_hex()),
    );
    if let Some(counts) = scope
        .context
        .mining
        .as_ref()
        .and_then(|mining| mining.last_template_counts())
    {
        object.push("currentblockweight", Json::unsigned(counts.weight_units));
        object.push("currentblocktx", Json::unsigned(counts.transaction_count));
    }
    object.push("bits", Json::String(format!("{:08x}", tip.header.bits)));
    object.push("difficulty", Json::real(difficulty_of(tip.header.bits)));
    object.push("target", Json::String(target_hex(tip.header.bits)));
    object.push(
        "networkhashps",
        hashes_per_second(&scope.context.chain, &tip, DEFAULT_LOOKUP_BLOCKS),
    );
    let pooled = scope
        .context
        .mempool
        .as_ref()
        .map_or(0, |client| client.shared().transaction_count());
    object.push(
        "pooledtx",
        Json::unsigned(u64::try_from(pooled).unwrap_or(u64::MAX)),
    );
    object.push("blockmintxfee", Json::amount(block_min_fee_rate(scope)));
    object.push("chain", Json::string(scope.context.chain_name().text()));
    let bits = next_bits(scope, &tip)?;
    let mut next = JsonObject::new();
    next.push(
        "height",
        Json::unsigned(u64::from(tip.height).saturating_add(1)),
    );
    next.push("bits", Json::String(format!("{bits:08x}")));
    next.push("difficulty", Json::real(difficulty_of(bits)));
    next.push("target", Json::String(target_hex(bits)));
    object.push("next", Json::Object(next));
    if let Some(challenge) = scope.context.chain_name().parameters().signet_challenge() {
        object.push("signet_challenge", Json::String(hex_string(challenge)));
    }
    object.push("warnings", warnings_of(scope.context));
    Ok(Json::Object(object))
}

/// The bytes of `block` with its witnesses, for the tests.
#[cfg(test)]
fn encoded_size(block: &Block) -> usize {
    crate::rpc::transaction_json::block_size(block, TransactionEncoding::WithWitness)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::TryRecvError;

    use bitcoin2050_primitives::{SerializedAmount, TransactionOutput};
    use serde_json::json;

    use super::*;
    use crate::chain::ChainName;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::service::{SharedMempool, mempool_channel};
    use crate::mining::MiningService;
    use crate::peer_pool::PeerEvent;
    use crate::rpc::context::RpcContext;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;
    use crate::services::requests::CoinLookup;

    fn call(context: &RpcContext, method: &str, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    fn mining_context() -> RpcContext {
        let mut context = RpcContext::for_tests();
        context.mining =
            MiningService::at_genesis(ChainName::Regtest, None).map(std::sync::Arc::new);
        context
    }

    #[test]
    fn passing_a_template_on_the_genesis_block_is_served() {
        let context = mining_context();
        let template = call(&context, "getblocktemplate", json!([{"rules": ["segwit"]}]))
            .unwrap()
            .to_compact_string();
        let parsed: Value = serde_json::from_str(&template).unwrap();
        assert_eq!(parsed["height"], 1);
        assert_eq!(
            parsed["previousblockhash"],
            ChainName::Regtest
                .p2p_network()
                .genesis_block_hash()
                .as_hash()
                .to_display_hex()
        );
    }

    /// The thread that follows the chain has the next block to take: a template takes none of its time, but for the coins that
    /// an old rule has it look for on the test chains.
    #[test]
    fn derived_a_new_template_is_not_asked_of_the_follower() {
        let mut context = mining_context();
        let mempool = SharedMempool::new(Mempool::new(MempoolOptions::default()));
        context.mining = Some(std::sync::Arc::new(MiningService::new(
            ChainName::Regtest,
            Some(mempool),
        )));
        let (events_sender, events) = std::sync::mpsc::channel();
        context.requests.attach(events_sender);
        let follower = std::thread::spawn(move || {
            let mut other_requests = Vec::new();
            for event in events {
                let PeerEvent::Local(request) = event else {
                    continue;
                };
                if let LocalRequest::CoinLookup(CoinLookup::Several { outpoints, reply }) = *request
                {
                    reply.send(vec![None; outpoints.len()]).unwrap();
                } else {
                    other_requests.push(format!("{request:?}"));
                }
            }
            other_requests
        });

        let given = call(&context, "getblocktemplate", json!([{"rules": ["segwit"]}]));

        assert!(given.is_ok(), "{given:?}");
        drop(context);
        assert_eq!(follower.join().unwrap(), Vec::<String>::new());
    }

    #[test]
    fn breaking_a_request_without_segwit_or_with_a_bad_mode_is_refused() {
        let context = mining_context();
        let no_request = call(&context, "getblocktemplate", json!([])).unwrap_err();
        assert_eq!(no_request.code, RpcErrorCode::MiscError);
        let no_rules = call(&context, "getblocktemplate", json!([{}])).unwrap_err();
        assert_eq!(
            no_rules.message,
            "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})"
        );
        let bad_mode = call(&context, "getblocktemplate", json!([{"mode": "fast"}])).unwrap_err();
        assert_eq!(
            bad_mode,
            RpcError::new(RpcErrorCode::InvalidParameter, "Invalid mode")
        );
        let not_a_block = call(&context, "submitblock", json!(["00"])).unwrap_err();
        assert_eq!(
            not_a_block,
            RpcError::new(RpcErrorCode::DeserializationError, "Block decode failed")
        );
    }

    #[test]
    fn neutral_a_long_poll_on_another_tip_returns_at_once() {
        let context = mining_context();
        let other_tip = format!("{}{}", "11".repeat(32), 0);
        let template = call(
            &context,
            "getblocktemplate",
            json!([{"rules": ["segwit"], "longpollid": other_tip}]),
        );
        assert!(template.is_ok());
        assert_eq!(leading_number("12ab"), 12);
        assert_eq!(leading_number(""), 0);
    }

    /// A pool's long poll held when the node shuts down on a signal, which asks nothing of the
    /// interface itself, ends with the answer.
    #[test]
    fn breaking_a_long_poll_held_at_shutdown_ends_with_an_answer() {
        const WITHIN: Duration = Duration::from_secs(60);
        let context = mining_context();
        let tip_hash = context.chain.tip().unwrap().block_hash;
        let long_poll = format!("{}0", tip_hash.as_hash().to_display_hex());
        let chain = context.chain.clone();
        let (answers, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let request = json!([{"rules": ["segwit"], "longpollid": long_poll}]);
            answers.send(call(&context, "getblocktemplate", request))
        });

        chain.announce_shutdown();

        let refused = answer.recv_timeout(WITHIN).unwrap().unwrap_err();
        let expected = RpcError::new(RpcErrorCode::ClientNotConnected, "Shutting down");
        assert_eq!(refused, expected);
    }

    /// A pool asks at each new block, while that block still leaves the mempool: it does not wait for the end of it.
    #[test]
    fn passing_getmininginfo_is_answered_while_a_block_leaves_the_mempool() {
        const WITHIN: Duration = Duration::from_secs(60);
        const STAYING_COUNT: usize = 7;
        let mut context = mining_context();
        let shared = SharedMempool::new(Mempool::new(MempoolOptions::default()));
        let (client, _requests) = mempool_channel(shared.clone());
        context.mempool = Some(client);
        let leaving = shared.write();
        shared.foretell(leaving.transactions_updated() + 1, STAYING_COUNT);
        let (answers, answer) = std::sync::mpsc::channel();

        std::thread::spawn(move || answers.send(call(&context, "getmininginfo", json!([]))));
        let info = answer.recv_timeout(WITHIN);
        drop(leaving);

        let info: Value =
            serde_json::from_str(&info.unwrap().unwrap().to_compact_string()).unwrap();
        assert_eq!(info["pooledtx"], json!(STAYING_COUNT));
    }

    /// Every way to wait for the next block says so while it waits: its work, made ahead, is then kept for whoever waited.
    #[test]
    fn derived_whoever_waits_for_the_next_block_is_noted_until_the_answer() {
        const WITHIN: Duration = Duration::from_secs(60);
        let tip_hash = mining_context().chain.tip().unwrap().block_hash;
        let tip = tip_hash.as_hash().to_display_hex();
        let long_poll = json!([{"rules": ["segwit"], "longpollid": format!("{tip}0")}]);
        for (method, params) in [
            ("getblocktemplate", long_poll),
            ("waitforminingtip", json!([0, tip, true])),
            ("waitfornewblock", json!([0, tip])),
        ] {
            let context = mining_context();
            let mining = context.mining.clone().unwrap();
            let chain = context.chain.clone();
            let waiting = std::thread::spawn(move || call(&context, method, params));
            let started_at = Instant::now();
            while mining.waiting_miner_count() == 0 {
                assert!(started_at.elapsed() < WITHIN, "{method}: nobody is noted");
                std::thread::yield_now();
            }

            chain.announce_shutdown();
            // The last one answers with the tip it knows, the others say that the node stops.
            drop(waiting.join().unwrap());

            assert_eq!(mining.waiting_miner_count(), 0, "{method}");
        }
    }

    /// What `submitblock` gives the follower of `block_hex`, and what it answers once the follower accepts it.
    fn given_to_the_follower(block_hex: &str) -> (ReceivedCopy, Result<Json, RpcError>) {
        let context = mining_context();
        let (events_sender, events) = std::sync::mpsc::channel();
        context.requests.attach(events_sender);
        std::thread::scope(|threads| {
            let answer = threads.spawn(|| call(&context, "submitblock", json!([block_hex])));
            let Ok(PeerEvent::Local(request)) = events.recv() else {
                panic!("nothing was asked of the follower");
            };
            let LocalRequest::SubmitBlock { copy, reply, .. } = *request else {
                panic!("another request: {request:?}");
            };
            reply.send(SubmitVerdict::Accepted).unwrap();
            (copy, answer.join().unwrap())
        })
    }

    /// The follower has the block as it validates it: nothing is left for it to decode or to hash.
    #[test]
    fn passing_a_block_submitted_reaches_the_follower_decoded() {
        let with_a_byte_more = format!("{REGTEST_GENESIS_HEX}00");

        let (copy, answer) = given_to_the_follower(&with_a_byte_more);

        assert_eq!(answer, Ok(Json::Null));
        assert_eq!(copy.bytes, decode_hex(REGTEST_GENESIS_HEX).unwrap());
        let block = Block::decode_exact(&copy.bytes).unwrap();
        assert_eq!(copy.decoded.block(), &block);
        let identifiers = copy.decoded.identifiers();
        let txids: Vec<_> = identifiers.iter().map(|known| known.txid).collect();
        assert_eq!(txids, [block.transactions[0].txid()]);
    }

    #[test]
    fn breaking_what_is_no_block_never_reaches_the_follower() {
        let context = mining_context();
        let (events_sender, events) = std::sync::mpsc::channel();
        context.requests.attach(events_sender);

        for not_a_block in ["00", &REGTEST_GENESIS_HEX[..200]] {
            let refused = call(&context, "submitblock", json!([not_a_block])).unwrap_err();

            assert_eq!(refused.code, RpcErrorCode::DeserializationError);
            assert_eq!(refused.message, "Block decode failed");
        }
        assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    }

    /// The value that its miner left out is in the bytes that go to the disk as in the block that is validated.
    #[test]
    fn derived_the_value_added_to_a_block_is_in_its_bytes_and_in_the_block() {
        let lacking = genesis_with_a_commitment();
        let lacking_hex = hex_string(&lacking.encode(TransactionEncoding::WithWitness));

        let (copy, _answer) = given_to_the_follower(&lacking_hex);

        let mut completed = lacking;
        assert!(add_witness_nonce(&mut completed));
        assert_eq!(copy.decoded.block(), &completed);
        assert_eq!(
            copy.bytes,
            completed.encode(TransactionEncoding::WithWitness)
        );
    }

    /// The first block of the test chain, whose coinbase commits to witnesses and carries none.
    fn genesis_with_a_commitment() -> Block {
        let mut block = Block::decode_exact(&decode_hex(REGTEST_GENESIS_HEX).unwrap()).unwrap();
        let commitment = [WITNESS_COMMITMENT_HEADER.as_slice(), &[0; 32]].concat();
        block.transactions[0].outputs.push(TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: commitment.into(),
        });
        block
    }

    #[test]
    fn inverse_a_block_without_witness_gets_the_reserved_value_once() {
        let genesis_block = Block::decode_exact(&decode_hex(REGTEST_GENESIS_HEX).unwrap()).unwrap();
        let mut block = genesis_with_a_commitment();
        assert!(add_witness_nonce(&mut block));
        assert!(!add_witness_nonce(&mut block));
        assert!(!add_witness_nonce(&mut genesis_block.clone()));
        assert!(encoded_size(&block) > encoded_size(&genesis_block));
    }

    #[test]
    fn derived_mining_info_names_the_next_block() {
        let context = mining_context();
        let info = call(&context, "getmininginfo", json!([]))
            .unwrap()
            .to_compact_string();
        // The tip's hash comes after the height.
        assert!(info.starts_with(
            "{\"blocks\":0,\"bestblockhash\":\"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206\",\"bits\":\"207fffff\""
        ));
        assert!(info.contains("\"next\":{\"height\":1,\"bits\":\"207fffff\""));
        assert!(info.contains(
            "\"networkhashps\":0,\"pooledtx\":0,\"blockmintxfee\":0.00000001,\"chain\":\"regtest\""
        ));
    }

    /// Regtest's genesis block.
    const REGTEST_GENESIS_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f20020000000101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";
}
