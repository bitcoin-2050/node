//! The `blockchain` methods: the tip, the blocks and headers by height or hash, the tips of the
//! block tree, and the UTXO set.

use std::ops::ControlFlow;

use bitcoin2050_block_template::template_json::target_hex;
use bitcoin2050_primitives::{Block, BlockHash, Hash256, OutPoint, Txid};
use bitcoin2050_utxo_store::{Coin, EngineError};

use super::{
    StoredData, bring_block_back, chain_entry_of, check_block_data_availability, no_mempool,
    refresh_off_chain_headers, require_tip, warnings_of,
};
use crate::chain::ChainName;
use crate::coin_walk::WalkUntilStop;
use crate::rpc::answers::{
    Answer, NOTHING, amount, boolean, hex, list, number, object, text, time,
};
use crate::rpc::coin_lookups::confirmed_coin_at_tip;
use crate::rpc::coin_stats::CoinSetWalk;
use crate::rpc::context::RpcContext;
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::methods::chainstates::background_validation_json;
use crate::rpc::params::{BooleanVerbosity, ParamSpec, ParamType, integer_out_of_range};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::{
    HEAD_OF_A_BLOCK, TAIL_OF_A_BLOCK, TRANSACTION_OF_A_BLOCK, TRANSACTION_WITH_COINS, WARNINGS,
};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::{
    BlockTransactions, TransactionDetail, block_json, difficulty_of, header_json,
    script_pubkey_json, spent_coins_by_transaction,
};
use crate::services::chain_view::{
    ChainEntry, ChainPlace, OffChainStatus, PruneMode, PublishedChain, ReadFailure,
};
use crate::services::requests::{
    CoinSetHashType, CoinSetSnapshot, CoinSetStatistics, CoinSetUnavailable,
};
use crate::snapshot_load::{pinned_chain_transaction_count, reading_threads};

/// Within this of the clock, the verification progress counts by height (two hours).
const RECENT_TIP_SECONDS: i64 = 2 * 60 * 60;
/// The target spacing of blocks (ten minutes).
const TARGET_SPACING_SECONDS: i64 = 600;

/// Transactions and their rate at a known time.
#[derive(Debug, Clone, Copy)]
struct ChainTransactionData {
    time_seconds: i64,
    transaction_count: u64,
    transactions_per_second: f64,
}

fn chain_transaction_data(chain: ChainName) -> ChainTransactionData {
    match chain {
        // The mainnet's.
        ChainName::Mainnet => ChainTransactionData {
            time_seconds: 1_788_925_573,
            transaction_count: 1_434_982_600,
            transactions_per_second: 7.851_784_479_579_372,
        },
        // The default signet's.
        ChainName::Signet => ChainTransactionData {
            time_seconds: 1_788_925_860,
            transaction_count: 32_273_793,
            transactions_per_second: 0.397_756_611_450_567_3,
        },
        ChainName::OwnSignet(own_signet) if own_signet.is_the_default_chain() => {
            chain_transaction_data(ChainName::Signet)
        }
        // Nothing is known beforehand of another signet, nor of a chain of one's own.
        ChainName::OwnSignet(_) | ChainName::Own(_) => ChainTransactionData {
            time_seconds: 0,
            transaction_count: 0,
            transactions_per_second: 0.0,
        },
        // Testnet3's.
        ChainName::Testnet3 => ChainTransactionData {
            time_seconds: 1_788_932_318,
            transaction_count: 536_748_780,
            transactions_per_second: 0.023_066_973_511_495_96,
        },
        // Testnet4's.
        ChainName::Testnet4 => ChainTransactionData {
            time_seconds: 1_788_932_739,
            transaction_count: 14_825_119,
            transactions_per_second: 0.114_825_017_134_474_8,
        },
        // A rate set "to make it testable".
        ChainName::Regtest | ChainName::TunedRegtest(_) => ChainTransactionData {
            time_seconds: 0,
            transaction_count: 0,
            transactions_per_second: 0.001,
        },
    }
}

const NO_PARAMS: [ParamSpec; 0] = [];
const GETBLOCKHASH_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "height",
    ParamType::Number,
    "The height index",
)];
const GETBLOCKHEADER_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("blockhash", ParamType::Hex, "The block hash"),
    ParamSpec::optional(
        "verbose",
        ParamType::Bool,
        "true for the members, false for the bytes in hexadecimal.",
    )
    .or_value("true"),
];
const GETBLOCK_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("blockhash", ParamType::Hex, "The block hash"),
    ParamSpec::optional(
        "verbosity|verbose",
        ParamType::Unchecked,
        "0 for the bytes in hexadecimal, 1 for the members, 2 to have each transaction too, 3 to have the outputs that they spend",
    ).or_value("1"),
];
const GETTXOUT_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("txid", ParamType::Hex, "The transaction id"),
    ParamSpec::required("n", ParamType::Number, "vout number"),
    ParamSpec::optional(
        "include_mempool",
        ParamType::Bool,
        "Whether the payments that wait for a block count too.",
    )
    .or_value("true"),
];
const GETTXOUTSETINFO_PARAMS: [ParamSpec; 3] = [
    ParamSpec::optional(
        "hash_type",
        ParamType::String,
        "'hash_serialized_3', 'muhash' or 'none'",
    )
    .or_value("\"hash_serialized_3\""),
    ParamSpec::optional(
        "hash_or_height",
        ParamType::NumberOrText,
        "The block after which the coins are counted, by its hash or its height; another than the last needs -coinstatsindex.",
    )
    .or_else_told("the last block"),
    ParamSpec::optional(
        "use_index",
        ParamType::Bool,
        "Whether the answer comes from -coinstatsindex, when the node keeps it.",
    )
    .or_value("true"),
];
const GETBLOCKCHAININFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text(
            "chain",
            "The network: main, test, testnet4, signet or regtest.",
        ),
        number("blocks", "The height of the chain."),
        number("headers", "How many headers are known."),
        text("bestblockhash", "The last block of the chain."),
        hex("bits", "The target in its short form."),
        hex(
            "target",
            "The number that the hash of a block may not pass.",
        ),
        number(
            "difficulty",
            "How many times harder than the easiest block it is.",
        ),
        time("time", "The time of the block."),
        time(
            "mediantime",
            "The time in the middle of those of the last eleven blocks.",
        ),
        number("verificationprogress", "How far the node is, from 0 to 1."),
        boolean(
            "initialblockdownload",
            "Whether the node is still far behind the others.",
        ),
        object(
            "backgroundvalidation",
            &[&[
                number(
                    "snapshotheight",
                    "The height of the snapshot: the history is validated up to there.",
                ),
                number("blocks", "The height of the chain."),
                text("bestblockhash", "The last block of the chain."),
                time(
                    "mediantime",
                    "The time in the middle of those of the last eleven blocks.",
                ),
                number("verificationprogress", "How far the node is, from 0 to 1."),
                hex(
                    "chainwork",
                    "The work of the chain up to there, in hexadecimal.",
                ),
            ]],
            "How far the history under a loaded snapshot is validated.",
        )
        .if_any(),
        hex(
            "chainwork",
            "The work of the chain up to there, in hexadecimal.",
        ),
        number("size_on_disk", "What the blocks take on the disk."),
        boolean("pruned", "Whether old blocks are deleted."),
        number("pruneheight", "The first block that is still whole.").if_any(),
        boolean(
            "automatic_pruning",
            "Whether the node deletes its old blocks by itself, when it may delete any.",
        )
        .if_any(),
        number(
            "prune_target_size",
            "How many bytes the blocks may take, when the node deletes its old ones by itself.",
        )
        .if_any(),
        hex(
            "signet_challenge",
            "The script that each block of the signet must satisfy.",
        )
        .if_any(),
        WARNINGS,
    ]],
    "",
)];

const GETBLOCKHEADER_ANSWERS: &[Answer] = &[
    object(
        "",
        &[&[
            hex("hash", "Its own hash."),
            number("confirmations", "How many blocks have confirmed it."),
            number("height", "Its height in the chain."),
            number("version", "The version."),
            hex("versionHex", "The same in hexadecimal."),
            hex("merkleroot", "The root of the tree of its transactions."),
            time("time", "The time of the block."),
            time(
                "mediantime",
                "The time in the middle of those of the last eleven blocks.",
            ),
            number("nonce", "The number that the miner sought."),
            hex("bits", "The target in its short form."),
            hex(
                "target",
                "The number that the hash of a block may not pass.",
            ),
            number(
                "difficulty",
                "How many times harder than the easiest block it is.",
            ),
            hex(
                "chainwork",
                "The work of the chain up to there, in hexadecimal.",
            ),
            number("nTx", "How many transactions it has."),
            hex("previousblockhash", "The block before it.").if_any(),
            hex("nextblockhash", "The block after it, if there is one.").if_any(),
        ]],
        "",
    )
    .when("verbose is true"),
    hex("", "The header, in hexadecimal.").when("verbose is false"),
];

const GETBLOCK_ANSWERS: &[Answer] = &[
    hex("", "The block, in hexadecimal.").when("verbosity is 0"),
    object(
        "",
        &[
            &HEAD_OF_A_BLOCK,
            &[list("tx", &[hex("", "")], "The transactions.")],
            &TAIL_OF_A_BLOCK,
        ],
        "",
    )
    .when("verbosity is 1"),
    object(
        "",
        &[
            &HEAD_OF_A_BLOCK,
            &[list(
                "tx",
                &[object("", TRANSACTION_OF_A_BLOCK, "")],
                "The transactions.",
            )],
            &TAIL_OF_A_BLOCK,
        ],
        "",
    )
    .when("verbosity is 2"),
    object(
        "",
        &[
            &HEAD_OF_A_BLOCK,
            &[list(
                "tx",
                &[object("", TRANSACTION_WITH_COINS, "")],
                "The transactions.",
            )],
            &TAIL_OF_A_BLOCK,
        ],
        "",
    )
    .when("verbosity is 3"),
];

const GETCHAINTIPS_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            number("height", "The height of its last block."),
            hex("hash", "Its last block."),
            number(
                "branchlen",
                "How many blocks it has that the best chain does not.",
            ),
            text(
                "status",
                "active, valid-fork, valid-headers, headers-only or invalid.",
            ),
        ]],
        "",
    )],
    "",
)];

const GETTXOUT_ANSWERS: &[Answer] = &[
    NOTHING.when("the output is not there, or is spent"),
    object(
        "",
        &[&[
            hex("bestblock", "The last block of the chain."),
            number("confirmations", "How many blocks have confirmed it."),
            amount("value", "The amount, in BTC."),
            object(
                "scriptPubKey",
                &[&[
                    text("asm", "The script in words."),
                    text("desc", "A descriptor of the script."),
                    hex("hex", "The bytes, in hexadecimal."),
                    text("type", "What kind it is."),
                    text("address", "The address.").if_any(),
                ]],
                "The script of the output.",
            ),
            boolean("coinbase", "Whether it is the reward of a miner."),
        ]],
        "",
    )
    .when("it is there"),
];

const GETTXOUTSETINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("height", "The height of the last block taken into account."),
        hex("bestblock", "The last block taken into account."),
        number("txouts", "How many coins there are."),
        number("bogosize", "A size that is the same in every node."),
        hex("hash_serialized_3", "The hash of all the coins.").if_any(),
        hex("muhash", "The same, whatever their order.").if_any(),
        number("transactions", "How many transactions still have a coin.").if_any(),
        number("disk_size", "What the coins take on the disk.").if_any(),
        amount("total_amount", "All the coins together, in BTC."),
        amount(
            "total_unspendable_amount",
            "The coins that nobody can spend any more, in BTC.",
        )
        .if_any(),
        object(
            "block_info",
            &[&[
                amount("prevout_spent", "What its payments spend, in BTC."),
                amount("coinbase", "What the miner took, in BTC."),
                amount("new_outputs_ex_coinbase", "What its payments give, in BTC."),
                amount("unspendable", "What nobody can spend any more, in BTC."),
                object(
                    "unspendables",
                    &[&[
                        amount("genesis_block", "The reward of the first block, in BTC."),
                        amount(
                            "bip30",
                            "Coins overwritten by a transaction of the same txid.",
                        ),
                        amount("scripts", "Coins paid to scripts that nobody satisfies."),
                        amount("unclaimed_rewards", "What miners could take and left."),
                    ]],
                    "What became impossible to spend, and how.",
                ),
            ]],
            "What the block at this height did to the coins.",
        )
        .if_any(),
    ]],
    "",
)];

/// The methods of this category.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getblockchaininfo",
        category: Category::Blockchain,
        params: &NO_PARAMS,
        answers: GETBLOCKCHAININFO_ANSWERS,
        summary: "Tells where the node is in the chain.",
        handler: getblockchaininfo,
    },
    MethodSpec {
        name: "getblockcount",
        category: Category::Blockchain,
        params: &NO_PARAMS,
        answers: &[number("", "The height of the best chain.")],
        summary: "Gives the height of the last block that the node validated on the best chain.",
        handler: getblockcount,
    },
    MethodSpec {
        name: "getbestblockhash",
        category: Category::Blockchain,
        params: &NO_PARAMS,
        answers: &[hex("", "The last block of the best chain.")],
        summary: "Gives the last block that the node validated on the best chain.",
        handler: getbestblockhash,
    },
    MethodSpec {
        name: "getblockhash",
        category: Category::Blockchain,
        params: &GETBLOCKHASH_PARAMS,
        answers: &[hex("", "The block at this height.")],
        summary: "Gives the block of the best chain at a height.",
        handler: getblockhash,
    },
    MethodSpec {
        name: "getblockheader",
        category: Category::Blockchain,
        params: &GETBLOCKHEADER_PARAMS,
        answers: GETBLOCKHEADER_ANSWERS,
        summary: "Returns the header of block 'hash', as an object or hex-encoded.",
        handler: getblockheader,
    },
    MethodSpec {
        name: "getblock",
        category: Category::Blockchain,
        params: &GETBLOCK_PARAMS,
        answers: GETBLOCK_ANSWERS,
        summary: "Returns block 'hash' hex-encoded (0), as an object (1), with its transactions (2), with their prevouts (3).",
        handler: getblock,
    },
    MethodSpec {
        name: "getchaintips",
        category: Category::Blockchain,
        params: &NO_PARAMS,
        answers: GETCHAINTIPS_ANSWERS,
        summary: "Gives the end of each branch that the node knows, the best chain included.",
        handler: getchaintips,
    },
    MethodSpec {
        name: "getdifficulty",
        category: Category::Blockchain,
        params: &NO_PARAMS,
        answers: &[number(
            "",
            "How many times harder than the easiest block the next one is.",
        )],
        summary: "Tells how many times harder a block is to find than the easiest one.",
        handler: getdifficulty,
    },
    MethodSpec {
        name: "gettxout",
        category: Category::Blockchain,
        params: &GETTXOUT_PARAMS,
        answers: GETTXOUT_ANSWERS,
        summary: "Gives an output, if nobody has spent it.",
        handler: gettxout,
    },
    MethodSpec {
        name: "gettxoutsetinfo",
        category: Category::Blockchain,
        params: &GETTXOUTSETINFO_PARAMS,
        answers: GETTXOUTSETINFO_ANSWERS,
        summary: "Counts the coins, and gives their hash when asked for one.",
        handler: super::coin_set::gettxoutsetinfo,
    },
];

pub(crate) fn display_hash(block_hash: &BlockHash) -> Json {
    Json::String(block_hash.as_hash().to_display_hex())
}

fn getblockcount(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let tip = require_tip(scope.context)?;
    Ok(Json::unsigned(u64::from(tip.height)))
}

fn getbestblockhash(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let tip = require_tip(scope.context)?;
    Ok(display_hash(&tip.block_hash))
}

fn getdifficulty(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let tip = require_tip(scope.context)?;
    Ok(Json::real(difficulty_of(tip.header.bits)))
}

fn getblockhash(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let height = scope.params.integer_or(0, 0)?;
    let out_of_range =
        || RpcError::new(RpcErrorCode::InvalidParameter, "Block height out of range");
    let height = u32::try_from(height).map_err(|_negative| out_of_range())?;
    let entry = scope
        .context
        .chain
        .active_at(height)
        .ok_or_else(out_of_range)?;
    Ok(display_hash(&entry.block_hash))
}

fn getblockheader(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let entry = chain_entry_of(scope, 0, "hash")?;
    let is_verbose = scope.params.bool_or(1, true)?;
    if !is_verbose {
        return Ok(Json::String(hex_string(&entry.header.encode())));
    }
    Ok(Json::Object(header_json(&entry, &scope.context.chain)))
}

/// The block's bytes, or why the node does not have them.
pub(crate) fn read_block_bytes(
    scope: &CallScope<'_>,
    entry: &ChainEntry,
) -> Result<Vec<u8>, RpcError> {
    let chain = &scope.context.chain;
    bring_block_back(scope.context, entry)?;
    check_block_data_availability(chain, entry, StoredData::Block)?;
    chain.read_block(entry).map_err(|failure| match failure {
        ReadFailure::NotHeld | ReadFailure::NoStorage => RpcError::new(
            RpcErrorCode::MiscError,
            "Block not available (not fully downloaded)",
        ),
        ReadFailure::Files(_) | ReadFailure::RefusedBySystem(_) => {
            RpcError::new(RpcErrorCode::MiscError, "Block not found on disk")
        }
    })
}

fn getblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let entry = chain_entry_of(scope, 0, "blockhash")?;
    let verbosity = scope.params.verbosity(1, 1, BooleanVerbosity::Allowed)?;
    let block_bytes = read_block_bytes(scope, &entry)?;
    if verbosity <= 0 {
        return Ok(Json::String(hex_string(&block_bytes)));
    }
    let block = Block::decode_exact(&block_bytes)
        .map_err(|_damaged| RpcError::new(RpcErrorCode::MiscError, "Block not found on disk"))?;
    let shown = match verbosity {
        1 => BlockTransactions::Txids,
        2 => BlockTransactions::Whole(TransactionDetail::Details),
        _ => BlockTransactions::Whole(TransactionDetail::DetailsAndPrevout),
    };
    let spent = match shown {
        BlockTransactions::Txids => None,
        BlockTransactions::Whole(_) => spent_coins_of(scope, &entry, &block)?,
    };
    let json = block_json(
        &entry,
        &block,
        &scope.context.chain,
        shown,
        spent.as_deref(),
    );
    Ok(Json::Object(json))
}

/// The coins each transaction of `block` spent, when its undo data is held; the genesis block has
/// none.
fn spent_coins_of(
    scope: &CallScope<'_>,
    entry: &ChainEntry,
    block: &Block,
) -> Result<Option<Vec<Vec<Coin>>>, RpcError> {
    if !scope.context.chain.holds_undo(entry) {
        return Ok(None);
    }
    let spent_coins = read_held_undo(scope, entry)?;
    Ok(spent_coins_by_transaction(block, &spent_coins))
}

/// The coins the block of `entry` spent, in block order: none for the genesis block, which has no
/// undo data.
///
/// # Errors
///
/// [`RpcErrorCode::MiscError`] when the node does not have them, [`RpcErrorCode::InternalError`] when
/// they cannot be read.
pub(crate) fn read_spent_coins(
    scope: &CallScope<'_>,
    entry: &ChainEntry,
) -> Result<Vec<Coin>, RpcError> {
    if entry.height == 0 {
        return Ok(Vec::new());
    }
    check_block_data_availability(&scope.context.chain, entry, StoredData::Undo)?;
    read_held_undo(scope, entry)
}

fn read_held_undo(scope: &CallScope<'_>, entry: &ChainEntry) -> Result<Vec<Coin>, RpcError> {
    let undo = scope.context.chain.read_undo(entry).map_err(|_unreadable| {
        RpcError::new(
            RpcErrorCode::InternalError,
            "Undo data expected but can't be read. This could be due to disk corruption or a conflict with a pruning event.",
        )
    })?;
    Ok(undo.spent_coins)
}

pub(crate) fn now_seconds() -> i64 {
    crate::clock::signed_unix_seconds()
}

/// The header of most work the node holds that is not invalid.
fn best_header(context: &RpcContext, tip: &ChainEntry) -> ChainEntry {
    let mut best = *tip;
    for entry in context.chain.off_chain_entries() {
        let is_invalid = entry.place == ChainPlace::OffChain(OffChainStatus::Invalid);
        if !is_invalid && entry.chain_work > best.chain_work {
            best = entry;
        }
    }
    best
}

/// How far the headers go that the node holds: up to the best one published, or further while a sync receives them.
pub(crate) fn best_header_height(context: &RpcContext, tip: &ChainEntry) -> u32 {
    let best = best_header(context, tip);
    best.height.max(context.chain.headers_reached())
}

/// The progress of the active tip: its chain's transactions summed down to the genesis block, or
/// down to a snapshot's base block, whose count is known.
pub(crate) fn verification_progress(
    context: &RpcContext,
    tip: &ChainEntry,
    best_header_height: u32,
) -> f64 {
    let chain_name = context.chain_name();
    let pinned = |block_hash: &BlockHash| pinned_chain_transaction_count(chain_name, block_hash);
    let chain_transaction_count = context.chain.chain_transaction_count_at(tip.height, pinned);
    guess_verification_progress(chain_name, chain_transaction_count, tip, best_header_height)
}

/// The progress of `tip`, whose chain holds `chain_transaction_count` transactions, the best header
/// at `best_header_height`.
pub(crate) fn guess_verification_progress(
    chain_name: ChainName,
    chain_transaction_count: u64,
    tip: &ChainEntry,
    best_header_height: u32,
) -> f64 {
    let data = chain_transaction_data(chain_name);
    if chain_transaction_count == 0 {
        return 0.0;
    }
    let now = now_seconds();
    let tip_time = i64::from(tip.header.time);
    let is_recent =
        (now - tip_time).abs() <= RECENT_TIP_SECONDS && best_header_height >= tip.height;
    let height_lag = i64::from(best_header_height.saturating_sub(tip.height));
    let block_time = if is_recent {
        now - height_lag * TARGET_SPACING_SECONDS
    } else {
        tip_time
    };
    #[expect(
        clippy::cast_precision_loss,
        reason = "a progress is a ratio of two counts"
    )]
    let (chain_count, data_count) = (
        chain_transaction_count as f64,
        data.transaction_count as f64,
    );
    #[expect(clippy::cast_precision_loss, reason = "seconds as a double")]
    let total = if chain_transaction_count <= data.transaction_count {
        data_count + (now - data.time_seconds) as f64 * data.transactions_per_second
    } else {
        chain_count + (now - block_time) as f64 * data.transactions_per_second
    };
    (chain_count / total).min(1.0)
}

fn getblockchaininfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let tip = require_tip(scope.context)?;
    let chain = &scope.context.chain;
    let header_height = best_header_height(scope.context, &tip);
    let mut object = JsonObject::new();
    object.push("chain", Json::string(scope.context.chain_name().text()));
    object.push("blocks", Json::unsigned(u64::from(tip.height)));
    object.push("headers", Json::unsigned(u64::from(header_height)));
    object.push("bestblockhash", display_hash(&tip.block_hash));
    object.push("bits", Json::String(format!("{:08x}", tip.header.bits)));
    object.push("target", Json::String(target_hex(tip.header.bits)));
    object.push("difficulty", Json::real(difficulty_of(tip.header.bits)));
    object.push("time", Json::unsigned(u64::from(tip.header.time)));
    object.push(
        "mediantime",
        Json::unsigned(u64::from(chain.median_time_past(&tip))),
    );
    object.push(
        "verificationprogress",
        Json::real(verification_progress(scope.context, &tip, header_height)),
    );
    let is_initial = scope.context.chain.is_catching_up(&tip);
    object.push("initialblockdownload", Json::Bool(is_initial));
    if let Some(background) = background_validation_json(scope.context) {
        object.push("backgroundvalidation", background);
    }
    object.push(
        "chainwork",
        Json::String(format!("{:064x}", tip.chain_work.as_u128())),
    );
    object.push("size_on_disk", Json::unsigned(chain.size_on_disk_bytes()));
    push_prune_facts(&mut object, chain);
    if let Some(challenge) = scope.context.chain_name().parameters().signet_challenge() {
        object.push("signet_challenge", Json::String(hex_string(challenge)));
    }
    object.push("warnings", warnings_of(scope.context));
    Ok(Json::Object(object))
}

/// `pruned`, then for a pruned node `pruneheight` (the first block held), `automatic_pruning`, and
/// the target when there is one.
fn push_prune_facts(object: &mut JsonObject, chain: &PublishedChain) {
    let Some(prune_mode) = chain.prune_mode() else {
        object.push("pruned", Json::Bool(false));
        return;
    };
    object.push("pruned", Json::Bool(true));
    let first_held_height = chain
        .prune_height()
        .map_or(0, |prune_height| u64::from(prune_height).saturating_add(1));
    object.push("pruneheight", Json::unsigned(first_held_height));
    match prune_mode {
        PruneMode::Manual => object.push("automatic_pruning", Json::Bool(false)),
        PruneMode::Automatic { target_bytes } => {
            object.push("automatic_pruning", Json::Bool(true));
            object.push("prune_target_size", Json::unsigned(target_bytes));
        }
    }
}

fn getchaintips(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    refresh_off_chain_headers(scope.context);
    let tip = require_tip(scope.context)?;
    let chain = &scope.context.chain;
    let off_chain = chain.off_chain_entries();
    let mut has_child = std::collections::HashSet::new();
    for entry in &off_chain {
        has_child.insert(entry.header.previous_block_hash);
    }
    let mut tips: Vec<ChainEntry> = off_chain
        .into_iter()
        .filter(|entry| !has_child.contains(&entry.block_hash))
        .collect();
    tips.push(tip);
    tips.sort_by(|left, right| {
        right.height.cmp(&left.height).then_with(|| {
            left.block_hash
                .as_hash()
                .as_bytes()
                .cmp(right.block_hash.as_hash().as_bytes())
        })
    });
    let mut array = Vec::with_capacity(tips.len());
    for entry in tips {
        let fork_height = fork_height_of(scope, &entry);
        let status = match entry.place {
            ChainPlace::Active => "active",
            ChainPlace::OffChain(OffChainStatus::Invalid) => "invalid",
            ChainPlace::OffChain(OffChainStatus::HeadersOnly) => "headers-only",
            ChainPlace::OffChain(OffChainStatus::ValidFork) => "valid-fork",
            ChainPlace::OffChain(OffChainStatus::ValidHeaders) => "valid-headers",
        };
        let mut object = JsonObject::new();
        object.push("height", Json::unsigned(u64::from(entry.height)));
        object.push("hash", display_hash(&entry.block_hash));
        object.push(
            "branchlen",
            Json::unsigned(u64::from(entry.height.saturating_sub(fork_height))),
        );
        object.push("status", Json::string(status));
        array.push(Json::Object(object));
    }
    Ok(Json::Array(array))
}

/// The height of the last block `entry` shares with the active chain.
fn fork_height_of(scope: &CallScope<'_>, entry: &ChainEntry) -> u32 {
    let mut current = *entry;
    while current.place != ChainPlace::Active {
        let Some(parent) = scope
            .context
            .chain
            .entry_of(&current.header.previous_block_hash)
        else {
            return 0;
        };
        current = parent;
    }
    current.height
}

/// A coin found by `gettxout`: confirmed, or created by a mempool transaction.
struct FoundCoin {
    /// The last block of the chain when it was found.
    best_block: BlockHash,
    amount_sats: u64,
    script_pubkey: Vec<u8>,
    confirmations: u64,
    is_coinbase: bool,
}

fn gettxout(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let txid = Txid::from_hash(Hash256::from_bytes(scope.params.hash(0, "txid")?));
    // A 32-bit number.
    let output_index = u32::try_from(scope.params.wide_integer_or(1, 0)?)
        .map_err(|_out_of_range| integer_out_of_range())?;
    let includes_mempool = scope.params.bool_or(2, true)?;
    let outpoint = OutPoint { txid, output_index };
    let found = if includes_mempool {
        coin_with_mempool(scope.context, outpoint)?
    } else {
        confirmed_coin(scope.context, outpoint)?
    };
    let Some(found) = found else {
        return Ok(Json::Null);
    };
    let mut object = JsonObject::new();
    object.push("bestblock", display_hash(&found.best_block));
    object.push("confirmations", Json::unsigned(found.confirmations));
    object.push(
        "value",
        Json::amount(i64::try_from(found.amount_sats).unwrap_or(i64::MAX)),
    );
    object.push(
        "scriptPubKey",
        script_pubkey_json(&found.script_pubkey, scope.context.chain_name()),
    );
    object.push("coinbase", Json::Bool(found.is_coinbase));
    Ok(Json::Object(object))
}

fn confirmed_coin(context: &RpcContext, outpoint: OutPoint) -> Result<Option<FoundCoin>, RpcError> {
    let answer = confirmed_coin_at_tip(context, outpoint)?;
    Ok(answer.found.map(|coin| FoundCoin {
        best_block: answer.block_hash,
        amount_sats: coin.amount_sats,
        confirmations: u64::from(answer.height.saturating_sub(coin.height)).saturating_add(1),
        script_pubkey: coin.script_pubkey,
        is_coinbase: coin.is_coinbase,
    }))
}

/// A coin spent in the mempool is gone; an output of a mempool transaction is a coin with no
/// confirmation.
fn coin_with_mempool(
    context: &RpcContext,
    outpoint: OutPoint,
) -> Result<Option<FoundCoin>, RpcError> {
    let client = context.mempool.as_ref().ok_or_else(no_mempool)?;
    let mempool = client.shared().read();
    // Read under the mempool: it is closed while the tip moves.
    let tip = require_tip(context)?;
    if mempool.spender_of(&outpoint).is_some() {
        return Ok(None);
    }
    if let Some(entry) = mempool.entry(&outpoint.txid) {
        let index = usize::try_from(outpoint.output_index).unwrap_or(usize::MAX);
        let output = entry.transaction.outputs.get(index);
        return Ok(output.map(|output| FoundCoin {
            best_block: tip.block_hash,
            amount_sats: u64::try_from(output.value.0).unwrap_or(0),
            script_pubkey: output.script_pubkey.to_vec(),
            confirmations: 0,
            is_coinbase: false,
        }));
    }
    drop(mempool);
    confirmed_coin(context, outpoint)
}

/// The answer when its coins cursor fails; the node's reason goes to its log.
pub(crate) fn unable_to_read_coin_set(unavailable: &CoinSetUnavailable) -> RpcError {
    crate::log_error!("the set of coins: {}", unavailable.reason);
    RpcError::new(RpcErrorCode::InternalError, "Unable to read UTXO set")
}

/// Why a walk of the set of coins gave no statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoinSetWalkFailure {
    /// A page of the snapshot could not be read.
    Unavailable(CoinSetUnavailable),
    /// The node stops.
    Stopping,
}

/// Gives every coin of `snapshot` to `walk`, on this thread; breaks once the node stops.
fn walk_coin_by_coin(
    snapshot: &CoinSetSnapshot,
    walk: &mut CoinSetWalk,
    is_stopping: &dyn Fn() -> bool,
) -> Result<ControlFlow<()>, EngineError> {
    let mut until_stop = WalkUntilStop::new(is_stopping);
    let mut was_stopped = false;
    let walked = snapshot.coins.for_each_coin_in_key_order(|outpoint, coin| {
        if until_stop.next_coin().is_break() {
            was_stopped = true;
            return Err(EngineError::WalkStopped {
                reason: "the node stops".to_owned(),
            });
        }
        walk.add(outpoint, coin);
        Ok(())
    });
    if was_stopped {
        return Ok(ControlFlow::Break(()));
    }
    walked.map(|_coin_count| ControlFlow::Continue(()))
}

/// Gives every coin of `snapshot` to `walk` a part at a time, the parts read and serialized on
/// several threads; breaks once the node stops.
fn walk_by_parts(
    snapshot: &CoinSetSnapshot,
    walk: &mut CoinSetWalk,
    is_stopping: &dyn Fn() -> bool,
) -> Result<ControlFlow<()>, EngineError> {
    let model = walk.new_part();
    let mut was_stopped = false;
    let walked = snapshot.coins.walk_in_parts(
        reading_threads(),
        &|| model.new_part(),
        &mut |part: CoinSetWalk| {
            walk.add_part(&part);
            was_stopped = is_stopping();
            if was_stopped || walk.is_spoiled() {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        },
    );
    if walked?.is_break() && was_stopped {
        return Ok(ControlFlow::Break(()));
    }
    Ok(ControlFlow::Continue(()))
}

/// The statistics of `snapshot` under `hash_type`, walked here, on the RPC's thread, while the
/// follower keeps connecting blocks.
///
/// # Errors
///
/// [`CoinSetWalkFailure`]: a page of the snapshot that cannot be read, or the node stops.
pub fn walk_coin_set(
    snapshot: &CoinSetSnapshot,
    hash_type: CoinSetHashType,
    is_stopping: &dyn Fn() -> bool,
) -> Result<CoinSetStatistics, CoinSetWalkFailure> {
    let unavailable =
        |reason: String| CoinSetWalkFailure::Unavailable(CoinSetUnavailable { reason });
    let walk_start = crate::clock::Instant::now();
    let mut walk = CoinSetWalk::new(hash_type);
    let walked = match hash_type {
        // Its products have threads of their own.
        CoinSetHashType::MuHash => walk_coin_by_coin(snapshot, &mut walk, is_stopping),
        CoinSetHashType::Serialized | CoinSetHashType::None => {
            walk_by_parts(snapshot, &mut walk, is_stopping)
        }
    };
    let ended = walked.map_err(|error| unavailable(error.to_string()))?;
    if ended.is_break() {
        return Err(CoinSetWalkFailure::Stopping);
    }
    let statistics = walk
        .finish(snapshot.height, snapshot.best_block)
        .map_err(|error| unavailable(error.to_string()))?;
    crate::log_info!(
        "gettxoutsetinfo: {:?} of {} coins at height {} in {:.1} s, blocks connecting meanwhile",
        hash_type,
        statistics.output_count,
        snapshot.height,
        walk_start.elapsed().as_secs_f64()
    );
    Ok(statistics)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::coin_set::parse_hash_type;
    use super::*;
    use crate::peer_pool::PeerEvent;
    use crate::rpc::context::{RpcContext, regtest_chain_at_genesis};
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;
    use crate::services::requests::{AtTip, CoinRecord, LocalRequest};

    fn call(
        context: &RpcContext,
        method: &str,
        params: serde_json::Value,
    ) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    #[test]
    fn passing_the_genesis_tip_is_reported() {
        let context = RpcContext::for_tests();
        assert_eq!(
            call(&context, "getblockcount", json!([])),
            Ok(Json::unsigned(0))
        );
        let genesis = ChainName::Regtest.p2p_network().genesis_block_hash();
        let expected = Json::String(genesis.as_hash().to_display_hex());
        assert_eq!(
            call(&context, "getbestblockhash", json!([])),
            Ok(expected.clone())
        );
        assert_eq!(call(&context, "getblockhash", json!([0])), Ok(expected));
    }

    /// A block connects while the question waits for the follower: the answer is that of the new block, and names it.
    #[test]
    fn derived_a_coin_is_told_with_the_block_it_was_found_at() {
        const NEW_BLOCK: BlockHash = BlockHash::from_hash(Hash256::from_bytes([9; 32]));
        const NEW_HEIGHT: u32 = 1;
        let (events_sender, events) = std::sync::mpsc::channel();
        let context = RpcContext::for_tests_on(regtest_chain_at_genesis(), events_sender);
        let follower = std::thread::spawn(move || {
            let Ok(PeerEvent::Local(request)) = events.recv() else {
                panic!("nothing was asked");
            };
            let LocalRequest::Coin { reply, .. } = *request else {
                panic!("the coin was not asked for");
            };
            let coin = CoinRecord {
                amount_sats: 7,
                script_pubkey: vec![0x51],
                height: NEW_HEIGHT,
                is_coinbase: false,
            };
            let answer = AtTip {
                height: NEW_HEIGHT,
                block_hash: NEW_BLOCK,
                found: Some(coin),
            };
            reply.send(Some(answer)).unwrap();
        });

        let coin = call(&context, "gettxout", json!(["22".repeat(32), 0, false])).unwrap();

        // Nothing more can be asked: a follower that still waits for the question ends there.
        drop(context);
        follower.join().unwrap();
        let coin: serde_json::Value = serde_json::from_str(&coin.to_compact_string()).unwrap();
        let told = (&coin["bestblock"], &coin["confirmations"]);
        let new_block = json!(NEW_BLOCK.as_hash().to_display_hex());
        assert_eq!(told, (&new_block, &json!(1)));
    }

    #[test]
    fn breaking_heights_and_hashes_out_of_the_chain_get_the_errors() {
        let context = RpcContext::for_tests();
        let beyond = call(&context, "getblockhash", json!([1])).unwrap_err();
        assert_eq!(
            beyond,
            RpcError::new(RpcErrorCode::InvalidParameter, "Block height out of range")
        );
        let unknown = call(&context, "getblockheader", json!(["00".repeat(32)])).unwrap_err();
        assert_eq!(
            unknown,
            RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block not found")
        );
        let not_stored = call(
            &context,
            "getblock",
            json!([ChainName::Regtest
                .p2p_network()
                .genesis_block_hash()
                .as_hash()
                .to_display_hex()]),
        )
        .unwrap_err();
        assert_eq!(
            not_stored,
            RpcError::new(
                RpcErrorCode::MiscError,
                "Block not available (not fully downloaded)"
            )
        );
        assert_eq!(
            parse_hash_type("sha3").unwrap_err().message,
            "'sha3' is not a valid hash_type"
        );
    }

    #[test]
    fn neutral_a_wait_with_a_timeout_returns_the_tip_unchanged() {
        let context = RpcContext::for_tests();
        let result = call(&context, "waitfornewblock", json!([10]))
            .unwrap()
            .to_compact_string();
        assert!(result.ends_with("\"height\":0}"));
        let negative = call(&context, "waitfornewblock", json!([-1])).unwrap_err();
        assert_eq!(
            negative,
            RpcError::new(RpcErrorCode::MiscError, "Negative timeout")
        );
    }

    #[test]
    fn inverse_a_header_in_hex_reads_back_as_the_genesis_header() {
        let context = RpcContext::for_tests();
        let genesis = ChainName::Regtest.p2p_network().genesis_header();
        let hash = genesis.block_hash().as_hash().to_display_hex();
        let hex = call(&context, "getblockheader", json!([hash, false])).unwrap();
        assert_eq!(hex, Json::String(hex_string(&genesis.encode())));
        let verbose = call(&context, "getblockheader", json!([hash]))
            .unwrap()
            .to_compact_string();
        assert!(verbose.contains("\"confirmations\":1,\"height\":0"));
        assert!(!verbose.contains("previousblockhash"));
    }

    #[test]
    fn derived_chain_info_and_tips_describe_the_same_tip() {
        let context = RpcContext::for_tests();
        let info = call(&context, "getblockchaininfo", json!([]))
            .unwrap()
            .to_compact_string();
        assert!(info.starts_with("{\"chain\":\"regtest\",\"blocks\":0,\"headers\":0"));
        assert!(info.contains("\"bits\":\"207fffff\""));
        let tips = call(&context, "getchaintips", json!([]))
            .unwrap()
            .to_compact_string();
        assert!(tips.contains("\"branchlen\":0,\"status\":\"active\""));
        let difficulty = call(&context, "getdifficulty", json!([])).unwrap();
        assert_eq!(difficulty.to_compact_string(), "4.656542373906925e-10");
    }
}
