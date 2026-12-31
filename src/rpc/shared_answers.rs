//! The parts of an answer that several commands give: told once here, whichever commands give them.

use super::answers::{
    Answer, amount, boolean, hex, list, list_or_text, number, object, text, time,
};

/// What the node warns of, in each command that says how it is.
pub(crate) const WARNINGS: Answer = list_or_text(
    "warnings",
    "What to be careful of; one text with -deprecatedrpc=warnings.",
);

/// An output script.
pub(crate) const SCRIPT_PUB_KEY: [Answer; 5] = [
    text("asm", "The script, in words."),
    text("desc", "A descriptor of the script."),
    hex("hex", "The script, in hexadecimal."),
    text("address", "Its address, for a script that has one.").if_any(),
    text("type", "What kind of script it is."),
];

const SIGNATURE_SCRIPT: [Answer; 2] = [
    text("asm", "The script, in words."),
    hex("hex", "The script, in hexadecimal."),
];

const FIRST_OF_AN_INPUT: [Answer; 5] = [
    hex(
        "coinbase",
        "What the miner wrote, in the first transaction of a block.",
    )
    .if_any(),
    hex("txid", "The transaction whose output is spent.").if_any(),
    number("vout", "The place of the output in it.").if_any(),
    object(
        "scriptSig",
        &[&SIGNATURE_SCRIPT],
        "The script that spends it.",
    )
    .if_any(),
    list(
        "txinwitness",
        &[hex("", "")],
        "The witness, one piece after the other.",
    )
    .if_any(),
];
const COIN_SPENT: [Answer; 1] = [object(
    "prevout",
    &[&[
        boolean("generated", "Whether it is the reward of a miner."),
        number("height", "The height of its block."),
        amount("value", "The amount, in BTC."),
        object(
            "scriptPubKey",
            &[&SCRIPT_PUB_KEY],
            "The script of the output.",
        ),
    ]],
    "The output spent, when the node still has it.",
)
.if_any()];
const LAST_OF_AN_INPUT: [Answer; 1] = [number("sequence", "The sequence number of the input.")];

pub(crate) const HEAD_OF_A_TRANSACTION: [Answer; 7] = [
    hex("txid", "The identifier of the transaction."),
    hex("hash", "The same with the witnesses: the wtxid."),
    number("size", "Its size, in bytes."),
    number("vsize", "Its size in virtual bytes (BIP141)."),
    number("weight", "Its weight units (BIP141)."),
    number("version", "The version."),
    time(
        "locktime",
        "The height or the time before which it may not be in a block.",
    ),
];
pub(crate) const INPUTS: [Answer; 1] = [list(
    "vin",
    &[object("", &[&FIRST_OF_AN_INPUT, &LAST_OF_AN_INPUT], "")],
    "The inputs.",
)];
pub(crate) const INPUTS_WITH_COINS: [Answer; 1] = [list(
    "vin",
    &[object(
        "",
        &[&FIRST_OF_AN_INPUT, &COIN_SPENT, &LAST_OF_AN_INPUT],
        "",
    )],
    "The inputs.",
)];
const AN_OUTPUT: [Answer; 3] = [
    amount("value", "The amount, in BTC."),
    number("n", "Its place in the transaction."),
    object(
        "scriptPubKey",
        &[&SCRIPT_PUB_KEY],
        "The script of the output.",
    ),
];
pub(crate) const OUTPUTS: [Answer; 1] = [list(
    "vout",
    &[object("", &[&AN_OUTPUT], "")],
    "The outputs.",
)];
const CHANGE: [Answer; 1] = [boolean(
    "ischange",
    "true for the change of the wallet; not there otherwise.",
)
.if_any()];
const OUTPUTS_OF_THE_WALLET: [Answer; 1] = [list(
    "vout",
    &[object("", &[&AN_OUTPUT, &CHANGE], "")],
    "The outputs.",
)];
pub(crate) const FEE_AND_BYTES: [Answer; 2] = [
    number(
        "fee",
        "The fee, in BTC, when the node still has the outputs spent.",
    )
    .if_any(),
    hex("hex", "The transaction, in hexadecimal."),
];

/// A transaction, read from its bytes alone.
pub(crate) const TRANSACTION: &[&[Answer]] = &[&HEAD_OF_A_TRANSACTION, &INPUTS, &OUTPUTS];
/// A transaction of a block.
pub(crate) const TRANSACTION_OF_A_BLOCK: &[&[Answer]] =
    &[&HEAD_OF_A_TRANSACTION, &INPUTS, &OUTPUTS, &FEE_AND_BYTES];
/// The same, with the outputs that it spends.
pub(crate) const TRANSACTION_WITH_COINS: &[&[Answer]] = &[
    &HEAD_OF_A_TRANSACTION,
    &INPUTS_WITH_COINS,
    &OUTPUTS,
    &FEE_AND_BYTES,
];
/// A transaction as the wallet decodes it: it tells which output is its change.
pub(crate) const TRANSACTION_OF_THE_WALLET: &[&[Answer]] =
    &[&HEAD_OF_A_TRANSACTION, &INPUTS, &OUTPUTS_OF_THE_WALLET];

/// Where a transaction is.
pub(crate) const PLACE_OF_A_TRANSACTION: [Answer; 6] = [
    boolean(
        "in_active_chain",
        "Whether the block asked for is in the best chain; only there with \"blockhash\".",
    )
    .if_any(),
    hex("blockhash", "The block, once in one.").if_any(),
    number(
        "vsize_adjusted",
        "The size that its fee rate is counted on, in virtual bytes, while it waits: that of BIP141, or more with many signature operations.",
    )
    .if_any(),
    number("confirmations", "How many blocks have confirmed it.").if_any(),
    time("blocktime", "The time of the block.").if_any(),
    number("time", "The same.").if_any(),
];

/// A transaction that waits for a block.
pub(crate) const MEMPOOL_ENTRY: [Answer; 17] = [
    number("vsize", "(DEPRECATED) The same as vsize_adjusted."),
    number("vsize_bip141", "Its size in virtual bytes (BIP141)."),
    number(
        "vsize_adjusted",
        "The size that its fee rate is counted on: that of BIP141, or more with many signature operations.",
    ),
    number("weight", "Its weight units (BIP141)."),
    time("time", "When the node took it."),
    number("height", "The height of the chain at that time."),
    number(
        "descendantcount",
        "How many of those that wait spend it, one after the other, itself included.",
    ),
    number("descendantsize", "Their size, in virtual bytes."),
    number(
        "ancestorcount",
        "How many of those that wait it needs, one after the other, itself included.",
    ),
    number("ancestorsize", "Their size, in virtual bytes."),
    number(
        "chunkweight",
        "The weight of those that a miner would take along with it.",
    ),
    hex("wtxid", "The identifier with the witnesses."),
    object(
        "fees",
        &[&[
            amount("base", "Its fee, in BTC."),
            amount(
                "modified",
                "The same, with what prioritisetransaction added.",
            ),
            amount("ancestor", "With those that it needs."),
            amount("descendant", "With those that need it."),
            amount("chunk", "With those that a miner would take along with it."),
        ]],
        "The fees, in BTC.",
    ),
    list(
        "depends",
        &[hex("", "")],
        "Those that wait and whose outputs it spends.",
    ),
    list(
        "spentby",
        &[hex("", "")],
        "Those that wait and that spend its outputs.",
    ),
    boolean("unbroadcast", "Whether no peer has asked for it yet."),
    boolean(
        "bip125-replaceable",
        "Whether it may be replaced (BIP125); only there with -deprecatedrpc=bip125.",
    )
    .if_any(),
];

/// The transactions that a miner takes or leaves together.
pub(crate) const CLUSTER: [Answer; 3] = [
    number(
        "clusterweight",
        "Their weight, with their signature operations.",
    ),
    number("txcount", "How many they are."),
    list(
        "chunks",
        &[object(
            "",
            &[&[
                amount("chunkfee", "Their fees, in BTC."),
                number(
                    "chunkweight",
                    "Their weight, with their signature operations.",
                ),
                list(
                    "txs",
                    &[hex("", "")],
                    "The transactions, in the order of a block.",
                ),
            ]],
            "",
        )],
        "The groups that a miner takes one after the other.",
    ),
];

/// A transaction that spends an output not known yet.
pub(crate) const ORPHAN: [Answer; 7] = [
    hex("txid", "The identifier of the transaction."),
    hex("wtxid", "The identifier with the witnesses."),
    number("bytes", "Its size, in bytes."),
    number("vsize", "(DEPRECATED) The same as vsize_bip141."),
    number("vsize_bip141", "Its size in virtual bytes (BIP141)."),
    number("weight", "Its weight units (BIP141)."),
    list(
        "from",
        &[number("", "")],
        "The numbers of the peers that sent it.",
    ),
];

/// A block, up to its transactions.
pub(crate) const HEAD_OF_A_BLOCK: [Answer; 10] = [
    hex("hash", "Its own hash."),
    number(
        "confirmations",
        "How many blocks have confirmed it; -1 outside of the best chain.",
    ),
    number("size", "Its size, in bytes."),
    number("strippedsize", "The same without the witnesses."),
    number("weight", "Its weight units (BIP141)."),
    object(
        "coinbase_tx",
        &[&[
            number("version", "The version."),
            number(
                "locktime",
                "The height or the time before which it may not be in a block.",
            ),
            number("sequence", "The sequence number of its input."),
            hex("coinbase", "What the miner wrote."),
            hex("witness", "The witness of its input.").if_any(),
        ]],
        "The first transaction, which pays the miner.",
    ),
    number("height", "Its height in the chain."),
    number("version", "The version."),
    hex("versionHex", "The same in hexadecimal."),
    hex("merkleroot", "The root of the tree of its transactions."),
];
/// A block, after its transactions.
pub(crate) const TAIL_OF_A_BLOCK: [Answer; 10] = [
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
        "How many hashes the chain took up to it, in hexadecimal.",
    ),
    number("nTx", "How many transactions it has."),
    hex("previousblockhash", "The block before.").if_any(),
    hex("nextblockhash", "The block after.").if_any(),
];

/// A change of the rules.
pub(crate) const DEPLOYMENT: [Answer; 4] = [
    text(
        "type",
        "\"buried\", at a height written in the node, or \"bip9\", when miners signal it.",
    ),
    number(
        "height",
        "The first block that follows the rule, once it is known.",
    )
    .if_any(),
    boolean("active", "Whether the next block has to follow the rule."),
    object(
        "bip9",
        &[&[
            number("bit", "The bit of the version of a block that signals it.").if_any(),
            time("start_time", "When miners may begin to signal it."),
            time("timeout", "When it is given up, if too few signalled it."),
            number(
                "min_activation_height",
                "The first height at which it may begin.",
            ),
            text(
                "status",
                "defined, started, locked_in, active or failed, for this block.",
            ),
            number("since", "The first block with this status."),
            text("status_next", "The status for the next block."),
            object(
                "statistics",
                &[&SIGNALS],
                "The blocks that signal it, while it is started or locked in.",
            )
            .if_any(),
            text(
                "signalling",
                "One sign for each block of the period: # for one that signals, - for another.",
            )
            .if_any(),
        ]],
        "How far it is, for a change that miners signal.",
    )
    .if_any(),
];
/// The blocks of a period that signal it.
const SIGNALS: [Answer; 5] = [
    number("period", "How many blocks a period has."),
    number("threshold", "How many of them have to signal it.").if_any(),
    number("elapsed", "How many blocks of the period are there."),
    number("count", "How many of them signal it."),
    boolean("possible", "Whether enough of them still can.").if_any(),
];

/// A chain that the node validates.
pub(crate) const CHAINSTATE: [Answer; 10] = [
    number("blocks", "How many blocks it has."),
    hex("bestblockhash", "Its last block."),
    hex("bits", "The target in its short form."),
    hex(
        "target",
        "The number that the hash of a block may not pass.",
    ),
    number(
        "difficulty",
        "How many times harder than the easiest block the last one is.",
    ),
    number("verificationprogress", "How far it is, from 0 to 1."),
    hex(
        "snapshot_blockhash",
        "The block of the snapshot that it began from.",
    )
    .if_any(),
    number(
        "coins_db_cache_bytes",
        "The memory of the coins on the disk, in bytes.",
    ),
    number(
        "coins_tip_cache_bytes",
        "The memory of the last coins, in bytes.",
    ),
    boolean("validated", "Whether each of its blocks was validated."),
];

/// How far a wallet has read the chain.
pub(crate) const LAST_PROCESSED_BLOCK: [Answer; 1] = [object(
    "lastprocessedblock",
    &[&[
        hex("hash", "The last block read."),
        number("height", "Its height."),
    ]],
    "How far the wallet has read the chain.",
)];

/// How long the transactions of a range of fee rates took to be confirmed.
const RATES: [Answer; 6] = [
    number("startrange", "The lowest fee rate."),
    number("endrange", "The highest fee rate."),
    number("withintarget", "How many were confirmed in time."),
    number("totalconfirmed", "How many were confirmed."),
    number("inmempool", "How many have waited for longer."),
    number(
        "leftmempool",
        "How many left without a block, after that time.",
    ),
];
/// What a while of blocks says of the fee rates.
pub(crate) const HORIZON: [Answer; 6] = [
    number(
        "feerate",
        "The fee rate, in BTC/kvB, when there is enough to tell.",
    )
    .if_any(),
    number("decay", "By how much the past counts less with each block."),
    number("scale", "How many blocks are counted as one."),
    object(
        "pass",
        &[&RATES],
        "The lowest fee rates that were high enough.",
    )
    .if_any(),
    object("fail", &[&RATES], "The highest fee rates that were not.").if_any(),
    list("errors", &[text("", "")], "What went wrong.").if_any(),
];

/// What the wallet knows of a transaction of its own.
pub(crate) const WALLET_TRANSACTION: [Answer; 20] = [
    number(
        "confirmations",
        "How many blocks have confirmed it; below zero, for how many blocks another has taken its place.",
    ),
    boolean("generated", "true for the reward of a miner.").if_any(),
    boolean(
        "trusted",
        "Whether the wallet spends it before a block has it.",
    )
    .if_any(),
    hex("blockhash", "The block, once in one.").if_any(),
    number("blockheight", "Its height in the chain.").if_any(),
    number("blockindex", "Its place in the block.").if_any(),
    time("blocktime", "The time of the block.").if_any(),
    hex("txid", "The identifier of the transaction."),
    hex("wtxid", "The identifier with the witnesses."),
    list(
        "alternate_wtxids",
        &[hex("", "")],
        "The same transaction with other witnesses.",
    ),
    list(
        "walletconflicts",
        &[hex("", "")],
        "The transactions of the wallet that spend the same coins.",
    ),
    hex("replaced_by_txid", "The transaction that took its place.").if_any(),
    hex("replaces_txid", "The transaction whose place it took.").if_any(),
    list(
        "mempoolconflicts",
        &[hex("", "")],
        "The transactions that wait for a block and spend the same coins.",
    ),
    text("to", "Who it was for, as was written with it.").if_any(),
    time("time", "When the wallet had it, or the time of its block."),
    time("timereceived", "When the wallet had it."),
    text("comment", "What was written with it.").if_any(),
    text(
        "bip125-replaceable",
        "yes, no or unknown; only there with -deprecatedrpc=bip125.",
    )
    .if_any(),
    list(
        "parent_descs",
        &[text("", "")],
        "The descriptors of the wallet that the output comes from.",
    )
    .if_any(),
];

/// What a transaction does to an address of the wallet, or to another that the wallet pays.
const PAYMENT: [Answer; 7] = [
    text("address", "The address, for an output that has one.").if_any(),
    text("category", "send, receive, generate, immature or orphan."),
    amount(
        "amount",
        "What it gives to the address, in BTC; negative when the wallet pays.",
    ),
    text("label", "Its label.").if_any(),
    number("vout", "The place of the output in the transaction."),
    amount(
        "fee",
        "The fee, in BTC, as a negative number, when the wallet pays.",
    )
    .if_any(),
    boolean(
        "abandoned",
        "Whether the wallet gave it up, and may spend its coins again.",
    ),
];
/// The same, with what the wallet knows of the transaction.
pub(crate) const PAYMENT_OF_THE_WALLET: &[&[Answer]] = &[&PAYMENT, &WALLET_TRANSACTION];
