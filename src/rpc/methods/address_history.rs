//! `getaddressbalance`, `getaddresshistory` and `getaddresstransactions`: what an address holds, the
//! blocks where it received or spent, and its transactions in one of them. They need `-addressindex`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_primitives::{Block, Hash256, OutPoint, Txid};
use bitcoin2050_utxo_store::Coin;

use super::address_lookups::{
    IndexStanding, address_index_of, block_of, coin_of, find_by_address_index, index_unreadable,
    read_on_one_branch,
};
use super::blockchain::display_hash;
use super::mempool::display_txid;
use crate::address_index::{AddressIndex, Movement, TableFileError};
use crate::clock::Instant;
use crate::rpc::addresses::decode_destination;
use crate::rpc::answers::{Answer, amount, hex, list, number, object, text, time};
use crate::rpc::context::RpcContext;
use crate::rpc::json::{Json, JsonObject, decode_hex, hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::spent_coins_by_transaction;
use crate::script_spends::{SpendsIt, spends_it};
use crate::services::chain_view::ChainEntry;

/// The outputs whose transactions are looked for at most to say what each one took, when several
/// transactions of a block spent from the address.
const MOST_OUTPUTS_READ: usize = 16;
/// The blocks of a page of history, unless the call says how many, and at most.
const DEFAULT_PAGE_BLOCKS: i64 = 25;
const MOST_PAGE_BLOCKS: i64 = 1_000;
/// How long a call asks peers for the blocks that say what its inputs took. Those already given are
/// kept: the next call goes on from there.
const MOST_TIME_READING_PARENTS: Duration = Duration::from_secs(60);

const ADDRESS_PARAM: ParamSpec = ParamSpec::required(
    "address",
    ParamType::String,
    "The address, or the output script in hex for one that has no address",
);
const GETADDRESSBALANCE_PARAMS: [ParamSpec; 1] = [ADDRESS_PARAM];
const GETADDRESSHISTORY_PARAMS: [ParamSpec; 3] = [
    ADDRESS_PARAM,
    ParamSpec::optional(
        "count",
        ParamType::Number,
        "How many blocks to list, 1000 at most",
    ),
    ParamSpec::optional(
        "before_height",
        ParamType::Number,
        "List the blocks under this height: next_before_height of the page before",
    ),
];
const GETTRANSACTIONHEIGHTS_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "txid",
    ParamType::Hex,
    "The transaction id",
)];
const GETADDRESSTRANSACTIONS_PARAMS: [ParamSpec; 2] = [
    ADDRESS_PARAM,
    ParamSpec::required(
        "height",
        ParamType::Number,
        "The height of a block that getaddresshistory lists",
    ),
];

/// What is told of the address, first.
const HEAD_OF_AN_ANSWER: &[Answer] = &[
    text("address", "The address."),
    hex("scriptPubKey", "Its script, in hexadecimal."),
    number("height", "The height of the last block taken into account."),
    hex("bestblock", "The last block taken into account."),
];

const GETADDRESSBALANCE_ANSWERS: &[Answer] = &[object(
    "",
    &[
        HEAD_OF_AN_ANSWER,
        &[
            amount("balance", "What it holds, in BTC."),
            amount("received", "All that it received, in BTC."),
            amount("sent", "All that it spent, in BTC."),
            number("block_count", "How many blocks changed it."),
            number("first_height", "The first of them.").if_any(),
            number("last_height", "The last of them.").if_any(),
        ],
    ],
    "",
)];

const GETADDRESSHISTORY_ANSWERS: &[Answer] = &[object(
    "",
    &[
        HEAD_OF_AN_ANSWER,
        &[
            list(
                "blocks",
                &[object(
                    "",
                    &[&[
                        number("height", "Its height in the chain."),
                        hex("blockhash", "The block."),
                        time("time", "The time of the block."),
                        amount("received", "What it received, in BTC."),
                        amount("sent", "What it spent, in BTC."),
                    ]],
                    "",
                )],
                "The blocks that changed it, the last one first.",
            ),
            number(
                "next_before_height",
                "What to give as before_height to have the blocks before these.",
            )
            .if_any(),
        ],
    ],
    "",
)];

const GETADDRESSTRANSACTIONS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("address", "The address."),
        number("height", "Its height in the chain."),
        hex("blockhash", "The block."),
        list(
            "transactions",
            &[object(
                "",
                &[&[
                    hex("txid", "The identifier of the transaction."),
                    amount("received", "What it gives to the address, in BTC."),
                    number("inputs", "How many of its inputs spend from the address."),
                    amount("sent", "What they spend, in BTC, when the node can tell.").if_any(),
                ]],
                "",
            )],
            "The transactions of the block that change it.",
        ),
    ]],
    "",
)];

const GETTRANSACTIONHEIGHTS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        hex("txid", "The identifier of the transaction."),
        list(
            "heights",
            &[number("", "")],
            "The height of each block that has it: one, but for two old transactions.",
        ),
        list(
            "fees",
            &[amount("", "")],
            "Its fee in each of them, in BTC.",
        ),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getaddressbalance",
        category: Category::Blockchain,
        params: &GETADDRESSBALANCE_PARAMS,
        answers: GETADDRESSBALANCE_ANSWERS,
        summary: "Returns what an address holds, and what it received and sent in all. Needs -addressindex.",
        handler: getaddressbalance,
    },
    MethodSpec {
        name: "getaddresshistory",
        category: Category::Blockchain,
        params: &GETADDRESSHISTORY_PARAMS,
        answers: GETADDRESSHISTORY_ANSWERS,
        summary: "Returns the blocks where an address received or sent, the last one first, a page at a time. Needs -addressindex.",
        handler: getaddresshistory,
    },
    MethodSpec {
        name: "getaddresstransactions",
        category: Category::Blockchain,
        params: &GETADDRESSTRANSACTIONS_PARAMS,
        answers: GETADDRESSTRANSACTIONS_ANSWERS,
        summary: "Returns the transactions of a block that paid an address or spent from it. Needs -addressindex.",
        handler: getaddresstransactions,
    },
    MethodSpec {
        name: "gettransactionheights",
        category: Category::Blockchain,
        params: &GETTRANSACTIONHEIGHTS_PARAMS,
        answers: GETTRANSACTIONHEIGHTS_ANSWERS,
        summary: "Returns the heights of the blocks where a transaction may be, and its fee, without reading a block nor asking a peer for one: nearly always the one where it is, or none. Needs -addressindex.",
        handler: gettransactionheights,
    },
];

/// An address asked about.
struct AddressQuery<'call> {
    context: &'call RpcContext,
    index: Arc<AddressIndex>,
    text: &'call str,
    script_pubkey: Vec<u8>,
}

impl<'call> AddressQuery<'call> {
    fn of_call(scope: &CallScope<'call>) -> Result<AddressQuery<'call>, RpcError> {
        let context = scope.context;
        let text = scope.params.string(0)?;
        let script_pubkey = script_named(text, context)?;
        Ok(AddressQuery {
            context,
            index: address_index_of(context)?,
            text,
            script_pubkey,
        })
    }

    /// What `read` finds in the index up to a tip, and that tip. The index has each block a little before
    /// the chain shows it: what is above the tip is not counted.
    fn read_at_one_tip<Answer>(
        &self,
        read: impl Fn(&ChainEntry) -> Result<Answer, TableFileError>,
    ) -> Result<(ChainEntry, Answer), RpcError> {
        if let Some(reason) = self.index.why_it_stopped() {
            return Err(RpcError::new(RpcErrorCode::MiscError, &reason));
        }
        let (tip, answer) =
            read_on_one_branch(self.context, &self.index, |tip, standing| match standing {
                IndexStanding::Behind { whole_up_to } => Ok(Err(being_built(whole_up_to, tip))),
                IndexStanding::Whole | IndexStanding::ChangingBranch => read(tip).map(Ok),
            })?;
        Ok((tip, answer?))
    }

    fn answer_at(&self, tip: &ChainEntry) -> JsonObject {
        let mut answer = JsonObject::new();
        answer.push("address", Json::string(self.text));
        answer.push(
            "scriptPubKey",
            Json::String(hex_string(&self.script_pubkey)),
        );
        answer.push("height", Json::unsigned(u64::from(tip.height)));
        answer.push("bestblock", display_hash(&tip.block_hash));
        answer
    }
}

fn being_built(whole_up_to: u32, tip: &ChainEntry) -> RpcError {
    let message = format!(
        "The address index is being built: it has the blocks up to height {whole_up_to} of {}.",
        tip.height
    );
    RpcError::new(RpcErrorCode::MiscError, &message)
}

/// The script of an address, or the one written in hex.
fn script_named(text: &str, context: &RpcContext) -> Result<Vec<u8>, RpcError> {
    match decode_destination(text, context.chain_name()) {
        Ok(destination) => Ok(destination.script_pubkey()),
        Err(refusal) => decode_hex(text)
            .filter(|script| !script.is_empty())
            .ok_or_else(|| RpcError::new(RpcErrorCode::InvalidAddressOrKey, &refusal.message)),
    }
}

/// Coins may be moved many times: the sums of a busy address pass what an amount may be only in a
/// chain nobody has.
fn amount_json(amount_sats: u64) -> Json {
    Json::amount(i64::try_from(amount_sats).unwrap_or(i64::MAX))
}

fn getaddressbalance(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let query = AddressQuery::of_call(scope)?;
    let (tip, totals) = query.read_at_one_tip(|tip| {
        let before_height = tip.height.saturating_add(1);
        query.index.totals(&query.script_pubkey, before_height)
    })?;
    let mut answer = query.answer_at(&tip);
    answer.push("balance", amount_json(totals.balance_sats()));
    answer.push("received", amount_json(totals.received_sats));
    answer.push("sent", amount_json(totals.sent_sats));
    answer.push("block_count", Json::unsigned(totals.block_count));
    if let Some((first_height, last_height)) = totals.heights {
        answer.push("first_height", Json::unsigned(u64::from(first_height)));
        answer.push("last_height", Json::unsigned(u64::from(last_height)));
    }
    Ok(Json::Object(answer))
}

fn getaddresshistory(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let count = scope.params.integer_or(1, DEFAULT_PAGE_BLOCKS)?;
    if !(1..=MOST_PAGE_BLOCKS).contains(&count) {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            &format!("count must be from 1 to {MOST_PAGE_BLOCKS}"),
        ));
    }
    let before_height = match scope.params.get(2) {
        None => u32::MAX,
        Some(_) => height_param(scope, 2)?,
    };
    let query = AddressQuery::of_call(scope)?;
    let count = usize::try_from(count).unwrap_or(0);
    // The names of the blocks are read with the amounts: another branch may have others at these heights.
    let (tip, page) = query.read_at_one_tip(|tip| {
        let before_height = before_height.min(tip.height.saturating_add(1));
        // One more than asked says whether there is another page.
        let wanted = count.saturating_add(1);
        let script = &query.script_pubkey;
        let mut movements = query.index.movements(script, before_height, wanted)?;
        let has_another_page = movements.len() > count;
        movements.truncate(count);
        let last = movements.last().filter(|_last| has_another_page);
        let blocks = movements
            .iter()
            .filter_map(|movement| movement_json(query.context, movement));
        Ok(HistoryPage {
            blocks: blocks.collect(),
            next_before_height: last.map(|last| last.height),
        })
    })?;
    let mut answer = query.answer_at(&tip);
    answer.push("blocks", Json::Array(page.blocks));
    if let Some(next_before_height) = page.next_before_height {
        answer.push(
            "next_before_height",
            Json::unsigned(u64::from(next_before_height)),
        );
    }
    Ok(Json::Object(answer))
}

/// Some blocks of a history, the last one first.
struct HistoryPage {
    blocks: Vec<Json>,
    /// Where the next page starts, when there is one.
    next_before_height: Option<u32>,
}

fn height_param(scope: &CallScope<'_>, position: usize) -> Result<u32, RpcError> {
    let height = scope.params.integer_or(position, 0)?;
    u32::try_from(height)
        .map_err(|_negative| RpcError::new(RpcErrorCode::InvalidParameter, "Negative block height"))
}

/// A block of the history; `None` for one the chain has just left.
fn movement_json(context: &RpcContext, movement: &Movement) -> Option<Json> {
    let entry = context.chain.active_at(movement.height)?;
    let mut block = JsonObject::new();
    block.push("height", Json::unsigned(u64::from(entry.height)));
    block.push("blockhash", display_hash(&entry.block_hash));
    block.push("time", Json::unsigned(u64::from(entry.header.time)));
    block.push("received", amount_json(movement.received_sats));
    block.push("sent", amount_json(movement.sent_sats));
    Some(Json::Object(block))
}

fn gettransactionheights(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let txid = Txid::from_hash(Hash256::from_bytes(scope.params.hash(0, "txid")?));
    let index = address_index_of(scope.context)?;
    let (tip, mut places) = read_on_one_branch(scope.context, &index, |_tip, _standing| {
        index.places_of_transaction(&txid)
    })?;
    // The index has a block a little before the chain shows it.
    places.retain(|place| place.height <= tip.height);
    let mut answer = JsonObject::new();
    answer.push("txid", display_txid(&txid));
    let heights = places
        .iter()
        .map(|place| Json::unsigned(u64::from(place.height)));
    answer.push("heights", Json::Array(heights.collect()));
    let fees = places.iter().map(|place| amount_json(place.fee_sats));
    answer.push("fees", Json::Array(fees.collect()));
    Ok(Json::Object(answer))
}

fn getaddresstransactions(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let height = height_param(scope, 1)?;
    let query = AddressQuery::of_call(scope)?;
    let (_tip, (entry, movement)) = query.read_at_one_tip(|_tip| {
        let movement = query.index.movement_at(&query.script_pubkey, height)?;
        Ok((query.context.chain.active_at(height), movement))
    })?;
    let entry = entry.ok_or_else(|| {
        RpcError::new(RpcErrorCode::InvalidParameter, "Block height out of range")
    })?;
    let mut transactions = Vec::new();
    if let Some(movement) = movement {
        let block = block_of(query.context, &entry)?;
        transactions = shares_in_block(&query, &entry, &block, movement)?;
    }
    let mut answer = JsonObject::new();
    answer.push("address", Json::string(query.text));
    answer.push("height", Json::unsigned(u64::from(height)));
    answer.push("blockhash", display_hash(&entry.block_hash));
    let shown = transactions.iter().map(Share::to_json);
    answer.push("transactions", Json::Array(shown.collect()));
    Ok(Json::Object(answer))
}

/// What one transaction of a block did for the address.
struct Share {
    txid: Txid,
    received_sats: u64,
    /// How many of its inputs spent from the address.
    spending_inputs: u64,
    /// What they took, when known without reading the blocks of the outputs they took.
    sent_sats: Option<u64>,
}

impl Share {
    fn to_json(&self) -> Json {
        let mut share = JsonObject::new();
        share.push("txid", display_txid(&self.txid));
        share.push("received", amount_json(self.received_sats));
        share.push("inputs", Json::unsigned(self.spending_inputs));
        if let Some(sent_sats) = self.sent_sats {
            share.push("sent", amount_json(sent_sats));
        }
        Json::Object(share)
    }
}

/// The inputs of one transaction that spent from the address.
#[derive(Debug, Clone, Copy, Default)]
struct Spent {
    input_count: u64,
    /// `None` when the outputs they took are not known.
    sent_sats: Option<u64>,
}

/// The inputs that spent from the address, by the place of their transaction in the block.
type SpentByPosition = BTreeMap<usize, Spent>;

fn shares_in_block(
    query: &AddressQuery<'_>,
    entry: &ChainEntry,
    block: &Block,
    movement: Movement,
) -> Result<Vec<Share>, RpcError> {
    let mut spent = if movement.sent_sats == 0 {
        SpentByPosition::new()
    } else {
        spent_in_block(query, entry, block, movement)?
    };
    // All that was spent in the block was spent by the only transaction that did.
    if spent.len() == 1
        && let Some(only) = spent.values_mut().next()
    {
        only.sent_sats = Some(movement.sent_sats);
    }
    let mut shares = Vec::new();
    for (position, transaction) in block.transactions.iter().enumerate() {
        let paying = transaction
            .outputs
            .iter()
            .filter(|output| output.script_pubkey == query.script_pubkey);
        let mut received_sats: u64 = 0;
        let mut is_paid = false;
        for output in paying {
            is_paid = true;
            let amount_sats = u64::try_from(output.value.0).unwrap_or(0);
            received_sats = received_sats.saturating_add(amount_sats);
        }
        let inputs = spent.get(&position).copied();
        if !is_paid && inputs.is_none() {
            continue;
        }
        shares.push(Share {
            txid: transaction.txid(),
            received_sats,
            spending_inputs: inputs.map_or(0, |inputs| inputs.input_count),
            sent_sats: inputs.map_or(Some(0), |inputs| inputs.sent_sats),
        });
    }
    Ok(shares)
}

fn spent_in_block(
    query: &AddressQuery<'_>,
    entry: &ChainEntry,
    block: &Block,
    movement: Movement,
) -> Result<SpentByPosition, RpcError> {
    let undo = query.context.chain.read_undo(entry).ok();
    let coins = undo.and_then(|undo| spent_coins_by_transaction(block, &undo.spent_coins));
    if let Some(coins) = coins {
        return Ok(spent_by_the_coins(query, &coins));
    }
    let mut certain = Vec::new();
    let mut undecided = Vec::new();
    for (position, transaction) in block.transactions.iter().enumerate().skip(1) {
        for input in &transaction.inputs {
            match spends_it(&query.script_pubkey, input) {
                SpendsIt::Never => {}
                SpendsIt::Surely => certain.push((position, input.previous_output)),
                SpendsIt::Perhaps => undecided.push((position, input.previous_output)),
            }
        }
    }
    let mut spent = SpentByPosition::new();
    add_the_undecided(query, &undecided, movement, &mut spent)?;
    add_the_certain(query, &certain, &mut spent)?;
    Ok(spent)
}

/// Adds to `spent` the inputs that spent from the address without a doubt, what each transaction took being
/// told when it takes few blocks to know.
fn add_the_certain(
    query: &AddressQuery<'_>,
    certain: &[(usize, OutPoint)],
    spent: &mut SpentByPosition,
) -> Result<(), RpcError> {
    let mut positions: BTreeSet<usize> = spent.keys().copied().collect();
    positions.extend(certain.iter().map(|(position, _outpoint)| *position));
    // One transaction took all that the index says was spent.
    let amounts = if positions.len() < 2 {
        None
    } else {
        amounts_of(query, certain)?
    };
    for (index, (position, _outpoint)) in certain.iter().enumerate() {
        match amounts.as_ref().and_then(|amounts| amounts.get(index)) {
            Some(amount_sats) => note_spent(spent, *position, *amount_sats),
            None => note_spent_without_its_amount(spent, *position),
        }
    }
    Ok(())
}

/// What each of these outputs was worth, when they are few enough to be looked for and all found.
fn amounts_of(
    query: &AddressQuery<'_>,
    outputs: &[(usize, OutPoint)],
) -> Result<Option<Vec<u64>>, RpcError> {
    if outputs.len() > MOST_OUTPUTS_READ {
        return Ok(None);
    }
    let mut amounts = Vec::with_capacity(outputs.len());
    for (_position, outpoint) in outputs {
        let parent = find_by_address_index(query.context, &outpoint.txid)?;
        let Some(coin) = parent.and_then(|parent| coin_of(&parent, outpoint)) else {
            return Ok(None);
        };
        amounts.push(coin.amount_sats);
    }
    Ok(Some(amounts))
}

fn spent_by_the_coins(query: &AddressQuery<'_>, coins: &[Vec<Coin>]) -> SpentByPosition {
    let mut spent = SpentByPosition::new();
    for (index, taken) in coins.iter().enumerate() {
        let own = taken
            .iter()
            .filter(|coin| *coin.script_pubkey == *query.script_pubkey);
        for coin in own {
            // The coins are those of the transactions after the first one, which takes none.
            note_spent(&mut spent, index.saturating_add(1), coin.amount_sats);
        }
    }
    spent
}

fn note_spent(spent: &mut SpentByPosition, position: usize, amount_sats: u64) {
    let inputs = spent.entry(position).or_insert(Spent {
        input_count: 0,
        sent_sats: Some(0),
    });
    inputs.input_count = inputs.input_count.saturating_add(1);
    inputs.sent_sats = inputs
        .sent_sats
        .map(|sent_sats| sent_sats.saturating_add(amount_sats));
}

/// Without one of its amounts, what a transaction took in all is not known.
fn note_spent_without_its_amount(spent: &mut SpentByPosition, position: usize) {
    let inputs = spent.entry(position).or_default();
    inputs.input_count = inputs.input_count.saturating_add(1);
    inputs.sent_sats = None;
}

/// Adds to `spent` the inputs among `undecided` that spent from the address: only the outputs they took say
/// so. An input whose output is of a block where the address received nothing is left out without reading
/// that block, and the search ends once everything the address spent is found.
fn add_the_undecided(
    query: &AddressQuery<'_>,
    undecided: &[(usize, OutPoint)],
    movement: Movement,
    spent: &mut SpentByPosition,
) -> Result<(), RpcError> {
    let started = Instant::now();
    let mut found_sats: u64 = 0;
    for (position, outpoint) in undecided {
        if found_sats >= movement.sent_sats {
            break;
        }
        if !may_take_from(query, outpoint)? {
            continue;
        }
        if started.elapsed() > MOST_TIME_READING_PARENTS {
            return Err(RpcError::new(
                RpcErrorCode::MiscError,
                "The blocks that say what these transactions spent are being asked of the peers: call again in a moment.",
            ));
        }
        let parent = find_by_address_index(query.context, &outpoint.txid)?;
        let taken = parent.and_then(|parent| coin_of(&parent, outpoint));
        if let Some(coin) = taken
            && *coin.script_pubkey == *query.script_pubkey
        {
            found_sats = found_sats.saturating_add(coin.amount_sats);
            note_spent(spent, *position, coin.amount_sats);
        }
    }
    Ok(())
}

/// Whether the address received something in a block where the transaction of `outpoint` may be.
fn may_take_from(query: &AddressQuery<'_>, outpoint: &OutPoint) -> Result<bool, RpcError> {
    let places = query
        .index
        .places_of_transaction(&outpoint.txid)
        .map_err(|error| index_unreadable(&error))?;
    for place in places {
        let movement = query
            .index
            .movement_at(&query.script_pubkey, place.height)
            .map_err(|error| index_unreadable(&error))?;
        if movement.is_some_and(|movement| movement.received_sats > 0) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is the test failure")]
mod tests {
    use std::path::PathBuf;

    use bitcoin2050_primitives::{
        BlockHeader, MerkleRoot, SerializedAmount, Transaction, TransactionOutput,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::address_index::{IndexedBlock, RunningAddressIndex};
    use crate::chain_work::ChainWork;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;
    use crate::services::chain_view::OffChainStatus;

    const SCRIPT: [u8; 2] = [0x51, 0x87];

    fn call(context: &RpcContext, method: &str, params: Value) -> Result<String, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        let answer = MethodTable::standard().execute(context, &call)?;
        Ok(answer.to_compact_string())
    }

    /// A block that pays 7 satoshis to [`SCRIPT`].
    fn block_after(parent: bitcoin2050_primitives::BlockHash, nonce: u32) -> Block {
        Block {
            header: BlockHeader {
                version: 1,
                previous_block_hash: parent,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 0,
                bits: 0x207f_ffff,
                nonce,
            },
            transactions: vec![Transaction {
                version: 2,
                inputs: Vec::new(),
                outputs: vec![TransactionOutput {
                    value: SerializedAmount(7),
                    script_pubkey: SCRIPT.as_slice().into(),
                }],
                lock_time: nonce,
            }],
        }
    }

    /// A node at its first block, its index beside it.
    fn node_with_its_index(name: &str) -> (RpcContext, RunningAddressIndex, PathBuf) {
        let context = RpcContext::for_tests();
        let folder = format!("bitcoin2050-address-{name}-{}", std::process::id());
        let directory = crate::test_folders::own_folder().join(folder);
        std::fs::remove_dir_all(&directory).ok();
        let running = RunningAddressIndex::start(&directory, context.chain.clone()).unwrap();
        context.chain.set_address_index(Arc::clone(&running.index));
        (context, running, directory)
    }

    fn give_to_the_index(running: &RunningAddressIndex, height: u32, block: &Block) {
        let nothing = std::iter::empty;
        let indexed = IndexedBlock::of_stored(height, block, nothing(), nothing()).unwrap();
        running.index.add_block(&indexed).unwrap();
    }

    fn entry_after(parent: &ChainEntry, block: &Block) -> ChainEntry {
        ChainEntry {
            block_hash: block.header.block_hash(),
            header: block.header,
            height: parent.height + 1,
            chain_work: parent
                .chain_work
                .saturating_add(ChainWork::of_bits(block.header.bits)),
            ..*parent
        }
    }

    /// The index follows the node block by block to another branch, and the node shows the tip it leaves until the
    /// end: the answer waits for that end, and is never that of one branch under the name of the other.
    #[test]
    fn breaking_a_balance_is_not_told_between_two_branches() {
        let (context, running, directory) = node_with_its_index("between-branches");
        let genesis = context.chain.active_at(0).unwrap();
        let left = block_after(genesis.block_hash, 1);
        give_to_the_index(&running, 1, &left);
        let tip_left = entry_after(&genesis, &left);
        context.chain.push_active(tip_left);
        let first = block_after(genesis.block_hash, 2);
        let second = block_after(first.header.block_hash(), 3);
        let branch = [
            entry_after(&genesis, &first),
            entry_after(&tip_left, &second),
        ];
        context.chain.start_branch_change(tip_left.chain_work);
        context.chain.pop_active(OffChainStatus::ValidFork);
        give_to_the_index(&running, 1, &first);
        context.chain.push_active(branch[0]);

        let told = std::thread::scope(|scope| {
            let asked = scope.spawn(|| {
                call(&context, "getaddressbalance", json!([hex_string(&SCRIPT)])).unwrap()
            });
            std::thread::sleep(Duration::from_millis(200));
            give_to_the_index(&running, 2, &second);
            context.chain.push_active(branch[1]);
            asked.join().unwrap()
        });

        let tip = second.header.block_hash().as_hash().to_display_hex();
        assert!(told.contains(&format!(r#""bestblock":"{tip}""#)), "{told}");
        assert!(told.contains(r#""balance":0.00000014"#), "{told}");
        running.stop();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// An index that lacks blocks of the same chain says how far it is, at once.
    #[test]
    fn neutral_an_index_being_built_says_how_far_it_is() {
        let (context, running, directory) = node_with_its_index("being-built");
        let genesis = context.chain.active_at(0).unwrap();
        let first = block_after(genesis.block_hash, 1);
        let second = block_after(first.header.block_hash(), 2);
        give_to_the_index(&running, 1, &first);
        let first_entry = entry_after(&genesis, &first);
        context.chain.push_active(first_entry);
        context
            .chain
            .push_active(entry_after(&first_entry, &second));

        let refusal =
            call(&context, "getaddressbalance", json!([hex_string(&SCRIPT)])).unwrap_err();

        assert_eq!(
            refusal.message,
            "The address index is being built: it has the blocks up to height 1 of 2."
        );
        running.stop();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// It has the last block, and one is missing under it: the sum of the others is no balance.
    #[test]
    fn breaking_an_index_with_a_block_missing_gives_no_balance() {
        let (context, running, directory) = node_with_its_index("a-hole");
        let mut entry = context.chain.active_at(0).unwrap();
        let mut blocks = Vec::new();
        for nonce in 1..=3 {
            let block = block_after(entry.block_hash, nonce);
            entry = entry_after(&entry, &block);
            context.chain.push_active(entry);
            blocks.push(block);
        }
        give_to_the_index(&running, 1, &blocks[0]);
        running.index.begin_at(3);
        give_to_the_index(&running, 3, &blocks[2]);

        let refusal =
            call(&context, "getaddressbalance", json!([hex_string(&SCRIPT)])).unwrap_err();

        assert_eq!(
            refusal.message,
            "The address index is being built: it has the blocks up to height 1 of 3."
        );
        running.stop();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The index has the two blocks that come next, and the chain does not show them yet: the answer is
    /// that of the tip it names.
    #[test]
    fn derived_a_block_the_chain_does_not_show_is_not_counted() {
        let context = RpcContext::for_tests();
        let genesis = context.chain.active_at(0).unwrap();
        let directory = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-address-history-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&directory).ok();
        let running = RunningAddressIndex::start(&directory, context.chain.clone()).unwrap();
        context.chain.set_address_index(Arc::clone(&running.index));
        let script = json!([hex_string(&SCRIPT)]);
        let nothing_yet = call(&context, "getaddressbalance", script.clone()).unwrap();

        let first = block_after(genesis.block_hash, 1);
        let second = block_after(first.header.block_hash(), 2);
        for (height, block) in [(1, &first), (2, &second)] {
            let nothing = || std::iter::empty();
            let indexed = IndexedBlock::of_stored(height, block, nothing(), nothing()).unwrap();
            running.index.add_block(&indexed).unwrap();
        }
        let txid = display_txid(&second.transactions.first().unwrap().txid()).to_compact_string();
        let places = json!([txid.trim_matches('"')]);
        assert_eq!(
            call(&context, "getaddressbalance", script.clone()).unwrap(),
            nothing_yet
        );
        let history = call(&context, "getaddresshistory", script.clone()).unwrap();
        assert!(history.contains(r#""blocks":[]"#), "{history}");
        let told = call(&context, "gettransactionheights", places.clone()).unwrap();
        assert!(told.contains(r#""heights":[]"#), "{told}");

        let show = |height: u32, block: &Block| {
            context.chain.push_active(ChainEntry {
                block_hash: block.header.block_hash(),
                header: block.header,
                height,
                ..genesis
            });
        };
        show(1, &first);
        let last_one = json!([hex_string(&SCRIPT), 1]);
        let page = call(&context, "getaddresshistory", last_one).unwrap();
        assert!(page.contains(r#""blocks":[{"height":1,"#), "{page}");
        assert!(!page.contains("next_before_height"), "{page}");
        show(2, &second);
        let balance = call(&context, "getaddressbalance", script).unwrap();
        assert!(balance.contains(r#""balance":0.00000014"#), "{balance}");
        let shown = call(&context, "gettransactionheights", places).unwrap();
        assert!(shown.contains(r#""heights":[2]"#), "{shown}");
        running.stop();
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
