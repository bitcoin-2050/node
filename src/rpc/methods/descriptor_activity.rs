//! `getdescriptoractivity`: what some scripts received and spent in some blocks, and in the mempool.

use std::cell::LazyCell;
use std::collections::BTreeMap;

use bitcoin2050_primitives::{
    Block, BlockHash, Hash256, TransactionInput, TransactionOutput, Txid,
};
use serde_json::Value;

use super::blockchain::{display_hash, read_block_bytes, read_spent_coins};
use super::mempool::display_txid;
use super::no_mempool;
use crate::chain::ChainName;
use crate::mempool::by_script::{PaymentFound, SpentOutput};
use crate::rpc::answers::{Answer, amount, hex, list, number, object, text};
use crate::rpc::coin_lookups::confirmed_coins;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, parse_hash, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::scan_objects::WatchedScripts;
use crate::rpc::shared_answers::SCRIPT_PUB_KEY;
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::script_pubkey_json;
use crate::services::chain_view::{ChainEntry, ChainPlace};

const GETDESCRIPTORACTIVITY_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "blockhashes",
        ParamType::List(shared_params::HEXES),
        "The blocks to look at, in any order; each has to be in the best chain.",
    ),
    ParamSpec::required(
        "scanobjects",
        ParamType::List(shared_params::DESCRIPTORS),
        "The descriptors whose payments are looked for.",
    ),
    ParamSpec::optional(
        "include_mempool",
        ParamType::Bool,
        "Whether the payments that wait for a block are looked at too.",
    )
    .or_value("true"),
];

const GETDESCRIPTORACTIVITY_ANSWERS: &[Answer] = &[object(
    "",
    &[&[list(
        "activity",
        &[
            object(
                "",
                &[&[
                    text("type", "\"spend\" or \"receive\"."),
                    amount("amount", "The amount, in BTC."),
                    hex("blockhash", "The block, once in one.").if_any(),
                    number("height", "The height of the block, once in one.").if_any(),
                    hex("spend_txid", "The transaction that spends it."),
                    number("spend_vin", "The place of the input in it."),
                    hex("prevout_txid", "The transaction of the coin."),
                    number("prevout_vout", "The place of the coin in it."),
                    object(
                        "prevout_spk",
                        &[&SCRIPT_PUB_KEY],
                        "The script that was paid.",
                    ),
                ]],
                "",
            ),
            object(
                "",
                &[&[
                    text("type", "\"spend\" or \"receive\"."),
                    amount("amount", "The amount, in BTC."),
                    hex("blockhash", "The block, once in one.").if_any(),
                    number("height", "The height of the block, once in one.").if_any(),
                    hex("txid", "The transaction that pays."),
                    number("vout", "The place of the output in it."),
                    object("output_spk", &[&SCRIPT_PUB_KEY], "The script paid."),
                ]],
                "",
            ),
        ],
        "What was paid to the scripts and spent from them, in the order of the chain.",
    )]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "getdescriptoractivity",
    category: Category::Blockchain,
    params: &GETDESCRIPTORACTIVITY_PARAMS,
    answers: GETDESCRIPTORACTIVITY_ANSWERS,
    summary: "Finds what some descriptors received and spent in some blocks.",
    handler: getdescriptoractivity,
}];

fn getdescriptoractivity(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let blocks = named_blocks(scope)?;
    let scan_objects = array_at(scope, 1)?;
    let chain = scope.context.chain_name();
    let mut activity = Activity {
        scope,
        found: FoundEvents {
            watched: WatchedScripts::of_objects(scan_objects, chain)?,
            chain,
            events: Vec::new(),
        },
    };
    for entry in blocks.values() {
        activity.add_block(entry)?;
    }
    if scope.params.bool_or(2, true)? {
        activity.add_mempool()?;
    }
    let mut object = JsonObject::new();
    object.push("activity", Json::Array(activity.found.events));
    Ok(Json::Object(object))
}

fn array_at<'call>(scope: &CallScope<'call>, position: usize) -> Result<&'call [Value], RpcError> {
    match scope.params.get(position) {
        Some(Value::Array(items)) => Ok(items),
        Some(other) => Err(type_error(other, "array")),
        None => Err(type_error(&Value::Null, "array")),
    }
}

/// The blocks named, by height: each on the active chain.
fn named_blocks(scope: &CallScope<'_>) -> Result<BTreeMap<u32, ChainEntry>, RpcError> {
    let mut blocks = BTreeMap::new();
    for named in array_at(scope, 0)? {
        let Value::String(text) = named else {
            return Err(type_error(named, "string"));
        };
        let hash_bytes = parse_hash(text, "blockhash")?;
        let block_hash = BlockHash::from_hash(Hash256::from_bytes(hash_bytes));
        let entry =
            scope.context.chain.entry_of(&block_hash).ok_or_else(|| {
                RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block not found")
            })?;
        if entry.place != ChainPlace::Active {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Block is not in main chain",
            ));
        }
        blocks.insert(entry.height, entry);
    }
    Ok(blocks)
}

/// An input, its place in its transaction, and the coin it takes.
struct Spend<'transaction> {
    input_index: usize,
    input: &'transaction TransactionInput,
    spent: SpentOutput,
}

/// A transaction looked at: its block, unless it waits, what it spends and what it pays.
struct LookedAt<'transaction, HashTxid: Fn() -> Txid> {
    block: Option<&'transaction ChainEntry>,
    spends: Vec<Spend<'transaction>>,
    outputs: &'transaction [TransactionOutput],
    hash_txid: HashTxid,
}

/// The events found so far, of the scripts watched.
struct FoundEvents {
    watched: WatchedScripts,
    chain: ChainName,
    events: Vec<Json>,
}

/// The call, and what it found.
struct Activity<'call> {
    scope: &'call CallScope<'call>,
    found: FoundEvents,
}

impl Activity<'_> {
    fn add_block(&mut self, entry: &ChainEntry) -> Result<(), RpcError> {
        let block_bytes = read_block_bytes(self.scope, entry)?;
        let block = Block::decode_exact(&block_bytes).map_err(|_damaged| {
            RpcError::new(RpcErrorCode::MiscError, "Block not found on disk")
        })?;
        let mut spent_coins = read_spent_coins(self.scope, entry)?.into_iter();
        for transaction in &block.transactions {
            let mut spends = Vec::new();
            if !transaction.is_coinbase() {
                for (input_index, input) in transaction.inputs.iter().enumerate() {
                    let Some(coin) = spent_coins.next() else {
                        return Err(RpcError::new(
                            RpcErrorCode::InternalError,
                            "The undo data does not hold every coin the block spent",
                        ));
                    };
                    let spent = SpentOutput {
                        amount_sats: i64::try_from(coin.amount_sats).unwrap_or(i64::MAX),
                        script_pubkey: coin.script_pubkey.to_vec(),
                    };
                    spends.push(Spend {
                        input_index,
                        input,
                        spent,
                    });
                }
            }
            self.found.note_transaction(&LookedAt {
                block: Some(entry),
                spends,
                outputs: &transaction.outputs,
                hash_txid: || transaction.txid(),
            });
        }
        Ok(())
    }

    fn add_mempool(&mut self) -> Result<(), RpcError> {
        let mut payments = self.payments_waiting()?;
        self.ask_the_chain_for_what_is_missing(&mut payments)?;
        for payment in payments {
            let transaction = &payment.entry.transaction;
            let mut spends = Vec::new();
            for (input_index, (input, spent)) in
                transaction.inputs.iter().zip(payment.spent).enumerate()
            {
                // A coin that a block has just taken is no longer spent by the mempool.
                let Some(spent) = spent else {
                    continue;
                };
                spends.push(Spend {
                    input_index,
                    input,
                    spent,
                });
            }
            self.found.note_transaction(&LookedAt {
                block: None,
                spends,
                outputs: &transaction.outputs,
                hash_txid: || payment.entry.txid,
            });
        }
        Ok(())
    }

    /// The payments that wait and touch a script watched, in mining order. The mempool is let go before anything is
    /// asked of the follower, which may be waiting to change it.
    fn payments_waiting(&self) -> Result<Vec<PaymentFound>, RpcError> {
        let client = self.scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
        let watched = &self.found.watched;
        let mempool = client.shared().read();
        Ok(mempool.payments_touching(|script| watched.contains(script)))
    }

    /// The coins that the mempool did not hold, read in the chain; one that a block took meanwhile stays unknown.
    fn ask_the_chain_for_what_is_missing(
        &self,
        payments: &mut [PaymentFound],
    ) -> Result<(), RpcError> {
        let mut missing = Vec::new();
        let mut places = Vec::new();
        for payment in payments {
            let inputs = &payment.entry.transaction.inputs;
            for (input, spent) in inputs.iter().zip(&mut payment.spent) {
                if spent.is_none() {
                    missing.push(input.previous_output);
                    places.push(spent);
                }
            }
        }
        let coins = confirmed_coins(self.scope.context, &missing)?;
        for (place, coin) in places.into_iter().zip(coins) {
            *place = coin.map(|coin| SpentOutput {
                amount_sats: i64::try_from(coin.amount_sats).unwrap_or(i64::MAX),
                script_pubkey: coin.script_pubkey,
            });
        }
        Ok(())
    }
}

impl FoundEvents {
    /// Adds what the transaction did for the scripts watched. Its txid is hashed when a first event names it
    /// and never again: hashed for each output, a transaction of many would take the square of their number.
    fn note_transaction(&mut self, looked_at: &LookedAt<'_, impl Fn() -> Txid>) {
        let txid = LazyCell::new(&looked_at.hash_txid);
        for spend in &looked_at.spends {
            if self.watched.contains(&spend.spent.script_pubkey) {
                let event = self.spend_event(spend, &txid, looked_at.block);
                self.events.push(event);
            }
        }
        for (output_index, output) in looked_at.outputs.iter().enumerate() {
            if self.watched.contains(&output.script_pubkey) {
                let event = self.receipt_event(output_index, output, &txid, looked_at.block);
                self.events.push(event);
            }
        }
    }

    fn spend_event(&self, spend: &Spend<'_>, txid: &Txid, block: Option<&ChainEntry>) -> Json {
        let mut event = event_of("spend", spend.spent.amount_sats, block);
        event.push("spend_txid", display_txid(txid));
        event.push("spend_vin", index_json(spend.input_index));
        let previous_output = &spend.input.previous_output;
        event.push("prevout_txid", display_txid(&previous_output.txid));
        event.push(
            "prevout_vout",
            Json::unsigned(u64::from(previous_output.output_index)),
        );
        event.push("prevout_spk", self.script_json(&spend.spent.script_pubkey));
        Json::Object(event)
    }

    fn receipt_event(
        &self,
        output_index: usize,
        output: &TransactionOutput,
        txid: &Txid,
        block: Option<&ChainEntry>,
    ) -> Json {
        let mut event = event_of("receive", output.value.0, block);
        event.push("txid", display_txid(txid));
        event.push("vout", index_json(output_index));
        event.push("output_spk", self.script_json(&output.script_pubkey));
        Json::Object(event)
    }

    fn script_json(&self, script: &[u8]) -> Json {
        script_pubkey_json(script, self.chain)
    }
}

/// The start of an event: its kind, its amount, and its block when it has one.
fn event_of(kind: &str, amount_sats: i64, block: Option<&ChainEntry>) -> JsonObject {
    let mut event = JsonObject::new();
    event.push("type", Json::string(kind));
    event.push("amount", Json::amount(amount_sats));
    if let Some(entry) = block {
        event.push("blockhash", display_hash(&entry.block_hash));
        event.push("height", Json::unsigned(u64::from(entry.height)));
    }
    event
}

fn index_json(index: usize) -> Json {
    Json::unsigned(u64::try_from(index).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use bitcoin2050_primitives::{OutPoint, SerializedAmount, Witness};
    use serde_json::json;

    use super::*;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::rpc::coin_lookups::test_support::answer_and_asked;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;
    use crate::services::requests::CoinRecord;
    use crate::test_mempool::{
        FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, spending,
        witness_script_hash_output,
    };

    const PAYMENT_COUNT: u8 = 200;
    const WATCHED_SCRIPT: [u8; 1] = [0x51];
    const OTHER_SCRIPT: [u8; 1] = [0x52];
    const OUTPUT_COUNT: usize = 300;

    /// Many payments, each of which spends a coin of the chain locked by the script of [`TestChain`].
    fn many_payments() -> Mempool {
        let chain = TestChain::with_coins(PAYMENT_COUNT);
        let mut mempool = Mempool::new(MempoolOptions::default());
        for index in 0..PAYMENT_COUNT {
            let coin = confirmed_outpoint(index);
            let payment = spending(&[coin], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
            accept(&mut mempool, &chain, &payment).unwrap();
        }
        mempool
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the chain of a test may also lack a coin"
    )]
    fn coin_of_the_chain(_outpoint: &OutPoint) -> Option<CoinRecord> {
        Some(CoinRecord {
            amount_sats: TEST_COIN_VALUE_SATS,
            script_pubkey: witness_script_hash_output(&WATCHED_SCRIPT),
            height: 1,
            is_coinbase: false,
        })
    }

    /// How many movements of `script` wait in `mempool`, and how many times the follower was asked for coins to tell it.
    fn movements_and_asked(mempool: Mempool, script: &[u8]) -> (usize, usize) {
        let script_digits = bitcoin2050_primitives::hex::encode(script);
        let params = json!([[], [format!("raw({script_digits})")], true]);
        let (answer, asked) = answer_and_asked(Some(mempool), coin_of_the_chain, |context| {
            let call = RpcCall {
                call_id: None,
                method: "getdescriptoractivity".to_owned(),
                params,
                version: JsonRpcVersion::Legacy,
            };
            MethodTable::standard().execute(context, &call)
        });
        let answer: Value = serde_json::from_str(&answer.unwrap().to_compact_string()).unwrap();
        (answer["activity"].as_array().unwrap().len(), asked)
    }

    /// Whoever asks for a page of an explorer would have the node read all the coins that the mempool spends.
    #[test]
    fn breaking_what_waits_for_a_script_is_told_without_a_coin_asked_of_the_chain() {
        let everywhere = witness_script_hash_output(&WATCHED_SCRIPT);
        let two_for_each = 2 * usize::from(PAYMENT_COUNT);

        assert_eq!(movements_and_asked(many_payments(), &OTHER_SCRIPT), (0, 0));
        assert_eq!(
            movements_and_asked(many_payments(), &everywhere),
            (two_for_each, 0)
        );
    }

    /// After a block was taken back, the coins are those of the chain: the answer is the same.
    #[test]
    fn inverse_the_coins_that_the_mempool_let_go_are_asked_of_the_chain() {
        let mut mempool = many_payments();
        mempool.release_confirmed_coins();

        let everywhere = witness_script_hash_output(&WATCHED_SCRIPT);
        let two_for_each = 2 * usize::from(PAYMENT_COUNT);
        assert_eq!(movements_and_asked(mempool, &everywhere), (two_for_each, 1));
    }

    fn events_of_watched_script() -> FoundEvents {
        FoundEvents {
            watched: WatchedScripts::of_objects(&[json!("raw(51)")], ChainName::Regtest).unwrap(),
            chain: ChainName::Regtest,
            events: Vec::new(),
        }
    }

    fn outputs_paying(script: &[u8]) -> Vec<TransactionOutput> {
        let output = TransactionOutput {
            value: SerializedAmount(1_000),
            script_pubkey: script.to_vec().into(),
        };
        vec![output; OUTPUT_COUNT]
    }

    /// The events of a transaction that spends coins like these outputs and pays them, and how many times
    /// its txid was hashed.
    fn events_and_hashes(outputs: &[TransactionOutput]) -> (Vec<Json>, usize) {
        let input = TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([8; 32])),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        };
        let spends = outputs
            .iter()
            .enumerate()
            .map(|(input_index, output)| Spend {
                input_index,
                input: &input,
                spent: SpentOutput {
                    amount_sats: output.value.0,
                    script_pubkey: output.script_pubkey.to_vec(),
                },
            });
        let hash_count = Cell::new(0_usize);
        let mut found = events_of_watched_script();
        found.note_transaction(&LookedAt {
            block: None,
            spends: spends.collect(),
            outputs,
            hash_txid: || {
                hash_count.set(hash_count.get().saturating_add(1));
                Txid::from_hash(Hash256::from_bytes([7; 32]))
            },
        });
        (found.events, hash_count.get())
    }

    #[test]
    fn derived_a_transaction_is_hashed_once_whatever_it_spends_and_pays() {
        let (events, hash_count) = events_and_hashes(&outputs_paying(&WATCHED_SCRIPT));

        assert_eq!(events.len(), 2 * OUTPUT_COUNT);
        assert_eq!(hash_count, 1);
    }

    #[test]
    fn neutral_a_transaction_without_a_watched_script_is_not_hashed() {
        let (events, hash_count) = events_and_hashes(&outputs_paying(&OTHER_SCRIPT));

        assert_eq!(events, Vec::new());
        assert_eq!(hash_count, 0);
    }
}
