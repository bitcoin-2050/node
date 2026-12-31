//! Transactions made by hand, seen by a wallet: `signrawtransactionwithwallet`,
//! `simulaterawtransaction`.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin2050_primitives::{OutPoint, Transaction};
use serde_json::Value;

use super::{ensure_unlocked, lock_synced, wallet_for_request};
use crate::hex_transaction::{TriedWritings, decode_hex_transaction};
use crate::rpc::answers::{Answer, amount, boolean, hex, list, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::raw_signing::{
    PREVIOUS_OUTPUTS, SIGHASH_TYPE, sighash_type_param, signed_answer, transaction_to_sign,
};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::previous_outputs::{add_told_coins, known_coins};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::invalid_parameter;
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::script_signing::raw::SpentCoins;
use crate::wallet::model::Wallet;

const SIGN_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "hexstring",
        ParamType::String,
        "The transaction, in hexadecimal.",
    ),
    PREVIOUS_OUTPUTS,
    SIGHASH_TYPE,
];
const SIMULATE_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "rawtxs",
        ParamType::List(shared_params::HEXES),
        "The transactions, in hexadecimal.",
    ),
    ParamSpec::optional(
        "options",
        ParamType::Options(&[ParamSpec::optional(
            "include_watchonly",
            ParamType::Bool,
            "No longer used.",
        )
        .or_value("false")]),
        "Its one member, \"include_watchonly\", is no longer used.",
    ),
];

const SIGNRAWTRANSACTIONWITHWALLET_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        hex("hex", "The bytes, in hexadecimal."),
        boolean("complete", "Whether every signature is there."),
        list(
            "errors",
            &[object(
                "",
                &[&[
                    hex("txid", "The identifier of the transaction."),
                    number("vout", "The place of the output in it."),
                    list("witness", &[hex("", "")], "The witness of the input."),
                    hex("scriptSig", "The script that spends, in hexadecimal."),
                    number("sequence", "The sequence number of the input."),
                    text("error", "What went wrong."),
                ]],
                "",
            )],
            "What went wrong.",
        )
        .if_any(),
    ]],
    "",
)];

const SIMULATERAWTRANSACTION_ANSWERS: &[Answer] = &[object(
    "",
    &[&[amount(
        "balance_change",
        "What the wallet gains, or loses when negative, in BTC.",
    )]],
    "",
)];

/// `signrawtransactionwithwallet`.
pub const SIGN_RAW_TRANSACTION_WITH_WALLET: MethodSpec = MethodSpec {
    name: "signrawtransactionwithwallet",
    category: Category::RawTransactions,
    params: &SIGN_PARAMS,
    answers: SIGNRAWTRANSACTIONWITHWALLET_ANSWERS,
    summary: "Signs a transaction with the keys of the wallet.\nThe outputs that it spends may be given too, when the chain does not have them yet.\nA wallet with a password has to be open: see walletpassphrase.",
    handler: signrawtransactionwithwallet,
};

/// `simulaterawtransaction`.
pub const SIMULATE_RAW_TRANSACTION: MethodSpec = MethodSpec {
    name: "simulaterawtransaction",
    category: Category::Wallet,
    params: &SIMULATE_PARAMS,
    answers: SIMULATERAWTRANSACTION_ANSWERS,
    summary: "Tells how much the wallet would gain or lose if these transactions were sent.",
    handler: simulaterawtransaction,
};

fn signrawtransactionwithwallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let transaction = transaction_to_sign(scope)?;
    let mut coins = known_coins(scope, &transaction)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    ensure_unlocked(&loaded, &mut wallet)?;
    add_told_coins(scope.params.get(1), &mut coins, None)?;
    let hash_type = sighash_type_param(scope, 2)?;
    let scripts = coins.values().map(|coin| &*coin.script_pubkey);
    let keystore = wallet.keystore_of(scripts).map_err(|error| {
        RpcError::new(
            RpcErrorCode::WalletError,
            &format!("Error: the wallet could not read its keys: {error}"),
        )
    })?;
    drop(wallet);
    signed_answer(transaction, &keystore, &coins, hash_type)
}

fn simulaterawtransaction(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let texts = match scope.params.get(0) {
        Some(Value::Array(texts)) => texts,
        other => return Err(type_error(other.unwrap_or(&Value::Null), "array")),
    };
    let mut simulated = Vec::with_capacity(texts.len());
    let mut unreadable = None;
    for text in texts {
        match decoded(text) {
            Ok(transaction) => {
                let coins = known_coins(scope, &transaction)?;
                simulated.push((transaction, coins));
            }
            // Those before it are looked at first: what is wrong with them is told instead.
            Err(error) => {
                unreadable = Some(error);
                break;
            }
        }
    }
    let wallet = lock_synced(scope, &loaded)?;
    let mut simulation = Simulation::default();
    for (transaction, coins) in &simulated {
        simulation.add(&wallet, transaction, coins)?;
    }
    if let Some(error) = unreadable {
        return Err(error);
    }
    let mut answer = JsonObject::new();
    answer.push("balance_change", Json::amount(simulation.change_sats));
    Ok(Json::Object(answer))
}

fn decoded(text: &Value) -> Result<Transaction, RpcError> {
    let Value::String(text) = text else {
        return Err(type_error(text, "string"));
    };
    let decoded = decode_hex_transaction(text, TriedWritings::Both);
    decoded
        .map(|(transaction, _bytes)| transaction)
        .ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::DeserializationError,
                "Transaction hex string decoding failure.",
            )
        })
}

/// Transactions taken one after the other, and what they change for the wallet.
#[derive(Default)]
struct Simulation {
    change_sats: i64,
    /// What each output they made gives the wallet: a later one may spend it.
    made: BTreeMap<OutPoint, i64>,
    spent: BTreeSet<OutPoint>,
}

impl Simulation {
    fn add(
        &mut self,
        wallet: &Wallet,
        transaction: &Transaction,
        coins: &SpentCoins,
    ) -> Result<(), RpcError> {
        for input in &transaction.inputs {
            let outpoint = input.previous_output;
            if self.spent.contains(&outpoint) {
                return Err(invalid_parameter(
                    "Transaction(s) are spending the same output more than once",
                ));
            }
            let lost_sats = match self.made.remove(&outpoint) {
                Some(made_sats) => made_sats,
                None if coins.contains_key(&outpoint) => wallet
                    .own_output_at(&outpoint)
                    .map_or(0, |output| output.value.0),
                None => {
                    return Err(invalid_parameter(
                        "One or more transaction inputs are missing or have been spent already",
                    ));
                }
            };
            self.change_sats = self.change_sats.saturating_sub(lost_sats);
            self.spent.insert(outpoint);
        }
        let txid = transaction.txid();
        for (index, output) in transaction.outputs.iter().enumerate() {
            let gained_sats = if wallet.is_mine(&output.script_pubkey) {
                output.value.0
            } else {
                0
            };
            let outpoint = OutPoint {
                txid,
                output_index: u32::try_from(index).unwrap_or(u32::MAX),
            };
            self.made.insert(outpoint, gained_sats);
            self.change_sats = self.change_sats.saturating_add(gained_sats);
        }
        Ok(())
    }
}
