//! The coins a transaction spends as the caller of a signing command tells them: `prevtxs`.

use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionOutput, Txid,
};
use serde_json::{Map, Value};

use super::amount::{MAX_MONEY_SATS, amount_from_value};
use super::coin_lookups::coins_even_if_spent_in_mempool;
use super::json::decode_hex;
use super::params::{int_of, parse_hash, type_error};
use super::protocol::{RpcError, RpcErrorCode};
use super::raw_transaction::invalid_parameter;
use super::script_display::{OutputType, SighashDecoding, script_to_asm, solve};
use super::strict_object::{Nulls, check_known_members};
use super::table::CallScope;
use crate::script_signing::Keystore;
use crate::script_signing::raw::SpentCoins;
use crate::wallet::script::{pay_to_script_hash, pay_to_witness_script_hash};

const COIN_MEMBERS: [(&str, &str); 3] = [
    ("scriptPubKey", "string"),
    ("txid", "string"),
    ("vout", "number"),
];
const SCRIPT_MEMBERS: [(&str, &str); 2] = [("redeemScript", "string"), ("witnessScript", "string")];

fn refused(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::DeserializationError, message)
}

/// The coins of `transaction` that the node knows, in the chain or in the mempool. No wallet may be
/// locked meanwhile.
///
/// # Errors
///
/// The warm-up, before the node follows its chain.
pub(crate) fn known_coins(
    scope: &CallScope<'_>,
    transaction: &Transaction,
) -> Result<SpentCoins, RpcError> {
    let outpoints = transaction.inputs.iter().map(|input| input.previous_output);
    let outpoints: Vec<OutPoint> = outpoints.collect();
    let found = coins_even_if_spent_in_mempool(scope.context, &outpoints)?;
    let known = outpoints.into_iter().zip(found);
    Ok(known
        .filter_map(|(outpoint, coin)| Some((outpoint, coin?)))
        .collect())
}

/// Adds to `coins` those of the array `given`, and to `keystore`, when there is one, the scripts told
/// with them.
///
/// # Errors
///
/// The coin that is wrong, or that is not the one the node knows.
pub(crate) fn add_told_coins(
    given: Option<&Value>,
    coins: &mut SpentCoins,
    mut keystore: Option<&mut Keystore>,
) -> Result<(), RpcError> {
    let told = match given {
        None => return Ok(()),
        Some(Value::Array(told)) => told,
        Some(other) => return Err(type_error(other, "array")),
    };
    for coin in told {
        let Value::Object(members) = coin else {
            return Err(refused(
                "expected object with {\"txid'\",\"vout\",\"scriptPubKey\"}",
            ));
        };
        let (outpoint, output) = told_coin(members)?;
        if let Some(known) = coins.get(&outpoint)
            && known.script_pubkey != output.script_pubkey
        {
            let asm = |script: &[u8]| script_to_asm(script, SighashDecoding::Never);
            return Err(refused(&format!(
                "Previous output scriptPubKey mismatch:\n{}\nvs:\n{}",
                asm(&known.script_pubkey),
                asm(&output.script_pubkey)
            )));
        }
        if let Some(keystore) = keystore.as_deref_mut() {
            add_scripts(members, &output.script_pubkey, keystore)?;
        }
        coins.insert(outpoint, output);
    }
    Ok(())
}

/// The coin an element of `prevtxs` describes; without its amount, it has every bitcoin there is.
fn told_coin(members: &Map<String, Value>) -> Result<(OutPoint, TransactionOutput), RpcError> {
    check_known_members(members, &COIN_MEMBERS, Nulls::Refused)?;
    let text = |name: &str| {
        let value = members.get(name).unwrap_or(&Value::Null);
        value.as_str().ok_or_else(|| type_error(value, "string"))
    };
    let txid = parse_hash(text("txid")?, "txid")?;
    let output_index = int_of(members.get("vout").unwrap_or(&Value::Null))?;
    let output_index =
        u32::try_from(output_index).map_err(|_| refused("vout cannot be negative"))?;
    let script_pubkey = hex_of(text("scriptPubKey")?, "scriptPubKey")?;
    let amount_sats = match members.get("amount") {
        None => MAX_MONEY_SATS,
        Some(amount) => amount_from_value(amount)?,
    };
    let outpoint = OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(txid)),
        output_index,
    };
    let output = TransactionOutput {
        value: SerializedAmount(amount_sats),
        script_pubkey: script_pubkey.into(),
    };
    Ok((outpoint, output))
}

fn hex_of(text: &str, name: &str) -> Result<Vec<u8>, RpcError> {
    decode_hex(text).ok_or_else(|| {
        invalid_parameter(&format!("{name} must be hexadecimal string (not '{text}')"))
    })
}

/// The scripts behind a coin that pays to the hash of one: told, and checked against that hash.
fn add_scripts(
    members: &Map<String, Value>,
    script_pubkey: &[u8],
    keystore: &mut Keystore,
) -> Result<(), RpcError> {
    let is_script_hash = match solve(script_pubkey) {
        OutputType::ScriptHash(_) => true,
        OutputType::WitnessV0ScriptHash(_) => false,
        OutputType::NonStandard
        | OutputType::Anchor
        | OutputType::PublicKey(_)
        | OutputType::PublicKeyHash(_)
        | OutputType::Multisig { .. }
        | OutputType::NullData
        | OutputType::WitnessV0KeyHash(_)
        | OutputType::WitnessV1Taproot(_)
        | OutputType::WitnessUnknown { .. } => return Ok(()),
    };
    check_known_members(members, &SCRIPT_MEMBERS, Nulls::Allowed)?;
    let script_of = |name: &str| {
        let text = members.get(name).and_then(Value::as_str);
        text.map(|text| hex_of(text, name)).transpose()
    };
    // The witness script comes first: a redeem script may be only the hash of it.
    let witness_script = script_of("witnessScript")?;
    let has_witness_script = witness_script.is_some();
    let redeem_script = script_of("redeemScript")?;
    let Some(script) = witness_script.or_else(|| redeem_script.clone()) else {
        return Err(invalid_parameter("Missing redeemScript/witnessScript"));
    };
    let witness_program = pay_to_witness_script_hash(&script);
    if has_witness_script
        && let Some(redeem_script) = redeem_script
        && redeem_script != script
        && redeem_script != witness_program
    {
        return Err(invalid_parameter(
            "redeemScript does not correspond to witnessScript",
        ));
    }
    let is_that_of_the_coin = if is_script_hash {
        script_pubkey == pay_to_script_hash(&script)
            || script_pubkey == pay_to_script_hash(&witness_program)
    } else {
        script_pubkey == witness_program
    };
    if !is_that_of_the_coin {
        return Err(invalid_parameter(
            "redeemScript/witnessScript does not match scriptPubKey",
        ));
    }
    keystore.add_script(script);
    keystore.add_script(witness_program);
    Ok(())
}
