//! `sign=SIGHASH-FLAGS`: the inputs that the keys and scripts of the registers can sign.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use bitcoin2050_primitives::{Transaction, Witness};
use bitcoin2050_script::sighash::{SpentOutput, TransactionDigests};

use bitcoin2050_primitives::constants::MAX_MONEY_SATS;

use super::mutate::txid_from_hex;
use crate::chain::ChainName;
use crate::rpc::json::hex_string;
use crate::rpc::script_display::{OutputType, SighashDecoding, script_to_asm, solve};
use crate::script_forms::MAX_SCRIPT_ELEMENT_BYTES;
use crate::script_signing::Keystore;
use crate::script_signing::data::{SignatureData, data_from_transaction};
use crate::script_signing::produce::{Creator, SignatureSource, produce_signature};
use crate::script_signing::taproot::TaprootSigning;
use crate::tools::univalue::JsonValue;
use crate::wallet::keys::PrivateKey;

/// The hash types `sign` names.
const SIGHASH_OPTIONS: [(&str, i32); 7] = [
    ("DEFAULT", 0x00),
    ("ALL", 0x01),
    ("NONE", 0x02),
    ("SINGLE", 0x03),
    ("ALL|ANYONECANPAY", 0x81),
    ("NONE|ANYONECANPAY", 0x82),
    ("SINGLE|ANYONECANPAY", 0x83),
];
const SIGHASH_ALL: i32 = 0x01;
const SIGHASH_SINGLE: i32 = 0x03;
const SIGHASH_ANYONECANPAY: i32 = 0x80;

/// One spent output given in `prevtxs`.
#[derive(Debug, Clone)]
struct SpentCoin {
    script_pubkey: Vec<u8>,
    amount_sats: i64,
}

/// The hash type a flag text names; `SIGHASH_ALL` for none.
fn hash_type_of(flag_text: &str) -> Result<i32, String> {
    if flag_text.is_empty() {
        return Ok(SIGHASH_ALL);
    }
    SIGHASH_OPTIONS
        .iter()
        .find(|(name, _)| *name == flag_text)
        .map(|(_, hash_type)| *hash_type)
        .ok_or_else(|| "unknown sighash flag/sign option".to_owned())
}

/// The `sign` command: signs every input whose key is given.
///
/// # Errors
///
/// The message.
pub fn sign(
    transaction: &mut Transaction,
    flag_text: &str,
    registers: &BTreeMap<String, JsonValue>,
    chain: ChainName,
) -> Result<(), String> {
    let hash_type = hash_type_of(flag_text)?;
    let private_keys = registers
        .get("privatekeys")
        .ok_or_else(|| "privatekeys register variable must be set.".to_owned())?;
    let mut keystore = Keystore::default();
    for position in 0..private_keys.element_count() {
        let JsonValue::Text(wif) = private_keys.element_at(position) else {
            return Err("privatekey not a std::string".to_owned());
        };
        let key = std::str::from_utf8(wif)
            .ok()
            .and_then(|text| PrivateKey::from_wif(text, chain))
            .ok_or_else(|| "privatekey not valid".to_owned())?;
        keystore.add_key(key);
    }
    let previous = registers
        .get("prevtxs")
        .ok_or_else(|| "prevtxs register variable must be set.".to_owned())?;
    let coins = read_previous_outputs(previous, &mut keystore)?;
    let data = signed_inputs(transaction, &keystore, &coins, hash_type)?;
    for (input, input_data) in transaction.inputs.iter_mut().zip(data) {
        let Some(input_data) = input_data else {
            continue;
        };
        // Puts what was signed in its input.
        input.script_sig = input_data.script_sig;
        input.witness = Witness::from_items(input_data.witness);
    }
    Ok(())
}

type Coins = BTreeMap<([u8; 32], u32), SpentCoin>;

/// The `prevtxs` entries: each spent output, and the redeem scripts given with P2SH and P2WSH
/// outputs added to the keystore.
fn read_previous_outputs(previous: &JsonValue, keystore: &mut Keystore) -> Result<Coins, String> {
    let mut coins = Coins::new();
    for position in 0..previous.element_count() {
        let entry = previous.element_at(position);
        if !entry.is_object() {
            return Err("expected prevtxs internal object".to_owned());
        }
        let is_typed = entry.get("txid").is_text()
            && entry.get("vout").is_number()
            && entry.get("scriptPubKey").is_text();
        if !is_typed {
            return Err("prevtxs internal object typecheck fail".to_owned());
        }
        let txid_text = String::from_utf8_lossy(
            entry
                .get("txid")
                .get_text()
                .map_err(|error| error.to_string())?,
        )
        .into_owned();
        let txid = txid_from_hex(&txid_text)
            .ok_or_else(|| format!("txid must be hexadecimal string (not '{txid_text}')"))?;
        let output_index = entry
            .get("vout")
            .get_integer::<i32>()
            .map_err(|error| error.to_string())?;
        let output_index =
            u32::try_from(output_index).map_err(|_| "vout cannot be negative".to_owned())?;
        let script_pubkey = hex_member(entry.get("scriptPubKey"), "scriptPubKey")?;
        let key = (*txid.as_hash().as_bytes(), output_index);
        if let Some(known) = coins.get(&key)
            && known.script_pubkey != script_pubkey
        {
            return Err(format!(
                "Previous output scriptPubKey mismatch:\n{}\nvs:\n{}",
                script_to_asm(&known.script_pubkey, SighashDecoding::Never),
                script_to_asm(&script_pubkey, SighashDecoding::Never)
            ));
        }
        let amount_sats = match member_if_present(entry, "amount") {
            Some(amount) => amount_of(amount)?,
            None => MAX_MONEY_SATS,
        };
        add_redeem_script(entry, &script_pubkey, keystore)?;
        coins.insert(
            key,
            SpentCoin {
                script_pubkey,
                amount_sats,
            },
        );
    }
    Ok(coins)
}

/// A member `exists` finds.
fn member_if_present<'value>(object: &'value JsonValue, key: &str) -> Option<&'value JsonValue> {
    let members = object.get_members().ok()?;
    members
        .iter()
        .find(|(name, _)| name.as_slice() == key.as_bytes())
        .map(|(_, value)| value)
}

/// The redeem script of a P2SH or P2WSH output, when given.
fn add_redeem_script(
    entry: &JsonValue,
    script_pubkey: &[u8],
    keystore: &mut Keystore,
) -> Result<(), String> {
    let is_script_hash = matches!(
        solve(script_pubkey),
        OutputType::ScriptHash(_) | OutputType::WitnessV0ScriptHash(_)
    );
    let Some(redeem) = member_if_present(entry, "redeemScript").filter(|_| is_script_hash) else {
        return Ok(());
    };
    let redeem_script = hex_member(redeem, "redeemScript")?;
    // A script larger than a push is not kept: it is then simply unknown.
    if redeem_script.len() <= MAX_SCRIPT_ELEMENT_BYTES {
        keystore.add_script(redeem_script);
    }
    Ok(())
}

/// A hex string member: anything else is refused with its text.
fn hex_member(value: &JsonValue, name: &str) -> Result<Vec<u8>, String> {
    let text = match value {
        JsonValue::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        _ => String::new(),
    };
    super::script::strict_hex(&text)
        .ok_or_else(|| format!("{name} must be hexadecimal string (not '{text}')"))
}

fn amount_of(value: &JsonValue) -> Result<i64, String> {
    if !value.is_number() && !value.is_text() {
        return Err("Amount is not a number or string".to_owned());
    }
    let text = String::from_utf8_lossy(&value.value_text()).into_owned();
    let amount = crate::rpc::amount::parse_fixed_point(&text, 8)
        .ok_or_else(|| "Invalid amount".to_owned())?;
    if !(0..=MAX_MONEY_SATS).contains(&amount) {
        return Err("Amount out of range".to_owned());
    }
    Ok(amount)
}

/// The spent outputs as the hashes read them: an unknown coin as an empty output of nothing, which
/// no input whose coin is unknown is signed against.
fn spent_outputs(transaction: &Transaction, coins: &Coins) -> Vec<SpentOutput> {
    let mut spent = Vec::with_capacity(transaction.inputs.len());
    for input in &transaction.inputs {
        let coin = coins.get(&coin_key(input));
        spent.push(SpentOutput {
            amount_sats: coin.map_or(0, |coin| u64::try_from(coin.amount_sats).unwrap_or(0)),
            script_pubkey: coin.map_or_else(Vec::new, |coin| coin.script_pubkey.clone()),
        });
    }
    spent
}

/// Where `prevtxs` keeps an input's coin.
fn coin_key(input: &bitcoin2050_primitives::TransactionInput) -> ([u8; 32], u32) {
    (
        *input.previous_output.txid.as_hash().as_bytes(),
        input.previous_output.output_index,
    )
}

/// Each input's new scriptSig and witness, `None` for an input whose coin is unknown.
fn signed_inputs(
    transaction: &Transaction,
    keystore: &Keystore,
    coins: &Coins,
    hash_type: i32,
) -> Result<Vec<Option<SignatureData>>, String> {
    let spent = spent_outputs(transaction, coins);
    let digests =
        TransactionDigests::new(transaction, &spent).map_err(|error| error.to_string())?;
    let is_hash_single = hash_type & !SIGHASH_ANYONECANPAY == SIGHASH_SINGLE;
    let mut all_data = Vec::with_capacity(transaction.inputs.len());
    for (input_index, input) in transaction.inputs.iter().enumerate() {
        let Some(coin) = coins.get(&coin_key(input)) else {
            all_data.push(None);
            continue;
        };
        let mut data = data_from_transaction(&digests, input_index, &coin.script_pubkey);
        let is_signable = !is_hash_single || input_index < transaction.outputs.len();
        if is_signable {
            let creator = Creator {
                digests: &digests,
                input_index,
                hash_type,
                keystore,
                taproot: TaprootSigning::Refused,
                source: SignatureSource::PrivateKeys,
            };
            produce_signature(&creator, &coin.script_pubkey, &mut data);
        }
        if coin.amount_sats == MAX_MONEY_SATS && !data.witness.is_empty() {
            return Err(format!(
                "Missing amount for CTxOut with scriptPubKey={}",
                hex_string(&coin.script_pubkey)
            ));
        }
        all_data.push(Some(data));
    }
    Ok(all_data)
}
