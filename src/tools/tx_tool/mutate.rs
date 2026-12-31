//! The commands that change a transaction.

use bitcoin2050_primitives::constants::{COIN_SATS, MAX_MONEY_SATS};
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};

use super::script::{
    multisig, null_data, parse_script, pay_to_public_key, pay_to_script_hash,
    pay_to_witness_public_key_hash, pay_to_witness_script_hash, strict_hex,
};
use crate::chain::ChainName;
use crate::rpc::addresses::decode_destination;
use crate::script_forms::{MAX_SCRIPT_BYTES, MAX_SCRIPT_ELEMENT_BYTES};
use crate::tools::args::numbers::{atoi_i64, to_integral};

/// The highest version `nversion` sets.
const MAX_STANDARD_VERSION: u32 = 3;
/// The sequence of an input opted in to replacement (`MAX_BIP125_RBF_SEQUENCE`).
const MAX_BIP125_RBF_SEQUENCE: u32 = 0xffff_fffd;
/// The sequence of a final input.
const SEQUENCE_FINAL: u32 = 0xffff_ffff;
/// The highest output index `in` accepts: as many outputs as a block of the smallest ones holds
/// (`MAX_BLOCK_WEIGHT / (WITNESS_SCALE_FACTOR * 9)`).
const MAX_INPUT_VOUT: u32 = 4_000_000 / (4 * 9);
/// The most keys of a bare multisig (`MAX_PUBKEYS_PER_MULTISIG`).
const MAX_PUBKEYS_PER_MULTISIG: u32 = 20;
/// Whole-bitcoin digits taken before an amount is refused (63-bit overflow guard).
const MAX_WHOLE_DIGITS: usize = 10;
/// What is taken off around a text.
const DEFAULT_WHITESPACE: &[char] = &[' ', '\x0c', '\n', '\r', '\t', '\x0b'];

/// A value in bitcoin: whole digits, `.`, at most eight decimals, nothing else, within `MAX_MONEY`.
#[must_use]
pub fn parse_money(text: &str) -> Option<i64> {
    if text.contains('\0') {
        return None;
    }
    let trimmed = text.trim_matches(DEFAULT_WHITESPACE);
    if trimmed.is_empty() {
        return None;
    }
    let (whole, fraction) = match trimmed.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (trimmed, None),
    };
    if !whole.bytes().all(|byte| byte.is_ascii_digit()) || whole.len() > MAX_WHOLE_DIGITS {
        return None;
    }
    let mut units: i64 = 0;
    if let Some(fraction) = fraction {
        let mut multiplier = COIN_SATS / 10;
        for byte in fraction.bytes() {
            if !byte.is_ascii_digit() || multiplier == 0 {
                return None;
            }
            units += multiplier * i64::from(byte - b'0');
            multiplier /= 10;
        }
    }
    let value = atoi_i64(whole.as_bytes())
        .checked_mul(COIN_SATS)?
        .checked_add(units)?;
    (0..=MAX_MONEY_SATS).contains(&value).then_some(value)
}

fn output_value(text: &str) -> Result<i64, String> {
    parse_money(text).ok_or_else(|| "invalid TX output value".to_owned())
}

/// The text as a 32-bit number.
fn unsigned(text: &str) -> Option<u32> {
    to_integral::<u32>(text.as_bytes())
}

/// `nversion=N`: 1 to 3.
///
/// # Errors
///
/// The message.
pub fn set_version(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let version = unsigned(value)
        .filter(|version| (1..=MAX_STANDARD_VERSION).contains(version))
        .ok_or_else(|| format!("Invalid TX version requested: '{value}'"))?;
    transaction.version = i32::try_from(version).unwrap_or(1);
    Ok(())
}

/// `locktime=N`.
///
/// # Errors
///
/// The message.
pub fn set_lock_time(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    transaction.lock_time =
        unsigned(value).ok_or_else(|| format!("Invalid TX locktime requested: '{value}'"))?;
    Ok(())
}

/// `replaceable(=N)`: the sequence of input N, or of every input, lowered to
/// `MAX_BIP125_RBF_SEQUENCE` when above it.
///
/// # Errors
///
/// The message for an index that names no input.
pub fn opt_in_replacement(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let index = unsigned(value);
    let is_every_input = value.is_empty();
    let is_known_input = index.is_some_and(|position| {
        usize::try_from(position).is_ok_and(|position| position < transaction.inputs.len())
    });
    if !is_every_input && !is_known_input {
        return Err(format!("Invalid TX input index '{value}'"));
    }
    for (position, input) in transaction.inputs.iter_mut().enumerate() {
        let is_chosen = is_every_input
            || index.and_then(|wanted| usize::try_from(wanted).ok()) == Some(position);
        if is_chosen && input.sequence > MAX_BIP125_RBF_SEQUENCE {
            input.sequence = MAX_BIP125_RBF_SEQUENCE;
        }
    }
    Ok(())
}

fn trimmed_unsigned(text: &str, error: &str) -> Result<u32, String> {
    unsigned(text.trim_matches(DEFAULT_WHITESPACE)).ok_or_else(|| format!("{error} '{text}'"))
}

/// A txid from 64 hex digits, displayed order (`Txid::FromHex`).
#[must_use]
pub fn txid_from_hex(text: &str) -> Option<Txid> {
    const TXID_HEX_DIGITS: usize = 64;
    if text.len() != TXID_HEX_DIGITS {
        return None;
    }
    let mut bytes: [u8; 32] = strict_hex(text)?.try_into().ok()?;
    bytes.reverse();
    Some(Txid::from_hash(Hash256::from_bytes(bytes)))
}

/// `in=TXID:VOUT(:SEQUENCE)`.
///
/// # Errors
///
/// The message.
pub fn add_input(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let parts: Vec<&str> = value.split(':').collect();
    let [txid_text, vout_text, rest @ ..] = parts.as_slice() else {
        return Err("TX input missing separator".to_owned());
    };
    let txid = txid_from_hex(txid_text).ok_or_else(|| "invalid TX input txid".to_owned())?;
    let output_index = unsigned(vout_text)
        .filter(|vout| *vout <= MAX_INPUT_VOUT)
        .ok_or_else(|| format!("invalid TX input vout '{vout_text}'"))?;
    let sequence = match rest.first() {
        Some(sequence_text) => trimmed_unsigned(sequence_text, "invalid TX sequence id")?,
        None => SEQUENCE_FINAL,
    };
    transaction.inputs.push(TransactionInput {
        previous_output: OutPoint { txid, output_index },
        script_sig: Vec::new(),
        sequence,
        witness: Witness::default(),
    });
    Ok(())
}

fn push_output(transaction: &mut Transaction, value_sats: i64, script_pubkey: Vec<u8>) {
    transaction.outputs.push(TransactionOutput {
        value: SerializedAmount(value_sats),
        script_pubkey: script_pubkey.into(),
    });
}

/// `outaddr=VALUE:ADDRESS`.
///
/// # Errors
///
/// The message.
pub fn add_address_output(
    transaction: &mut Transaction,
    value: &str,
    chain: ChainName,
) -> Result<(), String> {
    let parts: Vec<&str> = value.split(':').collect();
    let [value_text, address] = parts.as_slice() else {
        return Err("TX output missing or too many separators".to_owned());
    };
    let value_sats = output_value(value_text)?;
    let destination =
        decode_destination(address, chain).map_err(|_| "invalid TX output address".to_owned())?;
    push_output(transaction, value_sats, destination.script_pubkey());
    Ok(())
}

/// A public key: the length its first byte calls for, a point on the curve; its bytes kept as given
/// (a hybrid key stays hybrid).
fn valid_public_key(text: &str) -> Result<Vec<u8>, String> {
    const COMPRESSED_BYTES: usize = 33;
    const UNCOMPRESSED_BYTES: usize = 65;
    let invalid = || "invalid TX output pubkey".to_owned();
    let bytes = lenient_hex(text).ok_or_else(invalid)?;
    let expected_length = match bytes.first() {
        Some(0x02 | 0x03) => COMPRESSED_BYTES,
        Some(0x04 | 0x06 | 0x07) => UNCOMPRESSED_BYTES,
        _ => return Err(invalid()),
    };
    if bytes.len() != expected_length || secp256k1::PublicKey::from_slice(&bytes).is_err() {
        return Err(invalid());
    }
    Ok(bytes)
}

/// Hex with whitespace allowed between pairs, `None` where it gives nothing.
fn lenient_hex(text: &str) -> Option<Vec<u8>> {
    let compact: String = text
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != '\x0b')
        .collect();
    strict_hex(&compact)
}

/// The `W` and `S` flags of an output command.
fn flags_of(flags: Option<&&str>) -> (bool, bool) {
    let flags = flags.copied().unwrap_or_default();
    (flags.contains('W'), flags.contains('S'))
}

/// `outpubkey=VALUE:PUBKEY[:FLAGS]`.
///
/// # Errors
///
/// The message.
pub fn add_public_key_output(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let parts: Vec<&str> = value.split(':').collect();
    if !(2..=3).contains(&parts.len()) {
        return Err("TX output missing or too many separators".to_owned());
    }
    let value_sats = output_value(parts.first().copied().unwrap_or_default())?;
    let public_key = valid_public_key(parts.get(1).copied().unwrap_or_default())?;
    let (is_segwit, is_script_hash) = flags_of(parts.get(2));
    let mut script_pubkey = pay_to_public_key(&public_key);
    if is_segwit {
        if public_key.len() != 33 {
            return Err("Uncompressed pubkeys are not useable for SegWit outputs".to_owned());
        }
        script_pubkey = pay_to_witness_public_key_hash(&public_key);
    }
    if is_script_hash {
        script_pubkey = pay_to_script_hash(&script_pubkey);
    }
    push_output(transaction, value_sats, script_pubkey);
    Ok(())
}

/// `outmultisig=VALUE:REQUIRED:PUBKEYS:PUBKEY1:…[:FLAGS]`.
///
/// # Errors
///
/// The message.
pub fn add_multisig_output(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() < 3 {
        return Err("Not enough multisig parameters".to_owned());
    }
    let value_sats = output_value(parts.first().copied().unwrap_or_default())?;
    let required = trimmed_unsigned(
        parts.get(1).copied().unwrap_or_default(),
        "invalid multisig required number",
    )?;
    let key_count = trimmed_unsigned(
        parts.get(2).copied().unwrap_or_default(),
        "invalid multisig total number",
    )?;
    // The node adds in 32 bits: the sum wraps as it does.
    let needed_parts = usize::try_from(key_count.wrapping_add(3)).unwrap_or(usize::MAX);
    if parts.len() < needed_parts {
        return Err("incorrect number of multisig pubkeys".to_owned());
    }
    let allowed = 1..=MAX_PUBKEYS_PER_MULTISIG;
    let is_mismatch =
        !allowed.contains(&required) || !allowed.contains(&key_count) || key_count < required;
    if is_mismatch {
        return Err(format!(
            "multisig parameter mismatch. Required {required} of {key_count}signatures."
        ));
    }
    let key_total = usize::try_from(key_count).unwrap_or(0);
    let mut public_keys = Vec::with_capacity(key_total);
    for key_text in parts.iter().skip(3).take(key_total) {
        public_keys.push(valid_public_key(key_text)?);
    }
    let with_flags = key_total.saturating_add(4);
    if parts.len() > with_flags {
        return Err("Too many parameters".to_owned());
    }
    let flags = if parts.len() == with_flags {
        parts.last()
    } else {
        None
    };
    let (is_segwit, is_script_hash) = flags_of(flags);
    let mut script_pubkey = multisig(required, &public_keys);
    if is_segwit {
        if public_keys.iter().any(|key| key.len() != 33) {
            return Err("Uncompressed pubkeys are not useable for SegWit outputs".to_owned());
        }
        script_pubkey = pay_to_witness_script_hash(&script_pubkey);
    }
    if is_script_hash {
        script_pubkey = wrap_in_script_hash(&script_pubkey)?;
    }
    push_output(transaction, value_sats, script_pubkey);
    Ok(())
}

/// `P2SH` of a script no larger than a push may be.
fn wrap_in_script_hash(script: &[u8]) -> Result<Vec<u8>, String> {
    if script.len() > MAX_SCRIPT_ELEMENT_BYTES {
        return Err(format!(
            "redeemScript exceeds size limit: {} > {MAX_SCRIPT_ELEMENT_BYTES}",
            script.len()
        ));
    }
    Ok(pay_to_script_hash(script))
}

/// `outdata=[VALUE:]DATA`.
///
/// # Errors
///
/// The message.
pub fn add_data_output(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let (value_sats, data_text) = match value.find(':') {
        Some(0) => return Err("TX output value not specified".to_owned()),
        Some(position) => {
            let (value_text, rest) = value.split_at(position);
            (output_value(value_text)?, rest.get(1..).unwrap_or_default())
        }
        None => (0, value),
    };
    let data = strict_hex(data_text).ok_or_else(|| "invalid TX output data".to_owned())?;
    push_output(transaction, value_sats, null_data(&data));
    Ok(())
}

/// `outscript=VALUE:SCRIPT[:FLAGS]`.
///
/// # Errors
///
/// The message.
pub fn add_script_output(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let parts: Vec<&str> = value.split(':').collect();
    let [value_text, script_text, ..] = parts.as_slice() else {
        return Err("TX output missing separator".to_owned());
    };
    let value_sats = output_value(value_text)?;
    let mut script_pubkey = parse_script(script_text)?;
    let flags = if parts.len() == 3 { parts.last() } else { None };
    let (is_segwit, is_script_hash) = flags_of(flags);
    if script_pubkey.len() > MAX_SCRIPT_BYTES {
        return Err(format!(
            "script exceeds size limit: {} > {MAX_SCRIPT_BYTES}",
            script_pubkey.len()
        ));
    }
    if is_segwit {
        script_pubkey = pay_to_witness_script_hash(&script_pubkey);
    }
    if is_script_hash {
        script_pubkey = wrap_in_script_hash(&script_pubkey)?;
    }
    push_output(transaction, value_sats, script_pubkey);
    Ok(())
}

/// `delin=N`.
///
/// # Errors
///
/// The message.
pub fn delete_input(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let position = index_below(value, transaction.inputs.len())
        .ok_or_else(|| format!("Invalid TX input index '{value}'"))?;
    transaction.inputs.remove(position);
    Ok(())
}

/// `delout=N`.
///
/// # Errors
///
/// The message.
pub fn delete_output(transaction: &mut Transaction, value: &str) -> Result<(), String> {
    let position = index_below(value, transaction.outputs.len())
        .ok_or_else(|| format!("Invalid TX output index '{value}'"))?;
    transaction.outputs.remove(position);
    Ok(())
}

fn index_below(text: &str, count: usize) -> Option<usize> {
    let index = usize::try_from(unsigned(text)?).ok()?;
    (index < count).then_some(index)
}
