//! Scripts written and read as text.

use crate::rpc::script_display::opcode_name;
use crate::tools::args::numbers::to_integral;
use crate::wallet::hashes::{hash160, sha256};

/// Opcodes the builders write.
const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1NEGATE: u8 = 0x4f;
const OP_RESERVED: u8 = 0x50;
const OP_1: u8 = 0x51;
const OP_RETURN: u8 = 0x6a;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;
/// `OP_NOP`, the first opcode named after `OP_RESERVED`.
const OP_NOP: u8 = 0x61;
/// `MAX_OPCODE` (`OP_NOP10`).
const MAX_OPCODE: u8 = 0xb9;
/// The largest number taken in decimal, either sign.
const MAX_DECIMAL_MAGNITUDE: i64 = 0xffff_ffff;
/// The words of a script are separated by any of these.
const WORD_SEPARATORS: &[char] = &[' ', '\t', '\n'];

/// Appends `data` as one push, the shortest prefix for its length.
pub fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    let length = data.len();
    if length < usize::from(OP_PUSHDATA1) {
        script.push(u8::try_from(length).unwrap_or(0));
    } else if let Ok(short) = u8::try_from(length) {
        script.push(OP_PUSHDATA1);
        script.push(short);
    } else if let Ok(medium) = u16::try_from(length) {
        script.push(OP_PUSHDATA2);
        script.extend_from_slice(&medium.to_le_bytes());
    } else {
        script.push(OP_PUSHDATA4);
        script.extend_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes());
    }
    script.extend_from_slice(data);
}

/// Appends a number: `OP_1NEGATE`, `OP_0` or `OP_1` … `OP_16` when it is one, else its minimal
/// encoding pushed.
pub fn push_number(script: &mut Vec<u8>, number: i64) {
    const SMALL_NUMBERS: std::ops::RangeInclusive<i64> = 1..=16;
    if number == -1 {
        script.push(OP_1NEGATE);
        return;
    }
    if number == 0 {
        script.push(OP_0);
        return;
    }
    if SMALL_NUMBERS.contains(&number) {
        let offset = u8::try_from(number - 1).unwrap_or(0);
        script.push(OP_1 + offset);
        return;
    }
    push_data(script, &script_number_bytes(number));
}

/// Little-endian magnitude, the sign in the top bit of the last byte, a byte added when that bit is
/// taken.
#[must_use]
pub fn script_number_bytes(number: i64) -> Vec<u8> {
    const SIGN_BIT: u8 = 0x80;
    let mut bytes = Vec::new();
    let is_negative = number < 0;
    let mut magnitude = number.unsigned_abs();
    while magnitude > 0 {
        bytes.push(u8::try_from(magnitude & 0xff).unwrap_or(0));
        magnitude >>= 8;
    }
    let Some(last) = bytes.last_mut() else {
        return bytes;
    };
    if *last & SIGN_BIT != 0 {
        bytes.push(if is_negative { SIGN_BIT } else { 0 });
    } else if is_negative {
        *last |= SIGN_BIT;
    }
    bytes
}

/// `<pubkey> OP_CHECKSIG`.
#[must_use]
pub fn pay_to_public_key(public_key: &[u8]) -> Vec<u8> {
    let mut script = Vec::new();
    push_data(&mut script, public_key);
    script.push(OP_CHECKSIG);
    script
}

/// `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG` of a key hash.
#[must_use]
pub fn pay_to_public_key_hash(key_hash: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_DUP, OP_HASH160];
    push_data(&mut script, key_hash);
    script.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
    script
}

/// `OP_HASH160 <HASH160(script)> OP_EQUAL` (`ScriptHash`).
#[must_use]
pub fn pay_to_script_hash(redeem_script: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_HASH160];
    push_data(&mut script, &hash160(redeem_script));
    script.push(OP_EQUAL);
    script
}

/// `OP_0 <HASH160(pubkey)>` (`WitnessV0KeyHash`).
#[must_use]
pub fn pay_to_witness_public_key_hash(public_key: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_0];
    push_data(&mut script, &hash160(public_key));
    script
}

/// `OP_0 <SHA256(script)>` (`WitnessV0ScriptHash`).
#[must_use]
pub fn pay_to_witness_script_hash(witness_script: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_0];
    push_data(&mut script, &sha256(witness_script));
    script
}

/// `<required> <pubkeys…> <count> OP_CHECKMULTISIG`.
#[must_use]
pub fn multisig(required: u32, public_keys: &[Vec<u8>]) -> Vec<u8> {
    let mut script = Vec::new();
    push_number(&mut script, i64::from(required));
    for public_key in public_keys {
        push_data(&mut script, public_key);
    }
    push_number(
        &mut script,
        i64::try_from(public_keys.len()).unwrap_or(i64::MAX),
    );
    script.push(OP_CHECKMULTISIG);
    script
}

/// `OP_RETURN <data>`.
#[must_use]
pub fn null_data(data: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_RETURN];
    push_data(&mut script, data);
    script
}

/// The opcode named `word`, with or without `OP_`: `OP_RESERVED` and every opcode from `OP_NOP` to
/// `MAX_OPCODE` that has a name.
fn opcode_of(word: &str) -> Option<u8> {
    let named = std::iter::once(OP_RESERVED).chain(OP_NOP..=MAX_OPCODE);
    for opcode in named {
        let name = opcode_name(opcode);
        if name == "OP_UNKNOWN" {
            continue;
        }
        if name == word || name.strip_prefix("OP_") == Some(word) {
            return Some(opcode);
        }
    }
    None
}

/// Whether the word is digits, or `-` then digits.
fn is_decimal_word(word: &str) -> bool {
    let digits = word.strip_prefix('-').unwrap_or(word);
    let is_signed_only = word.starts_with('-') && digits.is_empty();
    !is_signed_only && !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// The script a text spells: decimal numbers pushed, `0x…` hex inserted as raw bytes, `'…'` pushed
/// as data, opcode names written.
///
/// # Errors
///
/// The message for a number out of range or an unknown opcode.
pub fn parse_script(text: &str) -> Result<Vec<u8>, String> {
    let mut script = Vec::new();
    for word in text.split(WORD_SEPARATORS) {
        if word.is_empty() {
            continue;
        }
        if is_decimal_word(word) {
            let number = to_integral::<i64>(word.as_bytes())
                .filter(|value| (-MAX_DECIMAL_MAGNITUDE..=MAX_DECIMAL_MAGNITUDE).contains(value))
                .ok_or_else(|| "script parse error: decimal numeric value only allowed in the range -0xFFFFFFFF...0xFFFFFFFF".to_owned())?;
            push_number(&mut script, number);
            continue;
        }
        if let Some(hex) = word.strip_prefix("0x")
            && let Some(raw) = strict_hex(hex)
        {
            script.extend_from_slice(&raw);
            continue;
        }
        if word.len() >= 2
            && let Some(quoted) = word
                .strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
        {
            push_data(&mut script, quoted.as_bytes());
            continue;
        }
        let opcode =
            opcode_of(word).ok_or_else(|| "script parse error: unknown opcode".to_owned())?;
        script.push(opcode);
    }
    Ok(script)
}

/// Even-length, non-empty hex.
#[must_use]
pub fn strict_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    crate::rpc::json::decode_hex(text)
}
