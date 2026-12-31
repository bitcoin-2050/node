//! The output and redeem scripts the wallet builds.

use super::hashes::{hash160, sha256};
use super::keys::PublicKey;

pub const OP_0: u8 = 0x00;
/// `OP_PUSHDATA1`, `OP_PUSHDATA2`, `OP_PUSHDATA4`.
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
/// `OP_1NEGATE`.
const OP_1NEGATE: u8 = 0x4f;
/// `OP_1`; `OP_n` is `OP_1 + n - 1` up to `OP_16`.
pub const OP_1: u8 = 0x51;
pub const OP_DUP: u8 = 0x76;
pub const OP_EQUAL: u8 = 0x87;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKMULTISIG: u8 = 0xae;
pub const OP_NUMEQUAL: u8 = 0x9c;
/// `OP_CHECKSIGADD` (BIP342).
pub const OP_CHECKSIGADD: u8 = 0xba;
/// The largest number `OP_1` to `OP_16` encode.
const MAX_SMALL_NUMBER: i64 = 16;
/// The longest push of `OP_PUSHDATA1` and `OP_PUSHDATA2`.
const MAX_PUSHDATA1_BYTES: usize = 0xff;
const MAX_PUSHDATA2_BYTES: usize = 0xffff;
/// The longest push made with its length as the opcode.
const MAX_DIRECT_PUSH_BYTES: usize = 0x4b;

/// Appends a push of `data` with the shortest opcode.
pub fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    let length = data.len();
    if length <= MAX_DIRECT_PUSH_BYTES {
        script.push(u8::try_from(length).unwrap_or(0));
    } else if length <= MAX_PUSHDATA1_BYTES {
        script.push(OP_PUSHDATA1);
        script.push(u8::try_from(length).unwrap_or(0));
    } else if length <= MAX_PUSHDATA2_BYTES {
        script.push(OP_PUSHDATA2);
        script.extend_from_slice(&u16::try_from(length).unwrap_or(0).to_le_bytes());
    } else {
        script.push(OP_PUSHDATA4);
        script.extend_from_slice(&u32::try_from(length).unwrap_or(0).to_le_bytes());
    }
    script.extend_from_slice(data);
}

/// Appends `number`: `OP_0`, `OP_1NEGATE` and `OP_1` to `OP_16` for small values, a minimal script
/// number push otherwise.
pub fn push_number(script: &mut Vec<u8>, number: i64) {
    if number == 0 {
        script.push(OP_0);
        return;
    }
    if number == -1 {
        script.push(OP_1NEGATE);
        return;
    }
    if (1..=MAX_SMALL_NUMBER).contains(&number) {
        let offset = u8::try_from(number - 1).unwrap_or(0);
        script.push(OP_1 + offset);
        return;
    }
    push_data(script, &script_number_bytes(number));
}

/// The minimal little-endian encoding of a script number, sign in the top bit.
fn script_number_bytes(number: i64) -> Vec<u8> {
    let is_negative = number < 0;
    let mut magnitude = number.unsigned_abs();
    let mut bytes = Vec::new();
    while magnitude > 0 {
        bytes.push(u8::try_from(magnitude & 0xff).unwrap_or(0));
        magnitude >>= 8;
    }
    let Some(last) = bytes.last_mut() else {
        return bytes;
    };
    if *last & 0x80 != 0 {
        bytes.push(if is_negative { 0x80 } else { 0x00 });
    } else if is_negative {
        *last |= 0x80;
    }
    bytes
}

/// `<key> OP_CHECKSIG`.
#[must_use]
pub fn pay_to_public_key(key: &PublicKey) -> Vec<u8> {
    let mut script = Vec::new();
    push_data(&mut script, &key.to_bytes());
    script.push(OP_CHECKSIG);
    script
}

/// `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG` (P2PKH).
#[must_use]
pub fn pay_to_public_key_hash(key_hash: &[u8; 20]) -> Vec<u8> {
    let mut script = vec![OP_DUP, OP_HASH160];
    push_data(&mut script, key_hash);
    script.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
    script
}

/// `OP_0 <hash>` (P2WPKH).
#[must_use]
pub fn pay_to_witness_public_key_hash(key_hash: &[u8; 20]) -> Vec<u8> {
    let mut script = vec![OP_0];
    push_data(&mut script, key_hash);
    script
}

/// `OP_HASH160 <hash160(redeem)> OP_EQUAL` (P2SH).
#[must_use]
pub fn pay_to_script_hash(redeem_script: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_HASH160];
    push_data(&mut script, &hash160(redeem_script));
    script.push(OP_EQUAL);
    script
}

/// `OP_0 <sha256(witness script)>` (P2WSH).
#[must_use]
pub fn pay_to_witness_script_hash(witness_script: &[u8]) -> Vec<u8> {
    let mut script = vec![OP_0];
    push_data(&mut script, &sha256(witness_script));
    script
}

/// `OP_1 <output key>` (P2TR).
#[must_use]
pub fn pay_to_taproot(output_key: &[u8; 32]) -> Vec<u8> {
    let mut script = vec![OP_1];
    push_data(&mut script, output_key);
    script
}

/// `OP_m <keys…> OP_n OP_CHECKMULTISIG`.
#[must_use]
pub fn multisig(threshold: u32, keys: &[PublicKey]) -> Vec<u8> {
    let mut script = Vec::new();
    push_number(&mut script, i64::from(threshold));
    for key in keys {
        push_data(&mut script, &key.to_bytes());
    }
    let key_count = i64::try_from(keys.len()).unwrap_or(i64::MAX);
    push_number(&mut script, key_count);
    script.push(OP_CHECKMULTISIG);
    script
}

/// `<x1> OP_CHECKSIG <x2> OP_CHECKSIGADD … <m> OP_NUMEQUAL` (BIP387 `multi_a`).
#[must_use]
pub fn multi_a(threshold: u32, x_only_keys: &[[u8; 32]]) -> Vec<u8> {
    let mut script = Vec::new();
    for (position, key) in x_only_keys.iter().enumerate() {
        push_data(&mut script, key);
        let opcode = if position == 0 {
            OP_CHECKSIG
        } else {
            OP_CHECKSIGADD
        };
        script.push(opcode);
    }
    push_number(&mut script, i64::from(threshold));
    script.push(OP_NUMEQUAL);
    script
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        crate::wallet::descriptor::display::hex_of(bytes)
    }

    fn key_of(text: &str) -> PublicKey {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|position| u8::from_str_radix(&text[position..position + 2], 16).unwrap())
            .collect();
        PublicKey::from_slice(&bytes).unwrap()
    }

    const GENERATOR: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    #[test]
    fn passing_p2pkh_and_p2wpkh_of_the_generator_are_the_known_scripts() {
        let key_hash = key_of(GENERATOR).key_id().0;
        assert_eq!(
            hex(&pay_to_public_key_hash(&key_hash)),
            "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"
        );
        assert_eq!(
            hex(&pay_to_witness_public_key_hash(&key_hash)),
            "0014751e76e8199196d454941c45d1b3a323f1433bd6"
        );
    }

    #[test]
    fn breaking_numbers_above_sixteen_are_pushed_not_opcodes() {
        let mut script = Vec::new();
        push_number(&mut script, 17);
        assert_eq!(script, vec![0x01, 0x11]);
        let mut negative = Vec::new();
        push_number(&mut negative, -129);
        assert_eq!(negative, vec![0x02, 0x81, 0x80]);
    }

    #[test]
    fn neutral_large_pushes_use_pushdata_opcodes() {
        let mut script = Vec::new();
        push_data(&mut script, &[7; 76]);
        assert_eq!(script.get(..2), Some(&[OP_PUSHDATA1, 76][..]));
        let mut longer = Vec::new();
        push_data(&mut longer, &[7; 256]);
        assert_eq!(longer.get(..3), Some(&[OP_PUSHDATA2, 0x00, 0x01][..]));
    }

    #[test]
    fn inverse_a_one_of_one_multisig_starts_and_ends_with_its_counts() {
        let script = multisig(1, &[key_of(GENERATOR)]);
        assert_eq!(script.first(), Some(&OP_1));
        assert_eq!(
            script.get(script.len() - 2..),
            Some(&[OP_1, OP_CHECKMULTISIG][..])
        );
    }

    #[test]
    fn derived_p2sh_and_p2wsh_commit_to_their_script() {
        let redeem = pay_to_public_key(&key_of(GENERATOR));
        let script_hash_output = pay_to_script_hash(&redeem);
        assert_eq!(script_hash_output.get(2..22), Some(&hash160(&redeem)[..]));
        let witness_output = pay_to_witness_script_hash(&redeem);
        assert_eq!(witness_output.get(2..), Some(&sha256(&redeem)[..]));
        let multi = multi_a(2, &[[1; 32], [2; 32]]);
        assert_eq!(multi.last(), Some(&OP_NUMEQUAL));
    }
}
