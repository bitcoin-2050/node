//! The records of the format: the kinds of keys (BIP174, BIP370, BIP371, BIP373), and how one is
//! written.

use crate::wallet::serialize::write_var_bytes;

/// The first bytes of a PSBT: `psbt`, then 0xff.
pub(super) const MAGIC: [u8; 5] = [b'p', b's', b'b', b't', 0xff];
/// What ends a map: a key of no length.
const MAP_END: u8 = 0x00;
/// An extended public key: 4 bytes of version, then the 74 of BIP32.
pub(super) const EXTENDED_KEY_BYTES: usize = 78;
/// The version bytes at the head of it.
pub(crate) const EXTENDED_KEY_VERSION_BYTES: usize = 4;
/// The kind of a program's own fields, in every map.
pub(super) const PROPRIETARY: u8 = 0xfc;

/// The kinds of the global map.
pub(super) mod global {
    pub(in crate::psbt) const UNSIGNED_TRANSACTION: u8 = 0x00;
    pub(in crate::psbt) const EXTENDED_KEY: u8 = 0x01;
    pub(in crate::psbt) const TRANSACTION_VERSION: u8 = 0x02;
    pub(in crate::psbt) const FALLBACK_LOCK_TIME: u8 = 0x03;
    pub(in crate::psbt) const INPUT_COUNT: u8 = 0x04;
    pub(in crate::psbt) const OUTPUT_COUNT: u8 = 0x05;
    pub(in crate::psbt) const MODIFIABLE: u8 = 0x06;
    pub(in crate::psbt) const VERSION: u8 = 0xfb;
}

/// The kinds of an input's map.
pub(super) mod input {
    pub(in crate::psbt) const PREVIOUS_TRANSACTION: u8 = 0x00;
    pub(in crate::psbt) const WITNESS_UTXO: u8 = 0x01;
    pub(in crate::psbt) const PARTIAL_SIGNATURE: u8 = 0x02;
    pub(in crate::psbt) const SIGHASH_TYPE: u8 = 0x03;
    pub(in crate::psbt) const REDEEM_SCRIPT: u8 = 0x04;
    pub(in crate::psbt) const WITNESS_SCRIPT: u8 = 0x05;
    pub(in crate::psbt) const KEY_PATH: u8 = 0x06;
    pub(in crate::psbt) const FINAL_SCRIPT_SIG: u8 = 0x07;
    pub(in crate::psbt) const FINAL_WITNESS: u8 = 0x08;
    pub(in crate::psbt) const RIPEMD160: u8 = 0x0a;
    pub(in crate::psbt) const SHA256: u8 = 0x0b;
    pub(in crate::psbt) const HASH160: u8 = 0x0c;
    pub(in crate::psbt) const HASH256: u8 = 0x0d;
    pub(in crate::psbt) const PREVIOUS_TXID: u8 = 0x0e;
    pub(in crate::psbt) const OUTPUT_INDEX: u8 = 0x0f;
    pub(in crate::psbt) const SEQUENCE: u8 = 0x10;
    pub(in crate::psbt) const REQUIRED_TIME: u8 = 0x11;
    pub(in crate::psbt) const REQUIRED_HEIGHT: u8 = 0x12;
    pub(in crate::psbt) const TAPROOT_KEY_SIGNATURE: u8 = 0x13;
    pub(in crate::psbt) const TAPROOT_SCRIPT_SIGNATURE: u8 = 0x14;
    pub(in crate::psbt) const TAPROOT_LEAF_SCRIPT: u8 = 0x15;
    pub(in crate::psbt) const TAPROOT_KEY_PATH: u8 = 0x16;
    pub(in crate::psbt) const TAPROOT_INTERNAL_KEY: u8 = 0x17;
    pub(in crate::psbt) const TAPROOT_MERKLE_ROOT: u8 = 0x18;
    pub(in crate::psbt) const MUSIG_PARTICIPANTS: u8 = 0x1a;
    pub(in crate::psbt) const MUSIG_PUBLIC_NONCE: u8 = 0x1b;
    pub(in crate::psbt) const MUSIG_PARTIAL_SIGNATURE: u8 = 0x1c;
}

/// The kinds of an output's map.
pub(super) mod output {
    pub(in crate::psbt) const REDEEM_SCRIPT: u8 = 0x00;
    pub(in crate::psbt) const WITNESS_SCRIPT: u8 = 0x01;
    pub(in crate::psbt) const KEY_PATH: u8 = 0x02;
    pub(in crate::psbt) const AMOUNT: u8 = 0x03;
    pub(in crate::psbt) const SCRIPT: u8 = 0x04;
    pub(in crate::psbt) const TAPROOT_INTERNAL_KEY: u8 = 0x05;
    pub(in crate::psbt) const TAPROOT_TREE: u8 = 0x06;
    pub(in crate::psbt) const TAPROOT_KEY_PATH: u8 = 0x07;
    pub(in crate::psbt) const MUSIG_PARTICIPANTS: u8 = 0x08;
}

/// Writes the record of `kind`, `key_data` and `value`.
pub(super) fn write_record(out: &mut Vec<u8>, kind: u8, key_data: &[u8], value: &[u8]) {
    let mut key = Vec::with_capacity(key_data.len().saturating_add(1));
    key.push(kind);
    key.extend_from_slice(key_data);
    write_whole_record(out, &key, value);
}

/// Writes the record whose key, kind included, is `key`.
pub(super) fn write_whole_record(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    write_var_bytes(out, key);
    write_var_bytes(out, value);
}

/// Ends the map.
pub(super) fn end_map(out: &mut Vec<u8>) {
    out.push(MAP_END);
}
