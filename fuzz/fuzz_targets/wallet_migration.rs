//! The migration of a legacy wallet (`bitcoin2050::wallet::migration::migrate_records`) on any records that a file could hold, keys that
//! read among them: it refuses, or gives wallets that load.

#![no_main]

use bitcoin2050::chain::ChainName;
use bitcoin2050::wallet::keys::PrivateKey;
use bitcoin2050::wallet::migration::{MigrationRequest, migrate_records};
use bitcoin2050::wallet::model::Wallet;
use bitcoin2050::wallet::options::WalletOptions;
use bitcoin2050::wallet::storage::WalletStore;
use bitcoin2050::wallet::storage::legacy_wallet::WalletRecord;
use bitcoin2050::wallet::storage::memory::MemoryStore;
use bitcoin2050::wallet::storage::records::{
    encode_bytes, encode_descriptor_key_value, record_key,
};
use libfuzzer_sys::fuzz_target;

const CHAIN: ChainName = ChainName::Regtest;
const KINDS: [&str; 20] = [
    "key",
    "ckey",
    "wkey",
    "keymeta",
    "cscript",
    "watchs",
    "watchmeta",
    "hdchain",
    "defaultkey",
    "pool",
    "flags",
    "mkey",
    "tx",
    "name",
    "purpose",
    "destdata",
    "orderposnext",
    "bestblock",
    "lockedutxo",
    "acentry",
];

/// Takes `count` bytes, or all that is left.
fn take<'input>(input: &mut &'input [u8], count: usize) -> &'input [u8] {
    let (taken, rest) = input.split_at(count.min(input.len()));
    *input = rest;
    taken
}

fn byte(input: &mut &[u8]) -> u8 {
    take(input, 1).first().copied().unwrap_or(0)
}

/// A private key that reads, with its public key.
fn key_record(secret: u8, is_compressed: bool) -> Option<WalletRecord> {
    let private_key = PrivateKey::from_bytes(&[secret; 32], is_compressed)?;
    let public_key = private_key.public_key();
    let key = record_key("key", &encode_bytes(&public_key.to_bytes()));
    Some((
        key,
        encode_descriptor_key_value(&public_key, &private_key).to_vec(),
    ))
}

/// A record of one of the kinds, its fields taken from the input.
fn any_record(input: &mut &[u8]) -> WalletRecord {
    let kind = KINDS[usize::from(byte(input)) % KINDS.len()];
    let suffix_length = usize::from(byte(input));
    let value_length = usize::from(byte(input));
    let suffix = take(input, suffix_length);
    (record_key(kind, suffix), take(input, value_length).to_vec())
}

fuzz_target!(|input: &[u8]| {
    let mut input = input;
    let mut records: Vec<WalletRecord> = Vec::new();
    for _ in 0..byte(&mut input) % 4 {
        let choice = byte(&mut input);
        records.extend(key_record(choice, choice % 5 != 0));
    }
    while !input.is_empty() {
        records.push(any_record(&mut input));
    }
    let options = WalletOptions {
        keypool_size: 1,
        ..WalletOptions::default()
    };
    let request = MigrationRequest {
        name: "fuzzed",
        chain: CHAIN,
        options: &options,
        passphrase: None,
        now: 1_800_000_000,
    };
    let Ok(migrated) = migrate_records(records, &request) else {
        return;
    };
    for batch in [migrated.main, migrated.watch_only, migrated.solvables]
        .into_iter()
        .flatten()
    {
        let mut store = MemoryStore::new();
        store
            .apply(&batch)
            .expect("a store in memory takes everything");
        let loaded = Wallet::load("fuzzed", CHAIN, Box::new(store), options.clone());
        assert!(loaded.is_ok(), "a new wallet does not load: {loaded:?}");
    }
});
