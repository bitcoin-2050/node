//! What the wallet and the calls were given is looked for in the whole memory of this program once it has served: its heap, its stacks. A passphrase, a
//! key: nothing of them is left.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use bitcoin2050_block_files::NetworkMagic;
use zeroize::{Zeroize, Zeroizing};

use crate::chain::ChainName;
use crate::random::NodeRandom;
use crate::rpc::http::RequestParser;
use crate::rpc::server::read_request;
use crate::script_signing::memory_search_test_support::{Masked, write_over_the_stack};
use crate::wallet::crypter::{
    decrypt_master_key, decrypt_private_key, encrypt_master_key_with, encrypt_private_key,
    new_master_key, new_master_key_template,
};
use crate::wallet::descriptor::display::hex_of;
use crate::wallet::keys::PrivateKey;
use crate::wallet::migration::{MigrationRequest, migrate_records};
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::log_file::LogFileStore;
use crate::wallet::storage::records::{encode_bytes, encode_descriptor_key_value, record_key};
use crate::wallet::storage::{RecordBatch, WalletStore};

/// Bytes at the start of a block given back to the system may be written over: what is looked for comes after them.
const SOUGHT_FROM: usize = 32;

/// A passphrase of 64 letters that nobody else in this program has.
fn new_passphrase() -> Zeroizing<String> {
    let mut drawn = NodeRandom::from_system().unwrap().next_32_bytes();
    let passphrase = Zeroizing::new(hex_of(&drawn));
    drawn.zeroize();
    passphrase
}

/// The bytes of the call that opens a wallet with `passphrase`.
fn call_with(passphrase: &str) -> Zeroizing<Vec<u8>> {
    let body = Zeroizing::new(format!(
        r#"{{"method":"walletpassphrase","params":["{passphrase}",60],"id":1}}"#
    ));
    let mut bytes = Zeroizing::new(Vec::with_capacity(1_024));
    bytes.extend_from_slice(b"POST / HTTP/1.1\r\nHost: node\r\n");
    bytes.extend_from_slice(b"Content-Length: ");
    bytes.extend_from_slice(body.len().to_string().as_bytes());
    bytes.extend_from_slice(b"\r\n\r\n");
    bytes.extend_from_slice(body.as_bytes());
    bytes
}

/// A call with a passphrase that comes in two pieces, the first of `first_bytes`, read and let go of; what is looked for then, and the reader of the
/// connection, which stays open.
#[inline(never)]
fn answered_in_two_pieces(first_bytes: usize) -> (Masked, RequestParser) {
    let passphrase = new_passphrase();
    let sought = Masked::starting(&passphrase.as_bytes()[SOUGHT_FROM..]);
    // A letter that is written as an escape comes before it.
    let bytes = call_with(&Zeroizing::new(format!("\\u00e9{}", *passphrase)));
    let mut parser = RequestParser::new();
    let (first, second) = bytes.split_at(first_bytes);
    assert_eq!(parser.push_bytes(first).unwrap(), None);
    let request = parser.push_bytes(second).unwrap().unwrap();
    let read = read_request(&request.body).unwrap();
    let given = read.value["params"][0].as_str().unwrap();
    assert_eq!(given.len(), 'é'.len_utf8() + passphrase.len());
    assert!(sought.places_in_memory() > 0, "it is being answered");
    (sought, parser)
}

/// It comes whole, cut before its end, in the middle, or right after it.
#[test]
fn breaking_a_passphrase_that_was_answered_is_nowhere_in_the_memory() {
    for first_bytes in [0, 120, 150, 170] {
        let (sought, parser) = answered_in_two_pieces(first_bytes);

        assert_eq!(sought.places_in_memory(), 0, "cut at {first_bytes}");
        drop(parser);
    }
}

/// A wallet is encrypted, opened with its passphrase, reads a private key, and is locked. What is looked for then: its master key, and that private key.
#[inline(never)]
fn keys_of_a_wallet_that_was_locked() -> [Masked; 2] {
    let passphrase = new_passphrase();
    let master_key = new_master_key().unwrap();
    let secret = Zeroizing::new(NodeRandom::from_system().unwrap().next_32_bytes());
    let private_key = PrivateKey::from_bytes(&secret, true).unwrap();
    let public_key = private_key.public_key();
    let template = new_master_key_template().unwrap();
    let stored =
        encrypt_master_key_with(passphrase.as_bytes(), &master_key, &template, 10).unwrap();
    let ciphertext = encrypt_private_key(&master_key, &private_key);

    let opened = decrypt_master_key(passphrase.as_bytes(), &stored).unwrap();
    let read_back = decrypt_private_key(&opened, &ciphertext, &public_key).unwrap();
    assert_eq!(read_back.public_key(), public_key);
    // Their second halves: the calls that follow write over the first.
    [
        Masked::starting(&master_key[16..]),
        Masked::starting(&secret[16..]),
    ]
}

#[test]
fn breaking_the_keys_of_a_wallet_that_was_locked_are_nowhere_in_the_memory() {
    let sought = keys_of_a_wallet_that_was_locked();
    // The last call that the test made of the key left it on the stack: in the program, those of the lock come after.
    write_over_the_stack(8);

    assert_eq!(sought.map(|key| key.places_in_memory()), [0, 0]);
}

/// Keys written in the clear, then replaced: once the wallet is closed, the batches, the journal and the records that held them have left nothing.
#[test]
fn derived_a_record_erased_is_nowhere_in_the_memory_once_the_wallet_is_closed() {
    let directory =
        crate::test_folders::own_folder().join(format!("node-secrets-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("wallet.dat");
    let secret = new_passphrase();
    let sought = Masked::starting(&secret.as_bytes()[SOUGHT_FROM..]);
    let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
    for number in 0..20_u8 {
        let mut written = RecordBatch::new();
        written.put(vec![number; 40], secret.as_bytes().to_vec());
        store.apply(&written).unwrap();
    }
    drop(secret);

    let mut erased = RecordBatch::new();
    for number in 0..20_u8 {
        erased.erase(vec![number; 40]);
    }
    erased.put(b"kept".to_vec(), b"1".to_vec());
    erased.remove_erased_values_from_the_file();
    store.apply(&erased).unwrap();
    let kept: BTreeMap<_, _> = store.records().clone();
    drop((store, erased));

    assert_eq!(kept.len(), 1);
    assert_eq!(sought.places_in_memory(), 0);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The records of a legacy wallet are read, their keys go to a new wallet, and that one is closed. A piece of memory given back is soon used again: of
/// several keys, some would still lie there.
#[test]
fn derived_nothing_of_the_migrated_keys_is_left_in_the_memory() {
    let sought = keys_of_a_wallet_that_was_migrated();
    write_over_the_stack(8);

    assert_eq!(sought.map(|key| key.places_in_memory()), [0; MIGRATED_KEYS]);
}

const MIGRATED_KEYS: usize = 8;

#[inline(never)]
fn keys_of_a_wallet_that_was_migrated() -> [Masked; MIGRATED_KEYS] {
    let mut records = Vec::new();
    let sought = [(); MIGRATED_KEYS].map(|()| {
        let private_key = PrivateKey::random().unwrap();
        let public_key = private_key.public_key();
        records.push((
            record_key("key", &encode_bytes(&public_key.to_bytes())),
            encode_descriptor_key_value(&public_key, &private_key).to_vec(),
        ));
        Masked::starting(&private_key.secret_bytes()[16..])
    });
    let options = WalletOptions {
        keypool_size: 1,
        ..WalletOptions::default()
    };
    let request = MigrationRequest {
        name: "old",
        chain: ChainName::Regtest,
        options: &options,
        passphrase: None,
        now: 1_800_000_000,
    };
    let migrated = migrate_records(records, &request).unwrap();
    assert!(sought[0].places_in_memory() > 0, "the new wallet has it");
    drop(migrated);
    sought
}

/// A search reads the memory piece by piece into a room of its own, where a secret still in use elsewhere lies for a moment. Another search never finds it
/// there, once it is wiped where it was.
#[test]
fn neutral_what_a_search_reads_is_not_found_by_another() {
    const SECRETS: usize = 8;
    const IN_USE: Duration = Duration::from_millis(30);
    let is_over = AtomicBool::new(false);

    let found = thread::scope(|scope| {
        scope.spawn(|| {
            let of_nobody = Masked::starting(new_passphrase().as_bytes());
            while !is_over.load(Ordering::Acquire) {
                of_nobody.places_in_memory();
            }
        });
        let found = [(); SECRETS].map(|()| {
            let passphrase = new_passphrase();
            let sought = Masked::starting(&passphrase.as_bytes()[SOUGHT_FROM..]);
            thread::sleep(IN_USE);
            drop(passphrase);
            sought.places_in_memory()
        });
        is_over.store(true, Ordering::Release);
        found
    });

    assert_eq!(found, [0; SECRETS]);
}
