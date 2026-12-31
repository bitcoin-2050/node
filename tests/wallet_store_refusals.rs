//! What a wallet does when its disk refuses a write, and what its file then holds.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use bitcoin2050::chain::ChainName;
use bitcoin2050::wallet::descriptor::{ChecksumRequirement, OutputType, parse};
use bitcoin2050::wallet::keys::extended::ExtendedPrivateKey;
use bitcoin2050::wallet::model::addresses::DescriptorImport;
use bitcoin2050::wallet::model::coins::LockPersistence;
use bitcoin2050::wallet::model::descriptor_manager::DescriptorManager;
use bitcoin2050::wallet::model::encryption::PassphraseError;
use bitcoin2050::wallet::model::transaction::TransactionState;
use bitcoin2050::wallet::model::{CreateOptions, InitialContents, Wallet};
use bitcoin2050::wallet::options::WalletOptions;
use bitcoin2050::wallet::storage::log_file::LogFileStore;
use bitcoin2050::wallet::storage::memory::MemoryStore;
use bitcoin2050::wallet::storage::records::{prefix, split_key};
use bitcoin2050::wallet::storage::{RecordBatch, StoreError, WalletStore};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};

const PASSPHRASE: &[u8] = b"refusals passphrase";
const WRONG_PASSPHRASE: &[u8] = b"another passphrase";
/// The wallets' creation time, in seconds since 1970.
const CREATION_TIME_SECONDS: u64 = 1_800_000_000;
const NOW_SECONDS: u32 = 1_800_000_100;
const RELOCK_TIME_SECONDS: i64 = 1_800_000_600;
/// A small keypool: the tests derive few keys, and quickly.
const TEST_KEYPOOL_SIZE: u32 = 3;
/// No write is refused.
const NEVER: u32 = u32::MAX;

type Records = BTreeMap<Vec<u8>, Vec<u8>>;

/// A store in memory whose writes are refused, as a full disk does, once `writes_left` have been
/// taken.
struct CountingStore {
    held: MemoryStore,
    writes_left: Arc<AtomicU32>,
}

impl WalletStore for CountingStore {
    fn records(&self) -> &Records {
        self.held.records()
    }

    fn apply(&mut self, batch: &RecordBatch) -> Result<(), StoreError> {
        match self.writes_left.load(Ordering::SeqCst) {
            0 => {
                return Err(StoreError::FileSystem(io::Error::from(
                    io::ErrorKind::StorageFull,
                )));
            }
            NEVER => {}
            writes_left => self.writes_left.store(writes_left - 1, Ordering::SeqCst),
        }
        self.held.apply(batch)
    }

    /// To another disk, which has room.
    fn backup(&self, destination: &Path) -> Result<(), StoreError> {
        let mut records = RecordBatch::new();
        for (key, value) in self.records() {
            records.put(key.clone(), value.clone());
        }
        LogFileStore::create(destination, NetworkMagic::REGTEST)?.apply(&records)
    }

    fn format_name(&self) -> &'static str {
        self.held.format_name()
    }
}

fn scratch_directory(name: &str) -> PathBuf {
    let directory =
        test_folders::own_folder().join(format!("wallet-refusals-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn test_options() -> WalletOptions {
    WalletOptions {
        keypool_size: TEST_KEYPOOL_SIZE,
        ..WalletOptions::default()
    }
}

fn new_wallet(store: Box<dyn WalletStore>, contents: InitialContents) -> Wallet {
    let create = CreateOptions {
        contents,
        creation_time: CREATION_TIME_SECONDS,
        ..CreateOptions::default()
    };
    Wallet::create(
        "refusals",
        ChainName::Regtest,
        store,
        test_options(),
        &create,
    )
    .unwrap()
}

/// A wallet with its keys, and the count of writes its store still takes.
fn wallet_on_a_counting_store() -> (Wallet, Arc<AtomicU32>) {
    let writes_left = Arc::new(AtomicU32::new(NEVER));
    let store = CountingStore {
        held: MemoryStore::new(),
        writes_left: Arc::clone(&writes_left),
    };
    (
        new_wallet(Box::new(store), InitialContents::GeneratedKeys),
        writes_left,
    )
}

fn loaded_from(records: &Records) -> Wallet {
    let mut batch = RecordBatch::new();
    for (key, value) in records {
        batch.put(key.clone(), value.clone());
    }
    let mut store = MemoryStore::new();
    store.apply(&batch).unwrap();
    Wallet::load(
        "refusals",
        ChainName::Regtest,
        Box::new(store),
        test_options(),
    )
    .unwrap()
}

/// A descriptor made elsewhere, with its private key: `wpkh(…/0/*)`, or `wpkh(…/0/0)` when it is
/// not ranged.
fn import_of(derivation: &str, range: (i32, i32, i32)) -> DescriptorImport {
    let master = ExtendedPrivateKey::from_seed(&[0x5a; 32]).unwrap();
    let text = format!(
        "wpkh({}/0/{derivation})",
        &*master.encode(ChainName::Regtest)
    );
    let parsed = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
    DescriptorImport {
        descriptor: parsed.descriptors.first().unwrap().clone(),
        keys: parsed.keys,
        range,
        creation_time: CREATION_TIME_SECONDS,
        label: "imported".to_owned(),
        is_internal: false,
    }
}

fn ranged_import() -> DescriptorImport {
    import_of("*", (0, 3, 0))
}

fn has_prefix(key: &[u8], wanted: &str) -> bool {
    split_key(key).is_some_and(|(record_prefix, _)| record_prefix == wanted)
}

fn clear_key_count(records: &Records) -> usize {
    records
        .keys()
        .filter(|key| has_prefix(key, prefix::DESCRIPTOR_KEY))
        .count()
}

/// The records of an encrypted wallet that also holds an imported key in the clear.
fn records_with_a_key_left_in_the_clear(contents: InitialContents) -> Records {
    let mut importing = new_wallet(Box::new(MemoryStore::new()), InitialContents::Blank);
    importing.import_descriptor(&ranged_import()).unwrap();
    let mut encrypted = new_wallet(Box::new(MemoryStore::new()), contents);
    encrypted
        .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
        .unwrap();
    let mut records = encrypted.records().clone();
    for (key, value) in importing.records() {
        let is_about_the_descriptor = has_prefix(key, prefix::DESCRIPTOR)
            || has_prefix(key, prefix::DESCRIPTOR_KEY)
            || has_prefix(key, prefix::DESCRIPTOR_CACHE);
        if is_about_the_descriptor {
            records.insert(key.clone(), value.clone());
        }
    }
    assert_eq!(clear_key_count(&records), 1);
    records
}

fn payment_to(script_pubkey: Vec<u8>) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: outpoint_of([0xee; 32]),
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(1_000_000),
            script_pubkey: script_pubkey.into(),
        }],
        lock_time: 0,
    }
}

fn outpoint_of(txid_bytes: [u8; 32]) -> OutPoint {
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(txid_bytes)),
        output_index: 0,
    }
}

#[test]
fn passing_an_encrypted_wallet_opens_from_its_file_with_every_key() {
    let path = scratch_directory("encrypted-reopened").join("wallet.dat");
    let created = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
    let mut wallet = new_wallet(Box::new(created), InitialContents::GeneratedKeys);
    let descriptor_count = wallet.managers().len();
    wallet
        .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
        .unwrap();
    drop(wallet);

    let opened = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
    let mut reopened = Wallet::load(
        "refusals",
        ChainName::Regtest,
        Box::new(opened),
        test_options(),
    )
    .unwrap();

    reopened.unlock(PASSPHRASE, RELOCK_TIME_SECONDS).unwrap();
    // The old descriptors, and as many of the new seed.
    assert_eq!(reopened.managers().len(), 2 * descriptor_count);
    assert!(
        reopened
            .managers()
            .values()
            .all(DescriptorManager::has_encrypted_keys)
    );
}

/// Whichever write of the encryption the disk refuses, an address given afterwards is one whose key
/// the file holds.
#[test]
fn breaking_a_seed_the_disk_refuses_never_gives_an_address() {
    for writes_taken in 0..2 {
        let (mut wallet, writes_left) = wallet_on_a_counting_store();
        writes_left.store(writes_taken, Ordering::SeqCst);
        // The first pass refuses the encryption, the second may take it whole: what matters is what
        // the wallet gives next.
        wallet
            .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
            .ok();
        writes_left.store(NEVER, Ordering::SeqCst);
        if wallet.is_encrypted() {
            wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS).unwrap();
        }

        let script = wallet.new_receiving_script(OutputType::Bech32, "").unwrap();

        assert!(
            loaded_from(wallet.records()).is_mine(&script),
            "after {writes_taken} writes taken"
        );
    }
}

#[test]
fn breaking_an_import_the_disk_refuses_leaves_no_trace_in_memory() {
    let (mut wallet, writes_left) = wallet_on_a_counting_store();
    let descriptors_before: Vec<_> = wallet.managers().keys().copied().collect();
    let records_before = wallet.records().clone();
    writes_left.store(0, Ordering::SeqCst);

    let refused = wallet.import_descriptor(&import_of("0", (0, 1, 0)));

    let full_disk = io::Error::from(io::ErrorKind::StorageFull).to_string();
    assert_eq!(refused, Err(full_disk));
    let descriptors_after: Vec<_> = wallet.managers().keys().copied().collect();
    assert_eq!(descriptors_after, descriptors_before);
    assert!(wallet.address_book().is_empty());
    assert_eq!(wallet.records(), &records_before);
}

#[test]
fn breaking_a_locked_wallet_takes_no_private_key() {
    let mut wallet = new_wallet(Box::new(MemoryStore::new()), InitialContents::GeneratedKeys);
    wallet
        .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
        .unwrap();
    let records_before = wallet.records().clone();

    let refused = wallet.import_descriptor(&ranged_import());

    assert_eq!(
        refused.unwrap_err(),
        "the wallet is locked, and a private key is only added encrypted"
    );
    assert_eq!(wallet.records(), &records_before);
}

/// With no encrypted key to vouch for it, a passphrase must not become the one a clear key is
/// encrypted under.
#[test]
fn breaking_a_passphrase_no_encrypted_key_vouches_for_is_refused() {
    let records = records_with_a_key_left_in_the_clear(InitialContents::Blank);
    let mut wallet = loaded_from(&records);

    assert_eq!(
        wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS),
        Err(PassphraseError::Incorrect)
    );
    assert_eq!(wallet.records(), &records);
}

/// A wallet's journal rewritten at its opening goes on from its end.
#[test]
fn breaking_the_write_after_a_rewritten_journal_keeps_what_was_there() {
    const LARGE_VALUE_BYTES: usize = 1 << 20;
    let path = scratch_directory("rewritten").join("wallet.dat");
    let mut grown = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
    for fill_byte in 0..4 {
        let large_value = vec![fill_byte; LARGE_VALUE_BYTES];
        grown.apply(&batch_of(b"replaced", &large_value)).unwrap();
    }
    grown.apply(&batch_of(b"replaced", b"small")).unwrap();
    let bytes_before = std::fs::metadata(&path).unwrap().len();
    drop(grown);

    let mut rewritten = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
    let bytes_after = std::fs::metadata(&path).unwrap().len();
    assert!(bytes_after < bytes_before, "the journal was not rewritten");
    rewritten.apply(&batch_of(b"later", b"3")).unwrap();
    drop(rewritten);

    let reopened = LogFileStore::open(&path, NetworkMagic::REGTEST)
        .map(|journal| journal.records().clone())
        .map_err(|error| error.to_string());
    let expected = Records::from([
        (b"replaced".to_vec(), b"small".to_vec()),
        (b"later".to_vec(), b"3".to_vec()),
    ]);
    assert_eq!(reopened, Ok(expected));
}

fn batch_of(key: &[u8], value: &[u8]) -> RecordBatch {
    let mut batch = RecordBatch::new();
    batch.put(key.to_vec(), value.to_vec());
    batch
}

/// What only memory knows survives a refused write: a lock not written, a transaction in the
/// mempool, the unlocking.
#[test]
fn neutral_a_refused_write_changes_nothing_that_only_memory_knows() {
    let (mut wallet, writes_left) = wallet_on_a_counting_store();
    wallet
        .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
        .unwrap();
    wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS).unwrap();
    let script = wallet.new_receiving_script(OutputType::Bech32, "").unwrap();
    let payment = payment_to(script);
    wallet
        .transaction_added_to_mempool(&payment, NOW_SECONDS)
        .unwrap();
    let locked = outpoint_of([0xaa; 32]);
    wallet.lock_coin(locked, LockPersistence::InMemory).unwrap();
    writes_left.store(0, Ordering::SeqCst);

    let refused = wallet.new_receiving_script(OutputType::Bech32, "");

    assert!(refused.is_err());
    assert_eq!(
        wallet.transactions()[&payment.txid()].state,
        TransactionState::InMempool
    );
    assert_eq!(wallet.locked_coins().get(&locked), Some(&false));
    assert!(!wallet.is_locked());
    assert_eq!(wallet.relock_time(), RELOCK_TIME_SECONDS);
}

/// A wallet that already holds a key in the clear opens with its passphrase, and the key is then
/// encrypted.
#[test]
fn inverse_a_key_left_in_the_clear_is_encrypted_at_the_next_unlocking() {
    let records = records_with_a_key_left_in_the_clear(InitialContents::GeneratedKeys);
    let mut wallet = loaded_from(&records);
    assert_eq!(
        wallet.unlock(WRONG_PASSPHRASE, RELOCK_TIME_SECONDS),
        Err(PassphraseError::Incorrect)
    );
    assert_eq!(clear_key_count(wallet.records()), 1);

    wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS).unwrap();

    assert_eq!(clear_key_count(wallet.records()), 0);
    let mut reloaded = loaded_from(wallet.records());
    reloaded.unlock(PASSPHRASE, RELOCK_TIME_SECONDS).unwrap();
    let imported = ranged_import();
    let (key_id, _) = imported.keys.iter().next().unwrap();
    let keys = reloaded.all_signing_keys().unwrap();
    assert!(keys.iter().any(|(held_id, _)| held_id == key_id));
}

/// The disk of the wallet takes no more, and its owner copies it to another one: the copy is made, with every key.
#[test]
fn breaking_a_wallet_whose_disk_is_full_is_copied_to_another_one() {
    let (mut wallet, writes_left) = wallet_on_a_counting_store();
    let descriptor_count = wallet.managers().len();
    writes_left.store(0, Ordering::SeqCst);
    let copy = scratch_directory("copied-when-full").join("copy.dat");

    wallet.back_up_at_the_last_block(&copy).unwrap();

    let opened = LogFileStore::open(&copy, NetworkMagic::REGTEST).unwrap();
    assert_eq!(opened.records(), wallet.records());
    assert_eq!(clear_key_count(opened.records()), descriptor_count);
}

/// The other disk is the one that refuses: that is told, and the wallet is as it was.
#[test]
fn inverse_a_copy_that_its_own_disk_refuses_is_not_said_to_be_made() {
    let (mut wallet, _writes_left) = wallet_on_a_counting_store();
    let nowhere = scratch_directory("copied-nowhere").join("absent/copy.dat");

    assert!(wallet.back_up_at_the_last_block(&nowhere).is_err());

    assert!(!nowhere.exists());
    assert_eq!(
        wallet.managers().len(),
        loaded_from(wallet.records()).managers().len()
    );
}

/// After any refused write, the wallet in memory is the one its records give.
#[test]
fn derived_a_wallet_after_a_refused_write_is_the_one_its_records_load() {
    let (mut wallet, writes_left) = wallet_on_a_counting_store();
    let descriptor_id = wallet.active_descriptor(OutputType::Bech32, false).unwrap();
    writes_left.store(0, Ordering::SeqCst);

    assert!(
        wallet
            .set_address_book("somewhere", Some("label"), None)
            .is_err()
    );
    assert!(wallet.top_up_keypool(Some(2 * TEST_KEYPOOL_SIZE)).is_err());
    assert!(
        wallet
            .deactivate_descriptor(descriptor_id, OutputType::Bech32, false)
            .is_err()
    );

    let loaded = loaded_from(wallet.records());
    assert_eq!(wallet.address_book(), loaded.address_book());
    assert_eq!(wallet.keypool_sizes(), loaded.keypool_sizes());
    assert_eq!(
        wallet.active_descriptor(OutputType::Bech32, false),
        loaded.active_descriptor(OutputType::Bech32, false)
    );
}
