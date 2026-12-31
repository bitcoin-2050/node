//! An encrypted wallet keeps no key in the clear, and opens again with its passphrase.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin2050::chain::ChainName;
use bitcoin2050::tools::wallet_tool::descriptor_wallet::{
    DescriptorWalletError, read_descriptor_wallet,
};
use bitcoin2050::wallet::context::{CreateWalletRequest, WalletContext};
use bitcoin2050::wallet::descriptor::{ChecksumRequirement, OutputType, parse};
use bitcoin2050::wallet::keys::extended::ExtendedPrivateKey;
use bitcoin2050::wallet::model::addresses::DescriptorImport;
use bitcoin2050::wallet::model::catch_up::{BlockUnavailable, ChainBlock, WalletChain};
use bitcoin2050::wallet::model::encryption::PassphraseError;
use bitcoin2050::wallet::model::sync::{BlockDate, BlockFacts};
use bitcoin2050::wallet::model::{CreateOptions, Wallet, WalletError};
use bitcoin2050::wallet::options::WalletOptions;
use bitcoin2050::wallet::storage::log_file::LogFileStore;
use bitcoin2050::wallet::storage::memory::MemoryStore;
use bitcoin2050::wallet::storage::records::{prefix, split_key};
use bitcoin2050::wallet::storage::{RecordBatch, StoreError, WalletStore};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionInput, TransactionOutput, Txid, Witness,
};
#[cfg(unix)]
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

const PASSPHRASE: &[u8] = b"a passphrase";
/// The wallets' creation time, in seconds since 1970.
const CREATION_TIME_SECONDS: u64 = 1_800_000_000;
const NOW_SECONDS: u32 = 1_800_000_100;
const RELOCK_TIME_SECONDS: i64 = 1_800_000_600;
/// A small keypool: the tests derive few keys, and quickly.
const TEST_KEYPOOL_SIZE: u32 = 3;
/// Names the scratch directory of the process whose file size is limited.
#[cfg(unix)]
const LIMITED_CHILD_VARIABLE: &str = "TEST_WALLET_LIMITED_CHILD";

type Records = BTreeMap<Vec<u8>, Vec<u8>>;

fn scratch_directory(name: &str) -> PathBuf {
    let directory =
        test_folders::own_folder().join(format!("wallet-{}-{name}", std::process::id()));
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

fn create_options() -> CreateOptions {
    CreateOptions {
        creation_time: CREATION_TIME_SECONDS,
        ..CreateOptions::default()
    }
}

fn new_wallet(store: Box<dyn WalletStore>) -> Wallet {
    Wallet::create(
        "savings",
        ChainName::Regtest,
        store,
        test_options(),
        &create_options(),
    )
    .unwrap()
}

fn batch_of(key: &[u8], value: &[u8]) -> RecordBatch {
    let mut batch = RecordBatch::new();
    batch.put(key.to_vec(), value.to_vec());
    batch
}

fn holds(bytes: &[u8], wanted: &[u8]) -> bool {
    bytes.windows(wanted.len()).any(|window| window == wanted)
}

/// Every private key of `wallet`, in the clear.
fn secrets_of(wallet: &Wallet) -> Vec<[u8; 32]> {
    let keys = wallet.all_signing_keys().unwrap();
    keys.iter().map(|(_, key)| *key.secret_bytes()).collect()
}

/// A ranged descriptor made elsewhere, with its private key, as `importdescriptors` gives it to the
/// wallet.
fn descriptor_made_elsewhere() -> DescriptorImport {
    let master = ExtendedPrivateKey::from_seed(&[0x5a; 32]).unwrap();
    let text = format!("wpkh({}/0/*)", &*master.encode(ChainName::Regtest));
    let parsed = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
    DescriptorImport {
        descriptor: parsed.descriptors.first().unwrap().clone(),
        keys: parsed.keys,
        range: (0, 3, 0),
        creation_time: CREATION_TIME_SECONDS,
        label: String::new(),
        is_internal: false,
    }
}

/// An encrypted wallet, unlocked, which then imported [`descriptor_made_elsewhere`].
fn encrypted_wallet_after_an_import() -> Wallet {
    let mut wallet = new_wallet(Box::new(MemoryStore::new()));
    wallet
        .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
        .unwrap();
    wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS).unwrap();
    wallet
        .import_descriptor(&descriptor_made_elsewhere())
        .unwrap();
    wallet
}

/// The control of the two tests after it: without an import, the passphrase opens the wallet as
/// often as it is given.
#[test]
fn passing_an_encrypted_wallet_opens_again_with_its_passphrase() {
    let mut wallet = new_wallet(Box::new(MemoryStore::new()));
    wallet
        .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
        .unwrap();
    wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS).unwrap();
    wallet.lock();

    assert_eq!(wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS), Ok(()));
}

#[test]
fn breaking_a_key_imported_into_an_encrypted_wallet_leaves_its_passphrase_good() {
    let mut wallet = encrypted_wallet_after_an_import();
    wallet.lock();

    assert_eq!(wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS), Ok(()));
}

#[test]
fn breaking_a_key_imported_into_an_encrypted_wallet_is_written_encrypted() {
    let wallet = encrypted_wallet_after_an_import();

    let clear_key_records = wallet
        .records()
        .keys()
        .filter(|key| {
            split_key(key).is_some_and(|(record_prefix, _)| record_prefix == prefix::DESCRIPTOR_KEY)
        })
        .count();

    assert_eq!(clear_key_records, 0);
}

/// The node rewrites the whole file after an encryption, "if we don't, the database might keep bits
/// of the unencrypted private key".
#[test]
fn breaking_an_encrypted_wallet_keeps_no_key_in_the_clear_in_its_file() {
    let path = scratch_directory("encrypted-file").join("wallet.dat");
    // Read once closed: on Windows, nobody else reads a file that is locked.
    let secrets = {
        let created = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
        secrets_of(&new_wallet(Box::new(created)))
    };
    let clear_file = std::fs::read(&path).unwrap();
    assert_ne!(secrets.len(), 0);
    assert!(secrets.iter().all(|secret| holds(&clear_file, secret)));

    let store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
    let mut wallet = Wallet::load(
        "savings",
        ChainName::Regtest,
        Box::new(store),
        test_options(),
    )
    .unwrap();
    wallet
        .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
        .unwrap();
    drop(wallet);

    let encrypted_file = std::fs::read(&path).unwrap();
    let left_in_the_clear = secrets
        .iter()
        .filter(|secret| holds(&encrypted_file, *secret))
        .count();
    assert_eq!(left_in_the_clear, 0, "of {} keys", secrets.len());
}

/// A backup is written from the live records alone: it holds no key in the clear.
#[test]
fn neutral_a_backup_of_an_encrypted_wallet_holds_no_key_in_the_clear() {
    let directory = scratch_directory("encrypted-backup");
    let store = LogFileStore::create(&directory.join("wallet.dat"), NetworkMagic::REGTEST).unwrap();
    let mut wallet = new_wallet(Box::new(store));
    let secrets = secrets_of(&wallet);
    wallet
        .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS)
        .unwrap();

    wallet.backup(&directory.join("backup.dat")).unwrap();

    let backup = std::fs::read(directory.join("backup.dat")).unwrap();
    assert!(secrets.iter().all(|secret| !holds(&backup, secret)));
}

/// A damaged length in the middle of the file is damage, not the trace of a crash: the batches
/// after it are whole, and must not be cut off.
#[test]
fn breaking_a_damaged_length_before_the_end_is_refused_and_nothing_is_cut_off() {
    let path = scratch_directory("damaged-length").join("wallet.dat");
    let second_batch_offset = {
        let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
        store.apply(&batch_of(b"first", b"1")).unwrap();
        let offset = std::fs::metadata(&path).unwrap().len();
        store.apply(&batch_of(b"second", b"2")).unwrap();
        store.apply(&batch_of(b"third", b"3")).unwrap();
        usize::try_from(offset).unwrap()
    };
    let mut contents = std::fs::read(&path).unwrap();
    let whole_length = contents.len();
    // The highest byte of the second batch's length: one bit flipped.
    contents[second_batch_offset + 3] ^= 0x40;
    std::fs::write(&path, &contents).unwrap();

    let opened =
        LogFileStore::open(&path, NetworkMagic::REGTEST).map(|store| store.records().len());

    let length_after = std::fs::read(&path).unwrap().len();
    assert_eq!(
        length_after, whole_length,
        "the file was cut; opened: {opened:?}"
    );
    assert!(
        matches!(opened, Err(StoreError::Corrupt { .. })),
        "{opened:?}"
    );
}

/// Sets how large a file this process may write, `None` for no limit: Unix alone has such a limit.
#[cfg(unix)]
fn limit_file_size(current: Option<u64>) {
    let maximum = getrlimit(Resource::Fsize).maximum;
    setrlimit(Resource::Fsize, Rlimit { current, maximum }).unwrap();
}

/// What the process of a limited file size does: a write that has no room for its end, then, room
/// made, another write, then the file opened again.
#[cfg(unix)]
fn write_without_room_then_with_room(path: &Path) {
    const ROOM_BYTES: u64 = 20;
    let mut store = LogFileStore::create(path, NetworkMagic::REGTEST).unwrap();
    store.apply(&batch_of(b"before", b"1")).unwrap();
    let length = std::fs::metadata(path).unwrap().len();
    limit_file_size(Some(length + ROOM_BYTES));
    let refused = store.apply(&batch_of(b"without room", &[0x11; 200]));
    limit_file_size(None);
    assert!(
        matches!(&refused, Err(StoreError::FileSystem(error)) if error.kind() == io::ErrorKind::FileTooLarge),
        "{refused:?}"
    );

    store.apply(&batch_of(b"after", &[0x22; 200])).unwrap();
    store.apply(&batch_of(b"later", b"3")).unwrap();
    let records_while_open: Vec<Vec<u8>> = store.records().keys().cloned().collect();
    drop(store);

    let found = LogFileStore::open(path, NetworkMagic::REGTEST)
        .map(|reopened| reopened.records().keys().cloned().collect::<Vec<_>>())
        .map_err(|error| format!("the wallet does not open: {error}"));
    assert_eq!(found, Ok(records_while_open));
}

/// A full disk refuses the end of a write; room is made; the wallet goes on and says each later
/// write is durable. Opened again, it must hold them.
#[cfg(unix)]
#[test]
fn breaking_records_written_after_a_refused_write_are_found_again() {
    const TEST_NAME: &str = "breaking_records_written_after_a_refused_write_are_found_again";
    if let Some(directory) = std::env::var_os(LIMITED_CHILD_VARIABLE) {
        write_without_room_then_with_room(&Path::new(&directory).join("wallet.dat"));
        return;
    }
    let directory = scratch_directory("refused-write");

    let child = Command::new("/bin/sh")
        .args(["-c", "trap '' XFSZ; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", TEST_NAME, "--include-ignored", "--nocapture"])
        .env(LIMITED_CHILD_VARIABLE, &directory)
        .output()
        .unwrap();

    let said = String::from_utf8_lossy(&child.stdout);
    let errors = String::from_utf8_lossy(&child.stderr);
    assert!(child.status.success(), "{said}{errors}");
    assert!(said.contains("1 passed"), "nothing was played: {said}");
}

/// A store that refuses every write while `is_refusing`, as a full disk does.
struct RefusingStore {
    held: MemoryStore,
    is_refusing: Arc<AtomicBool>,
}

impl WalletStore for RefusingStore {
    fn records(&self) -> &Records {
        self.held.records()
    }

    fn apply(&mut self, batch: &RecordBatch) -> Result<(), StoreError> {
        if !batch.is_empty() && self.is_refusing.load(Ordering::SeqCst) {
            return Err(StoreError::FileSystem(io::Error::from(
                io::ErrorKind::StorageFull,
            )));
        }
        self.held.apply(batch)
    }

    fn backup(&self, destination: &Path) -> Result<(), StoreError> {
        self.held.backup(destination)
    }

    fn format_name(&self) -> &'static str {
        self.held.format_name()
    }
}

/// A wallet whose store refuses when the flag returned is set.
fn wallet_on_a_refusing_store() -> (Wallet, Arc<AtomicBool>) {
    let is_refusing = Arc::new(AtomicBool::new(false));
    let store = RefusingStore {
        held: MemoryStore::new(),
        is_refusing: Arc::clone(&is_refusing),
    };
    (new_wallet(Box::new(store)), is_refusing)
}

/// The node ends the process there: the memory has the keys encrypted, and the file still has them in the clear.
#[test]
fn breaking_an_encryption_the_disk_refuses_leaves_the_wallet_able_to_sign() {
    let (mut wallet, is_refusing) = wallet_on_a_refusing_store();
    let secrets = secrets_of(&wallet);
    is_refusing.store(true, Ordering::SeqCst);

    let refused = wallet.encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS);

    is_refusing.store(false, Ordering::SeqCst);
    assert!(
        matches!(refused, Err(PassphraseError::Failed(_))),
        "{refused:?}"
    );
    assert!(!wallet.is_encrypted());
    let keys_after = wallet.all_signing_keys().map(|keys| keys.len());
    assert!(
        matches!(keys_after, Ok(count) if count > 0),
        "{} keys before; after: {keys_after:?}",
        secrets.len()
    );
}

/// A chain of blocks given in order, all active.
struct ListedChain {
    blocks: Vec<(ChainBlock, Block)>,
}

impl ListedChain {
    fn new() -> ListedChain {
        let mut chain = ListedChain { blocks: Vec::new() };
        chain.mine(Vec::new());
        chain
    }

    /// Adds a block of `transactions`; its place in the chain.
    fn mine(&mut self, transactions: Vec<Transaction>) -> ChainBlock {
        let height = i32::try_from(self.blocks.len()).unwrap();
        let previous_hash = self
            .blocks
            .last()
            .map_or_else(|| block_hash_of(-1), |(place, _)| place.block_hash);
        let place = ChainBlock {
            block_hash: block_hash_of(height),
            height,
            previous_hash,
        };
        let header = BlockHeader {
            version: 4,
            previous_block_hash: previous_hash,
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([0; 32])),
            time: NOW_SECONDS,
            bits: 0x207f_ffff,
            nonce: 0,
        };
        self.blocks.push((
            place,
            Block {
                header,
                transactions,
            },
        ));
        place
    }

    /// The newest block as the node's notifications give it to `wallet`.
    fn connect_newest_to(&self, wallet: &mut Wallet) -> Result<(), WalletError> {
        let (place, block) = self.blocks.last().unwrap();
        let facts = BlockFacts {
            block_hash: place.block_hash,
            height: place.height,
            previous_hash: place.previous_hash,
            date: BlockDate::Joining {
                time_seconds: block.header.time,
            },
            transactions: &block.transactions,
        };
        wallet.block_connected(&facts, NOW_SECONDS)
    }
}

fn block_hash_of(height: i32) -> BlockHash {
    let mut bytes = [0xb1; 32];
    bytes[..4].copy_from_slice(&height.to_le_bytes());
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

impl WalletChain for ListedChain {
    fn tip(&self) -> Option<ChainBlock> {
        self.blocks.last().map(|(place, _)| *place)
    }

    fn active_at(&self, height: i32) -> Option<ChainBlock> {
        let index = usize::try_from(height).ok()?;
        self.blocks.get(index).map(|(place, _)| *place)
    }

    fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
        self.block_of(block_hash).map(|place| place.height)
    }

    fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
        self.blocks
            .iter()
            .map(|(place, _)| *place)
            .find(|place| place.block_hash == *block_hash)
    }

    fn first_block_from_time(&self, _time_seconds: i64) -> Option<ChainBlock> {
        self.active_at(0)
    }

    fn holds(&self, _block: &ChainBlock) -> bool {
        true
    }

    fn latest_time_up_to(&self, _height: i32) -> Option<u32> {
        Some(NOW_SECONDS)
    }

    fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
        self.blocks
            .iter()
            .find(|(place, _)| place.block_hash == block.block_hash)
            .map(|(_, held)| held.clone())
            .ok_or(BlockUnavailable::Pruned)
    }
}

/// A payment of `amount_sats` to a new address of `wallet`, from elsewhere.
fn payment_to(wallet: &mut Wallet, amount_sats: i64) -> Transaction {
    let script_pubkey = wallet.new_receiving_script(OutputType::Bech32, "").unwrap();
    let mut spent_txid = [0xee; 32];
    spent_txid[..8].copy_from_slice(&amount_sats.to_le_bytes());
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes(spent_txid)),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(amount_sats),
            script_pubkey: script_pubkey.into(),
        }],
        lock_time: 0,
    }
}

/// The disk is full when a block pays the wallet, then has room again: the wallet must find the
/// payment, at the latest when the next block connects and it is loaded again.
#[test]
fn breaking_a_payment_whose_block_the_disk_refused_is_found_once_there_is_room() {
    let (mut wallet, is_refusing) = wallet_on_a_refusing_store();
    let mut chain = ListedChain::new();
    wallet.catch_up(&chain, NOW_SECONDS).unwrap();
    let refused_payment = payment_to(&mut wallet, 1_000_000);
    let later_payment = payment_to(&mut wallet, 2_000_000);

    chain.mine(vec![refused_payment.clone()]);
    is_refusing.store(true, Ordering::SeqCst);
    let refused = chain.connect_newest_to(&mut wallet);
    is_refusing.store(false, Ordering::SeqCst);
    assert!(
        matches!(&refused, Err(WalletError::Store(StoreError::FileSystem(error))) if error.kind() == io::ErrorKind::StorageFull),
        "{refused:?}"
    );
    chain.mine(vec![later_payment.clone()]);
    chain.connect_newest_to(&mut wallet).unwrap();
    wallet.catch_up(&chain, NOW_SECONDS).unwrap();
    let is_known_while_running = wallet.transactions().contains_key(&refused_payment.txid());

    let mut records = RecordBatch::new();
    for (key, value) in wallet.records() {
        records.put(key.clone(), value.clone());
    }
    let mut store = MemoryStore::new();
    store.apply(&records).unwrap();
    let mut reloaded = Wallet::load(
        "savings",
        ChainName::Regtest,
        Box::new(store),
        test_options(),
    )
    .unwrap();
    reloaded.catch_up(&chain, NOW_SECONDS).unwrap();

    assert!(reloaded.transactions().contains_key(&later_payment.txid()));
    let is_known_after_reload = reloaded
        .transactions()
        .contains_key(&refused_payment.txid());
    assert_eq!(
        (is_known_while_running, is_known_after_reload),
        (true, true),
        "(known while running, known after a reload)"
    );
}

/// `settings.json` with a comma too many, as an edit by hand leaves it
#[test]
fn breaking_a_settings_file_that_does_not_read_is_not_written_over() {
    const HAND_EDITED: &str = "{\n    \"wallet\": [\"savings\"],\n    \"prune\": \"550\",\n}\n";
    let directory = scratch_directory("settings");
    let context = WalletContext::new(ChainName::Regtest, &directory, None, test_options()).unwrap();
    let settings_path = directory.join("settings.json");
    std::fs::write(&settings_path, HAND_EDITED).unwrap();

    let created = context.create_wallet(&CreateWalletRequest {
        name: "second",
        create: &create_options(),
        passphrase: None,
        load_on_startup: Some(true),
    });

    let settings_after = std::fs::read_to_string(&settings_path).unwrap();
    assert!(
        settings_after.contains("savings"),
        "created: {created:?}; settings.json is now {settings_after}"
    );
}

/// The page size of [`wallet_file_listing_one_record`], the smallest there is.
const PAGE_BYTES: usize = 512;
/// How many cells name the same overflow pages.
const SHARING_CELLS: u16 = 200;
/// How many overflow pages they share.
const OVERFLOW_PAGES: u32 = 100;

/// The key and the value of the record of [`wallet_file_listing_one_record`], in bytes.
const RECORD_BYTES: usize = 4 + 50_830;

/// Writes `field` at `offset` of `page`.
fn write_at(page: &mut [u8], offset: usize, field: &[u8]) {
    page.get_mut(offset..offset + field.len())
        .unwrap()
        .copy_from_slice(field);
}

/// A wallet file of one table `main` whose leaf lists the same cell `cell_count` times.
fn wallet_file_listing_one_record(cell_count: u16) -> Vec<u8> {
    const SCHEMA_CELL_OFFSET: u16 = 300;
    const RECORD_CELL_OFFSET: u16 = 465;
    const FIRST_OVERFLOW_PAGE: u32 = 3;
    const LEAF_TABLE_PAGE: u8 = 0x0d;
    /// Where the first page's own header starts, after the file's.
    const FIRST_PAGE_HEADER: usize = 100;
    let mut first_page = vec![0_u8; PAGE_BYTES];
    write_at(&mut first_page, 0, b"SQLite format 3\0");
    write_at(&mut first_page, 16, &512_u16.to_be_bytes());
    write_at(&mut first_page, FIRST_PAGE_HEADER, &[LEAF_TABLE_PAGE]);
    write_at(&mut first_page, FIRST_PAGE_HEADER + 3, &1_u16.to_be_bytes());
    let schema_pointer = SCHEMA_CELL_OFFSET.to_be_bytes();
    write_at(&mut first_page, FIRST_PAGE_HEADER + 8, &schema_pointer);
    // The row ("table", "main", "main", root page 2, null) of the schema.
    let mut schema_cell = vec![20, 1, 6, 0x17, 0x15, 0x15, 1, 0];
    schema_cell.extend_from_slice(b"tablemainmain");
    schema_cell.push(2);
    write_at(&mut first_page, SCHEMA_CELL_OFFSET.into(), &schema_cell);

    let mut leaf = vec![0_u8; PAGE_BYTES];
    write_at(&mut leaf, 0, &[LEAF_TABLE_PAGE]);
    write_at(&mut leaf, 3, &cell_count.to_be_bytes());
    for cell in 0..usize::from(cell_count) {
        write_at(&mut leaf, 8 + 2 * cell, &RECORD_CELL_OFFSET.to_be_bytes());
    }
    // A payload of 39 bytes here and 508 on each of the 100 pages: 50 839 bytes, a record of a key
    // of 4 bytes and a value of 50 830.
    let mut record_cell = vec![0x83, 0x8d, 0x17, 1, 5, 0x14, 0x86, 0x9a, 0x28];
    record_cell.extend_from_slice(b"key!");
    record_cell.extend_from_slice(&[0; 30]);
    record_cell.extend_from_slice(&FIRST_OVERFLOW_PAGE.to_be_bytes());
    write_at(&mut leaf, RECORD_CELL_OFFSET.into(), &record_cell);

    let mut file = first_page;
    file.extend_from_slice(&leaf);
    for index in 0..OVERFLOW_PAGES {
        let is_last = index + 1 == OVERFLOW_PAGES;
        let next_page = if is_last {
            0
        } else {
            FIRST_OVERFLOW_PAGE + index + 1
        };
        file.extend_from_slice(&next_page.to_be_bytes());
        file.extend_from_slice(&[0x33; PAGE_BYTES - 4]);
    }
    file
}

/// The bytes of every record the reader gives of `file`.
fn wallet_record_bytes(file: &[u8]) -> Result<usize, DescriptorWalletError> {
    let wallet = read_descriptor_wallet(file)?;
    let sizes = wallet
        .records
        .iter()
        .map(|(key, value)| key.len() + value.len());
    Ok(sizes.sum())
}

/// The control of the test after it: listed once, the record reads whole, so that the file of the
/// next test differs by its shared pages alone.
#[test]
fn passing_a_record_on_overflow_pages_reads_whole() {
    let file = wallet_file_listing_one_record(1);

    assert_eq!(wallet_record_bytes(&file), Ok(RECORD_BYTES));
}

/// The Legacy reader's rule, on the other kind of the file: the records never hold more bytes
/// than the file, however its pages are named.
#[test]
fn breaking_a_descriptor_wallet_never_gives_more_bytes_than_its_file() {
    let file = wallet_file_listing_one_record(SHARING_CELLS);

    let record_bytes = wallet_record_bytes(&file);

    assert!(
        matches!(record_bytes, Err(DescriptorWalletError::Corrupt(_))),
        "a file of {} bytes gave {record_bytes:?} bytes of records",
        file.len()
    );
}
