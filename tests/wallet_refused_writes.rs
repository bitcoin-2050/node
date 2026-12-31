//! Every operation that writes, each of its writes refused in turn: the wallet in memory still says
//! what its file says.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use bitcoin2050::chain::ChainName;
use bitcoin2050::wallet::descriptor::{ChecksumRequirement, OutputType, parse};
use bitcoin2050::wallet::keys::extended::ExtendedPrivateKey;
use bitcoin2050::wallet::model::addresses::DescriptorImport;
use bitcoin2050::wallet::model::catch_up::{BlockUnavailable, ChainBlock, WalletChain};
use bitcoin2050::wallet::model::coins::LockPersistence;
use bitcoin2050::wallet::model::commit::TransactionComments;
use bitcoin2050::wallet::model::sync::{BlockDate, BlockFacts};
use bitcoin2050::wallet::model::transaction::TransactionState;
use bitcoin2050::wallet::model::{CreateOptions, Wallet};
use bitcoin2050::wallet::options::WalletOptions;
use bitcoin2050::wallet::resubmission::PaymentAge;
use bitcoin2050::wallet::storage::memory::MemoryStore;
use bitcoin2050::wallet::storage::{RecordBatch, StoreError, WalletStore};
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionInput, TransactionOutput, Txid, Witness,
};

const PASSPHRASE: &[u8] = b"a passphrase";
const NEW_PASSPHRASE: &[u8] = b"another passphrase";
const CREATION_TIME_SECONDS: u64 = 1_800_000_000;
const NOW_SECONDS: u32 = 1_800_000_100;
const RELOCK_TIME_SECONDS: i64 = 1_800_000_600;
/// A small keypool: the tests derive few keys, and quickly.
const TEST_KEYPOOL_SIZE: u32 = 3;

type Records = BTreeMap<Vec<u8>, Vec<u8>>;

/// Which writes the disk refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    None,
    /// The write of this rank alone, from 0.
    Once(usize),
    /// The write of this rank and every later one.
    From(usize),
}

#[derive(Debug)]
struct Disk {
    refusal: Refusal,
    writes_asked: usize,
    writes_refused: usize,
}

/// A store in memory on a [`Disk`].
struct PlannedStore {
    held: MemoryStore,
    disk: Arc<Mutex<Disk>>,
}

impl WalletStore for PlannedStore {
    fn records(&self) -> &Records {
        self.held.records()
    }

    fn apply(&mut self, batch: &RecordBatch) -> Result<(), StoreError> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut disk = self.disk.lock().unwrap();
        let rank = disk.writes_asked;
        disk.writes_asked += 1;
        let is_refused = match disk.refusal {
            Refusal::None => false,
            Refusal::Once(refused_rank) => rank == refused_rank,
            Refusal::From(first_rank) => rank >= first_rank,
        };
        if is_refused {
            disk.writes_refused += 1;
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

fn test_options() -> WalletOptions {
    WalletOptions {
        keypool_size: TEST_KEYPOOL_SIZE,
        ..WalletOptions::default()
    }
}

/// A chain of blocks given in order, all active.
#[derive(Default)]
struct ListedChain {
    blocks: Vec<(ChainBlock, Block)>,
}

fn block_hash_of(height: i32) -> BlockHash {
    let mut bytes = [0xb1; 32];
    for (slot, byte) in bytes.iter_mut().zip(height.to_le_bytes()) {
        *slot = byte;
    }
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

impl ListedChain {
    fn mine(&mut self, transactions: Vec<Transaction>) {
        let height = i32::try_from(self.blocks.len()).unwrap();
        let place = ChainBlock {
            block_hash: block_hash_of(height),
            height,
            previous_hash: block_hash_of(height - 1),
        };
        let header = BlockHeader {
            version: 4,
            previous_block_hash: place.previous_hash,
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
    }
}

/// The newest block as the node's notifications give it.
fn facts_of(newest: &(ChainBlock, Block)) -> BlockFacts<'_> {
    BlockFacts {
        block_hash: newest.0.block_hash,
        height: newest.0.height,
        previous_hash: newest.0.previous_hash,
        date: BlockDate::Joining {
            time_seconds: newest.1.header.time,
        },
        transactions: &newest.1.transactions,
    }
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

fn payment(spent: OutPoint, amounts_sats: &[i64], script_pubkey: &[u8]) -> Transaction {
    let outputs = amounts_sats
        .iter()
        .map(|amount_sats| TransactionOutput {
            value: SerializedAmount(*amount_sats),
            script_pubkey: script_pubkey.to_vec().into(),
        })
        .collect();
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: spent,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs,
        lock_time: 0,
    }
}

/// An outpoint of nobody's wallet.
fn foreign_outpoint(seed: u8) -> OutPoint {
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([seed; 32])),
        output_index: 0,
    }
}

fn import_of_a_private_descriptor() -> DescriptorImport {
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

/// A wallet with a past, on a disk whose writes can be refused: two coins confirmed, one spent by a
/// transaction the mempool did not take, and a payment pending.
struct Life {
    wallet: Wallet,
    disk: Arc<Mutex<Disk>>,
    chain: ListedChain,
    first_coin: OutPoint,
    second_coin: OutPoint,
    kept_spend: Txid,
    pending: Transaction,
}

impl Life {
    fn new() -> Life {
        let disk = Arc::new(Mutex::new(Disk {
            refusal: Refusal::None,
            writes_asked: 0,
            writes_refused: 0,
        }));
        let store = PlannedStore {
            held: MemoryStore::new(),
            disk: Arc::clone(&disk),
        };
        let create = CreateOptions {
            creation_time: CREATION_TIME_SECONDS,
            ..CreateOptions::default()
        };
        let mut wallet = Wallet::create(
            "savings",
            ChainName::Regtest,
            Box::new(store),
            test_options(),
            &create,
        )
        .unwrap();
        let mut chain = ListedChain::default();
        chain.mine(Vec::new());
        // A new wallet starts at the tip: only the blocks after it are read.
        wallet.catch_up(&chain, NOW_SECONDS).unwrap();
        let script = wallet.new_receiving_script(OutputType::Bech32, "").unwrap();
        let received = payment(foreign_outpoint(1), &[1_000_000, 2_000_000], &script);
        chain.mine(vec![received.clone()]);
        wallet.catch_up(&chain, NOW_SECONDS).unwrap();
        let coin_at = |output_index| OutPoint {
            txid: received.txid(),
            output_index,
        };
        let kept_spend = payment(coin_at(0), &[900_000], &[0x51]);
        wallet
            .commit_transaction(&kept_spend, TransactionComments::default(), NOW_SECONDS)
            .unwrap();
        let pending = payment(foreign_outpoint(2), &[3_000_000], &script);
        wallet
            .transaction_added_to_mempool(&pending, NOW_SECONDS)
            .unwrap();
        Life {
            wallet,
            disk,
            chain,
            first_coin: coin_at(0),
            second_coin: coin_at(1),
            kept_spend: kept_spend.txid(),
            pending,
        }
    }

    fn refuse(&self, refusal: Refusal) {
        let mut disk = self.disk.lock().unwrap();
        *disk = Disk {
            refusal,
            writes_asked: 0,
            writes_refused: 0,
        };
    }

    fn writes_asked(&self) -> usize {
        self.disk.lock().unwrap().writes_asked
    }

    fn writes_refused(&self) -> usize {
        self.disk.lock().unwrap().writes_refused
    }

    /// The wallet a restart would find.
    fn loaded_again(&self) -> Wallet {
        let mut batch = RecordBatch::new();
        for (key, value) in self.wallet.records() {
            batch.put(key.clone(), value.clone());
        }
        let mut store = MemoryStore::new();
        store.apply(&batch).unwrap();
        let mut wallet = Wallet::load(
            "savings",
            ChainName::Regtest,
            Box::new(store),
            test_options(),
        )
        .unwrap();
        wallet.attach_to_chain(&|block_hash| self.chain.active_height_of(block_hash));
        wallet
    }

    fn connect_newest(&mut self) -> Result<(), String> {
        let newest = self.chain.blocks.last().unwrap();
        text_error(self.wallet.block_connected(&facts_of(newest), NOW_SECONDS))
    }
}

fn text_error<Value, Failure: std::fmt::Debug>(
    outcome: Result<Value, Failure>,
) -> Result<(), String> {
    outcome.map(drop).map_err(|error| format!("{error:?}"))
}

/// What a wallet says of itself, but for what only memory knows: a transaction in the mempool reads
/// as inactive.
#[derive(Debug, PartialEq, Eq)]
struct View {
    descriptors: BTreeMap<String, String>,
    /// How far each descriptor's keys are derived ahead: its range's end and its scripts.
    lookahead: BTreeMap<String, (i32, usize)>,
    address_book: BTreeMap<String, String>,
    transactions: BTreeMap<String, String>,
    written_locks: BTreeSet<OutPoint>,
    flags: Vec<&'static str>,
    is_encrypted: bool,
    birth_time: Option<u64>,
}

fn view_of(wallet: &Wallet) -> View {
    let mut descriptors = BTreeMap::new();
    let mut lookahead = BTreeMap::new();
    for (descriptor_id, manager) in wallet.managers() {
        let stored = manager.stored();
        let said = format!(
            "{}, from {}, next {}, range from {}, active {:?}, keys {} (encrypted {}), cache {:?}",
            stored.text,
            stored.creation_time,
            stored.next_index,
            stored.range_start,
            wallet.active_role(descriptor_id),
            manager.has_private_keys(),
            manager.has_encrypted_keys(),
            manager.cache(),
        );
        let name = format!("{descriptor_id:?}");
        lookahead.insert(name.clone(), (stored.range_end, manager.scripts().count()));
        descriptors.insert(name, said);
    }
    let mut transactions = BTreeMap::new();
    for (txid, kept) in wallet.transactions() {
        let state = match kept.state {
            TransactionState::InMempool => TransactionState::Inactive {
                is_abandoned: false,
            },
            other => other,
        };
        let said = format!(
            "{state:?}, {:?}, {:?}, position {}, received at {}",
            kept.comment, kept.comment_to, kept.order_position, kept.time_received
        );
        transactions.insert(format!("{txid:?}"), said);
    }
    View {
        descriptors,
        lookahead,
        address_book: wallet
            .address_book()
            .iter()
            .map(|(address, entry)| (address.clone(), format!("{entry:?}")))
            .collect(),
        transactions,
        written_locks: wallet
            .locked_coins()
            .iter()
            .filter(|(_, is_written)| **is_written)
            .map(|(outpoint, _)| *outpoint)
            .collect(),
        flags: wallet.flags().names(),
        is_encrypted: wallet.is_encrypted(),
        birth_time: wallet.birth_time(),
    }
}

/// An operation of the wallet, as a call or a notification makes it.
type Operation = fn(&mut Life) -> Result<(), String>;

fn encrypt(life: &mut Life) -> Result<(), String> {
    text_error(
        life.wallet
            .encrypt_wallet(PASSPHRASE, CREATION_TIME_SECONDS),
    )
}

fn encrypt_then_unlock(life: &mut Life) -> Result<(), String> {
    encrypt(life)?;
    text_error(life.wallet.unlock(PASSPHRASE, RELOCK_TIME_SECONDS))
}

const OPERATIONS: [(&str, Operation); 24] = [
    ("a receiving address", |life| {
        text_error(
            life.wallet
                .new_receiving_script(OutputType::Bech32m, "label"),
        )
    }),
    ("a change address", |life| {
        text_error(life.wallet.new_change_script(OutputType::Bech32))
    }),
    ("a change address given back", |life| {
        let script = life
            .wallet
            .new_change_script(OutputType::Bech32)
            .map_err(|error| format!("{error:?}"))?;
        text_error(life.wallet.return_change_script(&script))
    }),
    ("a label", |life| {
        text_error(life.wallet.set_address_book("somebody", Some("name"), None))
    }),
    ("a larger keypool", |life| {
        text_error(life.wallet.top_up_keypool(Some(9)))
    }),
    ("an import", |life| {
        text_error(
            life.wallet
                .import_descriptor(&import_of_a_private_descriptor()),
        )
    }),
    ("an import made active", |life| {
        let descriptor_id = life
            .wallet
            .import_descriptor(&import_of_a_private_descriptor())?;
        text_error(
            life.wallet
                .activate_descriptor(descriptor_id, OutputType::Bech32, false),
        )
    }),
    ("a descriptor no longer active", |life| {
        let descriptor_id = life
            .wallet
            .active_descriptor(OutputType::Legacy, false)
            .unwrap();
        text_error(
            life.wallet
                .deactivate_descriptor(descriptor_id, OutputType::Legacy, false),
        )
    }),
    ("another seed", |life| {
        text_error(life.wallet.set_up_generation(CREATION_TIME_SECONDS))
    }),
    ("the encryption", encrypt),
    ("the encryption, then the unlocking", encrypt_then_unlock),
    ("another passphrase", |life| {
        encrypt(life)?;
        text_error(life.wallet.change_passphrase(PASSPHRASE, NEW_PASSPHRASE))?;
        text_error(life.wallet.change_passphrase(NEW_PASSPHRASE, PASSPHRASE))
    }),
    ("an import into an encrypted wallet", |life| {
        encrypt_then_unlock(life)?;
        text_error(
            life.wallet
                .import_descriptor(&import_of_a_private_descriptor()),
        )
    }),
    ("an address of an encrypted wallet", |life| {
        encrypt_then_unlock(life)?;
        text_error(life.wallet.new_receiving_script(OutputType::Bech32, ""))
    }),
    ("a lock", |life| {
        text_error(
            life.wallet
                .lock_coin(life.second_coin, LockPersistence::Written),
        )
    }),
    ("locks taken off", |life| {
        text_error(
            life.wallet
                .lock_coin(life.first_coin, LockPersistence::Written),
        )?;
        text_error(
            life.wallet
                .lock_coin(life.second_coin, LockPersistence::Written),
        )?;
        text_error(life.wallet.unlock_all_coins())
    }),
    ("a payment sent", |life| {
        let spend = payment(life.second_coin, &[1_900_000], &[0x51]);
        let comments = TransactionComments {
            comment: Some("rent".to_owned()),
            comment_to: Some("landlord".to_owned()),
        };
        text_error(
            life.wallet
                .commit_transaction(&spend, comments, NOW_SECONDS),
        )?;
        text_error(life.wallet.note_accepted_by_mempool(&spend.txid()))
    }),
    ("a payment received", |life| {
        let script = life
            .wallet
            .new_receiving_script(OutputType::P2shSegwit, "")
            .map_err(|error| format!("{error:?}"))?;
        let received = payment(foreign_outpoint(3), &[4_000_000], &script);
        text_error(
            life.wallet
                .transaction_added_to_mempool(&received, NOW_SECONDS),
        )
    }),
    ("a payment out of the mempool", |life| {
        let txid = life.pending.txid();
        text_error(life.wallet.transaction_removed_from_mempool(&txid))
    }),
    ("a payment abandoned", |life| {
        text_error(life.wallet.abandon_transaction(&life.kept_spend))
    }),
    ("a block that confirms", |life| {
        life.chain.mine(vec![life.pending.clone()]);
        life.connect_newest()
    }),
    ("a block that conflicts", |life| {
        let rival = payment(life.first_coin, &[950_000], &[0x52]);
        life.chain.mine(vec![rival]);
        life.connect_newest()
    }),
    ("a block undone", |life| {
        let undone = life.chain.blocks.pop().unwrap();
        text_error(
            life.wallet
                .block_disconnected(&facts_of(&undone), NOW_SECONDS),
        )
    }),
    ("the last block written", |life| {
        life.chain.mine(Vec::new());
        life.connect_newest()?;
        text_error(life.wallet.flush_best_block())
    }),
];

/// Unlocks `wallet` with the one of the two passphrases that opens it: a change of passphrase that
/// the disk refused leaves the one before it.
fn passphrase_that_opens(wallet: &mut Wallet) -> Option<&'static [u8]> {
    [PASSPHRASE, NEW_PASSPHRASE]
        .into_iter()
        .find(|passphrase| wallet.unlock(passphrase, RELOCK_TIME_SECONDS).is_ok())
}

/// Every private key of `wallet`, unlocked when it is encrypted.
fn secrets_of(wallet: &Wallet) -> BTreeSet<[u8; 32]> {
    let keys = wallet.all_signing_keys().unwrap();
    keys.iter().map(|(_, key)| *key.secret_bytes()).collect()
}

/// What must hold after an operation, whatever the disk refused of it.
fn check(life: &mut Life, case: &str) {
    check_memory_against_file(life, case);
    check_addresses_given_next(life, case);
    check_once_caught_up(life, case);
    check_payments_of_the_chain(life, case);
}

/// The memory says what the file says, opens with the same passphrase and holds the same keys.
fn check_memory_against_file(life: &mut Life, case: &str) {
    let mut reloaded = life.loaded_again();
    let tip_hash = life.chain.tip().map(|tip| tip.block_hash);
    let is_at_the_tip = life.wallet.last_block().map(|last| last.block_hash) == tip_hash;
    if is_at_the_tip {
        assert_eq!(
            view_of(&life.wallet),
            view_of(&reloaded),
            "{case}: the memory (left) is not the file (right)"
        );
    }
    if life.wallet.is_encrypted() {
        life.wallet.lock();
        let opens_the_memory = passphrase_that_opens(&mut life.wallet);
        assert!(opens_the_memory.is_some(), "{case}: no passphrase opens it");
        assert_eq!(
            opens_the_memory,
            passphrase_that_opens(&mut reloaded),
            "{case}: another passphrase for the memory than for the file"
        );
    }
    assert_eq!(
        secrets_of(&life.wallet),
        secrets_of(&reloaded),
        "{case}: other keys in the memory than in the file"
    );
}

/// The addresses the wallet gives next have their key in the file.
fn check_addresses_given_next(life: &mut Life, case: &str) {
    for output_type in OutputType::ALL {
        if life.wallet.active_descriptor(output_type, false).is_none() {
            continue;
        }
        let script = life.wallet.new_receiving_script(output_type, "").unwrap();
        let mut after = life.loaded_again();
        if after.is_encrypted() {
            passphrase_that_opens(&mut after);
        }
        let signing_data = after.signing_data_for(&script).unwrap();
        assert!(
            signing_data.is_some_and(|data| !data.private_keys.is_empty()),
            "{case}: an address of type {} whose key is not in the file",
            output_type.name()
        );
    }
}

/// The memory and the file, once both caught up with the chain. A wallet loaded again reads the
/// last blocks again, and derives keys further ahead: that alone may differ.
fn check_once_caught_up(life: &mut Life, case: &str) {
    life.wallet.catch_up(&life.chain, NOW_SECONDS).unwrap();
    let mut caught_up = life.loaded_again();
    caught_up.catch_up(&life.chain, NOW_SECONDS).unwrap();
    let without_lookahead = |wallet: &Wallet| View {
        lookahead: BTreeMap::new(),
        ..view_of(wallet)
    };
    assert_eq!(
        without_lookahead(&life.wallet),
        without_lookahead(&caught_up),
        "{case}: once caught up, the memory (left) is not the file (right)"
    );
}

/// The chain is the judge: what a block holds of the wallet is known as confirmed there.
fn check_payments_of_the_chain(life: &Life, case: &str) {
    for (place, block) in &life.chain.blocks {
        for transaction in &block.transactions {
            if !life.wallet.is_mine_transaction(transaction) {
                continue;
            }
            let state = life
                .wallet
                .transactions()
                .get(&transaction.txid())
                .map(|kept| kept.state);
            let is_confirmed = matches!(
                state,
                Some(TransactionState::Confirmed { block_hash, .. }) if block_hash == place.block_hash
            );
            assert!(
                is_confirmed,
                "{case}: a payment of block {} is {state:?}",
                place.height
            );
        }
    }
}

/// Whether [`check`] passes: a case that fails is told, and the next one still played.
fn passes_check(life: &mut Life, case: &str) -> bool {
    let checked = std::panic::AssertUnwindSafe(|| check(life, case));
    std::panic::catch_unwind(checked).is_ok()
}

/// The control: with no refusal, every operation succeeds, writes, and leaves the memory and the
/// file alike.
#[test]
fn passing_every_operation_leaves_the_memory_and_the_file_alike() {
    for (name, operation) in OPERATIONS {
        let mut life = Life::new();
        life.refuse(Refusal::None);

        assert_eq!(operation(&mut life), Ok(()), "{name}");
        assert_ne!(life.writes_asked(), 0, "{name} writes nothing");
        check(&mut life, name);
    }
}

#[test]
fn breaking_a_refused_write_of_any_rank_leaves_the_memory_and_the_file_alike() {
    let mut refused_and_said_done = BTreeSet::new();
    let mut failed_cases: Vec<String> = Vec::new();
    let mut case_count = 0;
    for (name, operation) in OPERATIONS {
        let mut counted = Life::new();
        counted.refuse(Refusal::None);
        operation(&mut counted).unwrap();
        let write_count = counted.writes_asked();
        for rank in 0..write_count {
            for refusal in [Refusal::Once(rank), Refusal::From(rank)] {
                let case = format!("{name}, {refusal:?} of {write_count}");
                let mut life = Life::new();
                life.refuse(refusal);

                let outcome = operation(&mut life);

                assert_ne!(life.writes_refused(), 0, "{case}: nothing was refused");
                life.refuse(Refusal::None);
                if outcome.is_ok() {
                    refused_and_said_done.insert(name);
                }
                if !passes_check(&mut life, &case) {
                    failed_cases.push(case);
                }
                case_count += 1;
            }
        }
    }
    println!("{case_count} cases; refused a write and said done: {refused_and_said_done:?}");
    assert_eq!(failed_cases, Vec::<String>::new());
}

/// The node writes a payment sent once, whole, with its comments: refused, it is not there.
#[test]
fn breaking_a_payment_said_not_kept_is_never_submitted_later() {
    let mut submitted_later = Vec::new();
    for rank in 0..4 {
        let mut life = Life::new();
        let spend = payment(life.second_coin, &[1_900_000], &[0x51]);
        let comments = TransactionComments {
            comment: Some("rent".to_owned()),
            comment_to: None,
        };
        life.refuse(Refusal::From(rank));
        let outcome = life
            .wallet
            .commit_transaction(&spend, comments, NOW_SECONDS);
        life.refuse(Refusal::None);
        if outcome.is_ok() {
            continue;
        }

        let after_a_restart = life.loaded_again();

        for (place, wallet) in [("memory", &life.wallet), ("file", &after_a_restart)] {
            if wallet
                .unconfirmed_payments(PaymentAge::Any)
                .contains(&spend)
            {
                submitted_later.push(format!("write {rank} refused, {place}"));
            }
        }
    }

    assert_eq!(submitted_later, Vec::<String>::new());
}
