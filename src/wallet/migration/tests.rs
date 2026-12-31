//! What a legacy wallet becomes, from its records.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin2050_primitives::{OutPoint, Transaction};

use super::legacy_records::LegacyWallet;
use super::{MigratedRecords, MigrationError, MigrationRequest, migrate_records};
use crate::chain::ChainName;
use crate::rpc::addresses::encode_destination;
use crate::rpc::script_display::extract_destination;
use crate::wallet::crypter::{
    encrypt_master_key, encrypt_private_key, new_master_key, new_master_key_template,
};
use crate::wallet::hashes::{double_sha256, hash160};
use crate::wallet::keys::extended::ExtendedPrivateKey;
use crate::wallet::keys::path::ChildNumber;
use crate::wallet::keys::{EVEN_Y_PREFIX, ODD_Y_PREFIX, PrivateKey, PublicKey};
use crate::wallet::model::descriptor_manager::DescriptorManager;
use crate::wallet::model::test_support::payment;
use crate::wallet::model::transaction::{TransactionState, WalletTransaction};
use crate::wallet::model::{Wallet, WalletFlags};
use crate::wallet::options::WalletOptions;
use crate::wallet::script::{
    multisig, pay_to_public_key, pay_to_public_key_hash, pay_to_script_hash, pay_to_taproot,
    pay_to_witness_public_key_hash, pay_to_witness_script_hash,
};
use crate::wallet::serialize::write_var_bytes;
use crate::wallet::storage::legacy_wallet::{WalletRecord, read_wallet_records};
use crate::wallet::storage::memory::MemoryStore;
use crate::wallet::storage::records::{
    address_record_key, encode_bytes, encode_descriptor_key_value, encode_locator, encode_string,
    prefix, private_key_der, record_key, transaction_key,
};
use crate::wallet::storage::{RecordBatch, WalletStore};

const CHAIN: ChainName = ChainName::Regtest;
const PASSPHRASE: &[u8] = b"correct horse";
const NOW: u64 = 1_800_000_000;
const KEY_TIME: i64 = 1_300_000_000;
/// The descriptors of new addresses: four types, for those given out and for the change.
const NEW_DESCRIPTORS: usize = 8;

fn options() -> WalletOptions {
    WalletOptions {
        keypool_size: 2,
        ..WalletOptions::default()
    }
}

fn key_of(byte: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[byte; 32], true).unwrap()
}

fn long_key_of(byte: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[byte; 32], false).unwrap()
}

/// The records of a legacy wallet, one after the other.
#[derive(Default, Clone)]
struct OldWallet {
    records: BTreeMap<Vec<u8>, Vec<u8>>,
}

fn behind_its_length(bytes: &[u8]) -> Vec<u8> {
    encode_bytes(bytes)
}

/// The metadata of a key of `seed`, or of none.
fn metadata(path: &str, seed: [u8; 20]) -> Vec<u8> {
    let mut value = 10_i32.to_le_bytes().to_vec();
    value.extend_from_slice(&KEY_TIME.to_le_bytes());
    write_var_bytes(&mut value, path.as_bytes());
    value.extend_from_slice(&seed);
    value
}

impl OldWallet {
    fn put(mut self, record_prefix: &str, suffix: &[u8], value: Vec<u8>) -> OldWallet {
        self.records
            .insert(record_key(record_prefix, suffix), value);
        self
    }

    fn with_key(self, key: &PrivateKey) -> OldWallet {
        let public_key = key.public_key();
        let value = encode_descriptor_key_value(&public_key, key).to_vec();
        self.put("key", &behind_its_length(&public_key.to_bytes()), value)
    }

    fn with_metadata(self, key: &PublicKey, value: Vec<u8>) -> OldWallet {
        self.put("keymeta", &behind_its_length(&key.to_bytes()), value)
    }

    fn with_script(self, script: &[u8]) -> OldWallet {
        self.put("cscript", &hash160(script), behind_its_length(script))
    }

    fn watching(self, script: &[u8]) -> OldWallet {
        self.put("watchs", &behind_its_length(script), vec![b'1'])
    }

    fn with_flags(self, flags: u64) -> OldWallet {
        self.put(prefix::FLAGS, &[], flags.to_le_bytes().to_vec())
    }

    fn with_address(self, script: &[u8], label: &str, purpose: &str) -> OldWallet {
        let address = address_of(script);
        let mut wallet = self;
        for (kind, text) in [(prefix::NAME, label), (prefix::PURPOSE, purpose)] {
            let key = address_record_key(kind, &address);
            wallet.records.insert(key, encode_string(text));
        }
        wallet
    }

    fn with_payment(mut self, transaction: &Transaction, place: i64, time: u32) -> OldWallet {
        let state = TransactionState::Inactive {
            is_abandoned: false,
        };
        let mut received = WalletTransaction::new(transaction.clone(), state, time);
        received.order_position = place;
        let key = transaction_key(&transaction.txid());
        self.records.insert(key, received.to_stored().encode());
        self
    }

    /// `external_count` keys given out and `internal_count` for the change, from `seed_key`, the seed in use.
    fn with_seed(
        self,
        seed_key: &PrivateKey,
        external_count: u32,
        internal_count: u32,
    ) -> OldWallet {
        let seed = seed_key.public_key().key_id().0;
        let mut chain = 2_i32.to_le_bytes().to_vec();
        chain.extend_from_slice(&external_count.to_le_bytes());
        chain.extend_from_slice(&seed);
        chain.extend_from_slice(&internal_count.to_le_bytes());
        self.put("hdchain", &[], chain)
            .with_keys_of_seed(seed_key, external_count, internal_count)
    }

    fn with_keys_of_seed(
        self,
        seed_key: &PrivateKey,
        external_count: u32,
        internal_count: u32,
    ) -> OldWallet {
        let seed = seed_key.public_key().key_id().0;
        let mut wallet = self
            .with_key(seed_key)
            .with_metadata(&seed_key.public_key(), metadata("s", seed));
        for (branch, count) in [(0, external_count), (1, internal_count)] {
            for index in 0..count {
                let key = key_of_seed(seed_key, branch, index);
                let path = format!("m/0'/{branch}'/{index}'");
                wallet = wallet
                    .with_key(&key)
                    .with_metadata(&key.public_key(), metadata(&path, seed));
            }
        }
        wallet
    }

    /// Every key encrypted under a key that [`PASSPHRASE`] opens.
    fn encrypted(self, keys: &[PrivateKey]) -> OldWallet {
        let master_key = new_master_key().unwrap();
        let mut template = new_master_key_template().unwrap();
        template.derive_iterations = 1;
        let stored = encrypt_master_key(PASSPHRASE, &master_key, &template).unwrap();
        let mut wallet = self.put(prefix::MASTER_KEY, &1_u32.to_le_bytes(), stored.encode());
        for key in keys {
            let public_key = behind_its_length(&key.public_key().to_bytes());
            wallet.records.remove(&record_key("key", &public_key));
            let ciphertext = encrypt_private_key(&master_key, key);
            let mut value = behind_its_length(&ciphertext);
            value.extend_from_slice(&double_sha256(&ciphertext));
            wallet = wallet.put("ckey", &public_key, value);
        }
        wallet
    }

    fn records(&self) -> Vec<WalletRecord> {
        self.records.clone().into_iter().collect()
    }

    fn migrated_with(&self, passphrase: Option<&[u8]>) -> Result<MigratedRecords, MigrationError> {
        let options = options();
        migrate_records(
            self.records(),
            &MigrationRequest {
                name: "old",
                chain: CHAIN,
                options: &options,
                passphrase,
                now: NOW,
            },
        )
    }

    fn migrated(&self) -> NewOnes {
        NewOnes::load(self.migrated_with(None).unwrap())
    }
}

fn key_of_seed(seed_key: &PrivateKey, branch: u32, index: u32) -> PrivateKey {
    let master = ExtendedPrivateKey::from_seed(seed_key.secret_bytes().as_ref()).unwrap();
    let steps = [0, branch, index].map(ChildNumber::hardened);
    master.derive_path(&steps).unwrap().private_key.clone()
}

fn address_of(script: &[u8]) -> String {
    encode_destination(&extract_destination(script).unwrap(), CHAIN)
}

/// The new wallets, loaded as the node loads them.
struct NewOnes {
    main: Option<Wallet>,
    watch_only: Option<Wallet>,
    solvables: Option<Wallet>,
}

fn loaded(records: Option<RecordBatch>) -> Option<Wallet> {
    let mut store = MemoryStore::new();
    store.apply(&records?).unwrap();
    Some(Wallet::load("new", CHAIN, Box::new(store), options()).unwrap())
}

impl NewOnes {
    fn load(migrated: MigratedRecords) -> NewOnes {
        NewOnes {
            main: loaded(migrated.main),
            watch_only: loaded(migrated.watch_only),
            solvables: loaded(migrated.solvables),
        }
    }

    fn main(&self) -> &Wallet {
        self.main.as_ref().unwrap()
    }

    fn watch_only(&self) -> &Wallet {
        self.watch_only.as_ref().unwrap()
    }

    fn solvables(&self) -> &Wallet {
        self.solvables.as_ref().unwrap()
    }
}

/// What `listdescriptors` shows, in the order of the texts.
fn descriptors_of(wallet: &Wallet) -> BTreeSet<String> {
    let keys = wallet.all_signing_keys().ok();
    let managers = wallet.managers().values();
    managers
        .map(|manager| manager.descriptor_string(keys.as_ref()).unwrap())
        .collect()
}

/// The four outputs that a legacy wallet made of a key.
fn outputs_of(key: &PublicKey) -> [Vec<u8>; 4] {
    let program = pay_to_witness_public_key_hash(&key.key_id().0);
    [
        pay_to_public_key(key),
        pay_to_public_key_hash(&key.key_id().0),
        pay_to_script_hash(&program),
        program,
    ]
}

fn has_private_key(wallet: &Wallet, key: &PrivateKey) -> bool {
    let key_id = key.public_key().key_id();
    let mut managers = wallet.managers().values();
    managers.any(|manager| manager.has_private_key_of(&key_id))
}

/// A key that was imported keeps its four outputs, and the wallet gives new addresses, from a seed that it did not have.
#[test]
fn passing_an_imported_key_keeps_its_outputs_and_signs_for_them() {
    let key = key_of(1);

    let new = OldWallet::default().with_key(&key).migrated();

    let main = new.main();
    assert_eq!(main.managers().len(), 1 + NEW_DESCRIPTORS);
    for output in outputs_of(&key.public_key()) {
        assert!(main.is_mine(&output));
    }
    assert!(has_private_key(main, &key));
    assert!(main.flags().has(WalletFlags::DESCRIPTORS));
    assert!(new.watch_only.is_none() && new.solvables.is_none());
}

/// The keys of the seed in use and those of a seed that was replaced: both keep all their outputs, and the new addresses come from the
/// seed in use.
#[test]
fn passing_the_keys_of_two_seeds_keep_their_outputs() {
    let (in_use, replaced) = (key_of(2), key_of(3));

    let new = OldWallet::default()
        .with_seed(&in_use, 3, 2)
        .with_keys_of_seed(&replaced, 2, 1)
        .migrated();

    let main = new.main();
    for (seed, branch, index) in [
        (&in_use, 0, 2),
        (&in_use, 1, 1),
        (&replaced, 0, 1),
        (&replaced, 1, 0),
    ] {
        for output in outputs_of(&key_of_seed(seed, branch, index).public_key()) {
            assert!(main.is_mine(&output), "{branch}/{index}");
        }
    }
    assert!(!main.is_mine(&outputs_of(&key_of_seed(&in_use, 0, 3).public_key())[1]));
    // Two for each seed and one for the seed as a key itself.
    assert_eq!(main.managers().len(), 2 * 3 + NEW_DESCRIPTORS);
    let master = ExtendedPrivateKey::from_seed(in_use.secret_bytes().as_ref()).unwrap();
    let of_the_seed = format!(
        "wpkh([{}",
        crate::rpc::json::hex_string(&master.to_public().fingerprint())
    );
    let descriptors = descriptors_of(main);
    assert!(
        descriptors
            .iter()
            .any(|text| text.starts_with(&of_the_seed)),
        "{descriptors:#?}"
    );
}

/// An address that was only watched, and a multisig script with one key of two, that the wallet did not watch: each goes to a wallet of
/// its own, which has no private key.
#[test]
fn passing_what_was_watched_and_what_it_could_help_to_spend_go_apart() {
    let (own, foreign) = (key_of(4), key_of(5).public_key());
    let watched = pay_to_public_key_hash(&foreign.key_id().0);
    let shared = multisig(2, &[own.public_key(), foreign]);

    let new = OldWallet::default()
        .with_key(&own)
        .watching(&watched)
        .with_script(&shared)
        .migrated();

    let watch_only = new.watch_only();
    assert!(watch_only.is_mine(&watched) && !new.main().is_mine(&watched));
    let solvables = new.solvables();
    let behind_a_hash = pay_to_script_hash(&shared);
    assert!(solvables.is_mine(&behind_a_hash) && !new.main().is_mine(&behind_a_hash));
    for wallet in [watch_only, solvables] {
        assert!(wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS));
        assert!(!has_private_key(wallet, &own));
    }
    let hex = crate::rpc::json::hex_string;
    let keys = [&own.public_key(), &foreign]
        .map(|key| hex(&key.to_bytes()))
        .join(",");
    let described = descriptors_of(solvables);
    assert!(
        described
            .iter()
            .any(|text| text.starts_with(&format!("sh(multi(2,{keys}))#"))),
        "{described:#?}"
    );
}

/// A multisig script with all its keys was spendable, behind each hash that the wallet knew.
#[test]
fn passing_a_script_with_all_its_keys_stays_in_the_wallet() {
    let keys = [key_of(6), key_of(7)];
    let script = multisig(1, &keys.each_ref().map(PrivateKey::public_key));
    let program = pay_to_witness_script_hash(&script);

    let new = OldWallet::default()
        .with_key(&keys[0])
        .with_key(&keys[1])
        .with_script(&script)
        .with_script(&program)
        .migrated();

    for output in [
        pay_to_script_hash(&script),
        program.clone(),
        pay_to_script_hash(&program),
    ] {
        assert!(new.main().is_mine(&output));
    }
    assert!(new.watch_only.is_none() && new.solvables.is_none());
}

/// A Taproot output names its key by its X coordinate alone: the key of the wallet is one of two, and its coins stay with it whichever it is. What the wallet knew
/// of the key is written with it.
#[test]
fn passing_a_taproot_output_stays_with_its_key_of_either_parity() {
    for first_byte in [EVEN_Y_PREFIX, ODD_Y_PREFIX] {
        let mut keys = (1..=u8::MAX).map(key_of);
        let key = keys
            .find(|key| key.public_key().to_bytes().first() == Some(&first_byte))
            .unwrap();
        let public_key = key.public_key();
        let output = pay_to_taproot(&public_key.x_only());

        let new = OldWallet::default()
            .with_key(&key)
            .with_metadata(&public_key, metadata("", [0; 20]))
            .watching(&output)
            .migrated();

        assert!(new.watch_only.is_none(), "{first_byte}");
        let mut managers = new.main().managers().values();
        let of_the_output = managers.find(|manager| manager.is_mine(&output)).unwrap();
        assert!(of_the_output.has_private_key_of(&public_key.key_id()));
        let hex = crate::rpc::json::hex_string;
        let expected = format!(
            "rawtr([{}]{})#",
            hex(&public_key.key_id().fingerprint()),
            hex(&public_key.x_only())
        );
        let descriptor = of_the_output.descriptor_string(None).unwrap();
        assert!(descriptor.starts_with(&expected), "{descriptor}");
    }
}

/// The passphrase stays the same, and nothing is in the clear in the records.
#[test]
fn passing_an_encrypted_wallet_opens_with_the_same_passphrase() {
    let (key, seed) = (key_of(8), key_of(9));
    let mut keys = vec![key.clone(), seed.clone()];
    keys.push(key_of_seed(&seed, 0, 0));
    let old = OldWallet::default()
        .with_key(&key)
        .with_seed(&seed, 1, 0)
        .encrypted(&keys);

    let migrated = old.migrated_with(Some(PASSPHRASE)).unwrap();

    for (record_key, value) in stored(migrated.main.as_ref().unwrap()) {
        for secret in &keys {
            let bytes = secret.secret_bytes();
            let is_there = value
                .windows(bytes.len())
                .any(|window| window == &bytes[..]);
            assert!(!is_there, "{}", String::from_utf8_lossy(&record_key));
        }
    }
    let mut new = NewOnes::load(migrated);
    let main = new.main.as_mut().unwrap();
    assert!(main.is_locked());
    main.unlock(PASSPHRASE, 0).unwrap();
    assert!(
        main.all_signing_keys()
            .unwrap()
            .get(&key.public_key().key_id())
            .is_some()
    );
}

fn stored(batch: &RecordBatch) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut records = BTreeMap::new();
    batch.apply_to(&mut records);
    records
}

#[test]
fn breaking_a_wrong_passphrase_is_refused() {
    let key = key_of(10);
    let old = OldWallet::default()
        .with_key(&key)
        .encrypted(std::slice::from_ref(&key));

    for (given, has_a_null_character) in [
        (None, false),
        (Some(b"wrong".as_slice()), false),
        (Some(b"correct horse\0more".as_slice()), true),
    ] {
        let refused = old.migrated_with(given).unwrap_err();
        let expected = MigrationError::WrongPassphrase {
            has_a_null_character,
        };
        assert_eq!(refused, expected);
    }
}

/// One key of two was damaged: the passphrase is right, and the owner has to know that the file is not.
#[test]
fn breaking_a_wallet_with_a_key_that_does_not_open_is_refused() {
    let keys = [key_of(11), key_of(12)];
    let mut old = OldWallet::default().encrypted(&keys);
    let public_key = behind_its_length(&keys[1].public_key().to_bytes());
    let damaged = [7; 48];
    let mut value = behind_its_length(&damaged);
    value.extend_from_slice(&double_sha256(&damaged));
    old = old.put("ckey", &public_key, value);

    let refused = old.migrated_with(Some(PASSPHRASE)).unwrap_err();

    assert_eq!(refused, MigrationError::SomeKeysDoNotOpen);
}

/// A record that does not read, and a kind of key that no wallet reads any more: nothing is made of the rest.
#[test]
fn breaking_a_damaged_wallet_is_refused_whole() {
    let old = OldWallet::default().with_key(&key_of(13));
    let another_key = behind_its_length(&key_of(14).public_key().to_bytes());
    let of_the_first = encode_descriptor_key_value(&key_of(13).public_key(), &key_of(13)).to_vec();

    let mismatch = old
        .clone()
        .put("key", &another_key, of_the_first)
        .migrated_with(None);
    let too_short = old
        .clone()
        .put("hdchain", &[], vec![2, 0, 0])
        .migrated_with(None);
    let too_old = old
        .put("wkey", &another_key, Vec::new())
        .migrated_with(None);

    assert!(
        matches!(mismatch, Err(MigrationError::Corrupt(_))),
        "{mismatch:?}"
    );
    assert!(
        matches!(too_short, Err(MigrationError::Corrupt(_))),
        "{too_short:?}"
    );
    assert_eq!(too_old.unwrap_err(), MigrationError::OldKeyRecord);
}

/// The blocks that it has read go back to the first one of another chain. On its own chain, the same wallet is taken.
#[test]
fn breaking_a_wallet_of_another_chain_is_refused() {
    let read_up_to = |chain: ChainName| {
        let first_block = *chain
            .p2p_network()
            .genesis_block_hash()
            .as_hash()
            .as_bytes();
        let locator = encode_locator(&[[8; 32], first_block]);
        OldWallet::default()
            .with_key(&key_of(44))
            .put(prefix::BEST_BLOCK, &[], encode_locator(&[]))
            .put(prefix::BEST_BLOCK_NO_MERKLE, &[], locator)
    };

    let refused = read_up_to(ChainName::Signet).migrated_with(None);

    assert_eq!(refused.unwrap_err(), MigrationError::OfAnotherChain);
    let last_block = read_up_to(CHAIN).migrated().main().last_block().unwrap();
    assert_eq!(last_block.block_hash.as_hash().as_bytes(), &[8; 32]);
}

/// A damaged file says that a seed gave billions of keys, and has none of them: the seed is followed some way, and no further.
#[test]
fn breaking_a_seed_that_claims_billions_of_keys_is_not_followed_for_ever() {
    const CLAIMED: u32 = 2_000_000_000;
    let seed_key = key_of(43);
    let mut old = OldWallet::default().with_seed(&seed_key, 1, 0);
    let chain = record_key("hdchain", &[]);
    let value = old.records.get_mut(&chain).unwrap();
    value[4..8].copy_from_slice(&CLAIMED.to_le_bytes());

    let new = old.migrated();

    let ends = new
        .main()
        .managers()
        .values()
        .map(DescriptorManager::range_end);
    let longest = ends.max().unwrap();
    assert!((2..2_000).contains(&longest), "{longest}");
}

/// A payment that no output of the wallet explains: whoever left it out would lose it without a word.
#[test]
fn breaking_a_payment_that_belongs_to_nobody_stops_the_migration() {
    let foreign = pay_to_public_key_hash(&key_of(16).public_key().key_id().0);
    let stray = payment(
        &[OutPoint {
            txid: some_txid(),
            output_index: 0,
        }],
        &[(foreign, 1_000)],
    );
    let old = OldWallet::default()
        .with_key(&key_of(15))
        .with_payment(&stray, 0, 1);

    let refused = old.migrated_with(None).unwrap_err();

    assert_eq!(refused, MigrationError::PaymentOfNobody(stray.txid()));
}

fn some_txid() -> bitcoin2050_primitives::Txid {
    bitcoin2050_primitives::Txid::from_hash(bitcoin2050_primitives::Hash256::from_bytes([9; 32]))
}

/// A script that nobody can spend: a long key behind a witness, or a hash behind a hash. The old wallet never took it for its own.
#[test]
fn breaking_an_output_that_nobody_can_spend_is_in_no_wallet() {
    let long_key = long_key_of(17);
    let program = pay_to_witness_public_key_hash(&long_key.public_key().key_id().0);
    let twice_hidden = pay_to_script_hash(&pay_to_public_key(&long_key.public_key()));

    let new = OldWallet::default()
        .with_key(&long_key)
        .with_script(&program)
        .with_script(&twice_hidden)
        .migrated();

    assert_eq!(new.main().managers().len(), 1 + NEW_DESCRIPTORS);
    assert!(
        new.main()
            .is_mine(&pay_to_public_key_hash(&long_key.public_key().key_id().0))
    );
    let hidden_again = pay_to_script_hash(&twice_hidden);
    for output in [program.clone(), pay_to_script_hash(&program), hidden_again] {
        assert!(!new.main().is_mine(&output));
    }
    assert!(new.watch_only.is_none() && new.solvables.is_none());
}

/// Outputs that the old wallet could have spent and never counted as its own: one behind a witness that it was not told of, and one that
/// lists its keys itself. The first is still of use to it, apart.
#[test]
fn neutral_an_output_that_was_not_counted_is_not_in_the_wallet() {
    let keys = [key_of(40), key_of(41)];
    let script = multisig(1, &keys.each_ref().map(PrivateKey::public_key));
    let behind_a_witness = pay_to_witness_script_hash(&script);

    let new = OldWallet::default()
        .with_key(&keys[0])
        .with_key(&keys[1])
        .with_script(&script)
        .migrated();

    assert!(!new.main().is_mine(&script));
    assert!(!new.main().is_mine(&behind_a_witness));
    assert!(new.solvables().is_mine(&behind_a_witness));
}

/// It was asked to watch an output that nobody can spend, and gave it a label: the label goes with it, and stops nothing.
#[test]
fn neutral_an_address_that_was_watched_in_vain_is_left_out() {
    let long_key = long_key_of(42);
    let program = pay_to_witness_public_key_hash(&long_key.public_key().key_id().0);

    let new = OldWallet::default()
        .with_key(&long_key)
        .with_script(&program)
        .watching(&program)
        .with_address(&program, "nowhere", "receive")
        .migrated();

    assert_eq!(new.main().address_book().len(), 0);
}

/// The addresses of the two other wallets are listed, those that the old one had named with their names: `getaddressesbylabel` and
/// `listreceivedbyaddress` would not show them otherwise.
#[test]
fn passing_the_wallets_without_a_key_list_their_addresses() {
    let [named, unnamed] =
        [45, 46].map(|byte| pay_to_public_key_hash(&key_of(byte).public_key().key_id().0));
    let own = key_of(47).public_key();
    let two_of_two = multisig(2, &[own, key_of(48).public_key()]);

    let new = OldWallet::default()
        .with_key(&key_of(47))
        .with_script(&two_of_two)
        .watching(&named)
        .watching(&unnamed)
        .with_address(&named, "cold", "receive")
        .migrated();

    let labels_of = |wallet: &Wallet| {
        let entries = wallet.address_book().iter();
        let labels =
            entries.map(|(address, entry)| (address.clone(), entry.label.clone().unwrap()));
        labels.collect::<BTreeMap<_, _>>()
    };
    assert_eq!(
        labels_of(new.watch_only()),
        BTreeMap::from([
            (address_of(&named), "cold".to_owned()),
            (address_of(&unnamed), String::new()),
        ])
    );
    let of_solvables = labels_of(new.solvables());
    assert!(of_solvables.contains_key(&address_of(&pay_to_script_hash(&two_of_two))));
    assert!(of_solvables.values().all(String::is_empty));
    let purposes = new.watch_only().address_book().values();
    for entry in purposes.chain(new.solvables().address_book().values()) {
        assert_eq!(entry.purpose.as_deref(), Some("receive"));
    }
}

/// They have no key to make one from, and say so. The main wallet has its own, and lists no address that nobody gave out.
#[test]
fn derived_the_wallets_without_a_key_are_blank_and_the_main_one_is_not() {
    let new = OldWallet::default()
        .with_key(&key_of(49))
        .watching(&pay_to_public_key_hash(&key_of(50).public_key().key_id().0))
        .migrated();

    assert!(new.watch_only().flags().has(WalletFlags::BLANK_WALLET));
    assert!(!new.main().flags().has(WalletFlags::BLANK_WALLET));
    assert_eq!(new.main().address_book().len(), 0);
}

/// Without any key, the old wallet only watched: the wallet that watches is all that is left of it.
#[test]
fn neutral_a_wallet_that_only_watched_has_no_other_one() {
    let foreign = pay_to_public_key_hash(&key_of(18).public_key().key_id().0);

    let new = OldWallet::default().watching(&foreign).migrated();

    assert!(new.main.is_none() && new.solvables.is_none());
    assert_eq!(new.watch_only().managers().len(), 1);
}

/// One that was made to watch stays one wallet, without a private key and without new addresses.
#[test]
fn neutral_a_wallet_made_to_watch_stays_one_wallet() {
    let foreign = pay_to_public_key_hash(&key_of(18).public_key().key_id().0);

    let new = OldWallet::default()
        .with_flags(WalletFlags::DISABLE_PRIVATE_KEYS)
        .watching(&foreign)
        .migrated();

    assert_eq!(new.main().managers().len(), 1);
    assert!(new.main().is_mine(&foreign));
    assert!(new.main().flags().has(WalletFlags::DISABLE_PRIVATE_KEYS));
    assert!(new.watch_only.is_none());
}

/// One that never had anything stays empty, and what no wallet reads stays in it as it was.
#[test]
fn neutral_an_empty_wallet_stays_empty_and_keeps_its_other_records() {
    let unknown = record_key("acentry", &[1, 2, 3]);
    let mut old = OldWallet::default().with_flags(WalletFlags::BLANK_WALLET);
    old.records.insert(unknown.clone(), vec![4, 5]);

    let new = old.migrated();

    let main = new.main();
    assert!(main.managers().is_empty());
    assert!(main.flags().has(WalletFlags::BLANK_WALLET));
    assert_eq!(main.records().get(&unknown), Some(&vec![4, 5]));
}

/// The other way round: each output that the old wallet had is in one of the new ones, and in one only.
#[test]
fn inverse_every_output_of_the_old_wallet_is_in_one_new_one() {
    let (own, seed, foreign) = (key_of(20), key_of(21), key_of(22).public_key());
    let shared = multisig(2, &[own.public_key(), foreign]);
    let all_ours = multisig(1, &[own.public_key(), seed.public_key()]);
    let old = OldWallet::default()
        .with_key(&own)
        .with_key(&long_key_of(23))
        .with_seed(&seed, 2, 2)
        .with_script(&shared)
        .with_script(&all_ours)
        .watching(&pay_to_public_key(&foreign))
        .watching(&pay_to_script_hash(&shared))
        .watching(&shared)
        .watching(&[0x51, 0x75, 0x51]);
    let outputs = LegacyWallet::read(old.records()).unwrap().own_scripts();

    let new = old.migrated();

    assert!(outputs.len() > 30, "{}", outputs.len());
    let wallets = [&new.main, &new.watch_only, &new.solvables];
    for output in outputs {
        let owners = wallets.iter().filter(|wallet| {
            let wallet = wallet.as_ref();
            wallet.is_some_and(|wallet| wallet.is_mine(&output))
        });
        assert_eq!(
            owners.count(),
            1,
            "{}",
            crate::rpc::json::hex_string(&output)
        );
    }
}

/// Payments follow their outputs, and so does an address that the wallet only watched. What is written about the others is in both.
#[test]
fn derived_payments_and_addresses_go_with_their_outputs() {
    let (own, foreign, paid) = (key_of(30), key_of(31), key_of(32));
    let own_output = pay_to_public_key_hash(&own.public_key().key_id().0);
    let watched = pay_to_public_key_hash(&foreign.public_key().key_id().0);
    let elsewhere = pay_to_public_key_hash(&paid.public_key().key_id().0);
    let coin = OutPoint {
        txid: some_txid(),
        output_index: 0,
    };
    let to_the_wallet = payment(&[coin], &[(own_output.clone(), 5_000)]);
    let to_the_watched = payment(&[coin], &[(watched.clone(), 6_000)]);
    let from_the_wallet = payment(
        &[OutPoint {
            txid: to_the_wallet.txid(),
            output_index: 0,
        }],
        &[(elsewhere.clone(), 4_000)],
    );
    let old = OldWallet::default()
        .with_key(&own)
        .watching(&watched)
        .with_payment(&to_the_wallet, 0, 1)
        .with_payment(&to_the_watched, 1, 2)
        .with_payment(&from_the_wallet, 2, 3)
        .with_address(&own_output, "salary", "receive")
        .with_address(&watched, "cold", "receive")
        .with_address(&elsewhere, "rent", "send");

    let new = old.migrated();

    let (main, watch_only) = (new.main(), new.watch_only());
    let payments_of = |wallet: &Wallet| {
        wallet
            .transactions()
            .keys()
            .copied()
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        payments_of(main),
        BTreeSet::from([to_the_wallet.txid(), from_the_wallet.txid()])
    );
    assert_eq!(
        payments_of(watch_only),
        BTreeSet::from([to_the_watched.txid()])
    );
    let labels_of = |wallet: &Wallet| {
        let entries = wallet.address_book().values();
        entries
            .filter_map(|entry| entry.label.clone())
            .collect::<BTreeSet<_>>()
    };
    let expected = |labels: &[&str]| {
        let labels = labels.iter().map(|label| (*label).to_owned());
        labels.collect::<BTreeSet<_>>()
    };
    assert_eq!(labels_of(main), expected(&["salary", "rent"]));
    let of_all = expected(&["salary", "rent", "cold"]);
    assert_eq!(labels_of(watch_only), of_all);
}

/// The oldest wallets wrote no place for their payments: they come in the order of their time, those that had a place staying in theirs.
#[test]
fn derived_payments_without_a_place_come_in_the_order_of_their_time() {
    let own = key_of(33);
    let output = pay_to_public_key_hash(&own.public_key().key_id().0);
    let coin = OutPoint {
        txid: some_txid(),
        output_index: 0,
    };
    let [first, second, third] =
        [1_000, 2_000, 3_000].map(|amount_sats| payment(&[coin], &[(output.clone(), amount_sats)]));
    let old = OldWallet::default()
        .with_key(&own)
        .with_payment(&third, 0, 30)
        .with_payment(&second, -1, 20)
        .with_payment(&first, -1, 10);

    let new = old.migrated();

    let in_order = new.main().ordered_transactions();
    let txids: Vec<_> = in_order.iter().map(|payment| payment.txid).collect();
    let forwards = [first.txid(), second.txid(), third.txid()];
    let backwards = [third.txid(), second.txid(), first.txid()];
    assert!(txids == forwards || txids == backwards, "{txids:?}");
}

/// A real file, that the library of these wallets wrote: the keys that it has are all in the new wallet.
#[test]
fn derived_a_real_file_gives_all_its_keys() {
    const FILE: &[u8] = include_bytes!("../../../tests/data/wallets/legacy.wallet");
    let records = read_wallet_records(FILE).unwrap();
    let legacy = LegacyWallet::read(records.clone()).unwrap();
    let options = options();

    let migrated = migrate_records(
        records,
        &MigrationRequest {
            name: "old",
            chain: CHAIN,
            options: &options,
            passphrase: None,
            now: NOW,
        },
    )
    .unwrap();

    let new = NewOnes::load(migrated);
    assert_eq!(legacy.public_keys().count(), 31);
    for public_key in legacy.public_keys() {
        for output in outputs_of(public_key) {
            assert!(new.main().is_mine(&output));
        }
    }
    assert!(new.watch_only.is_none() && new.solvables.is_none());
    assert_eq!(new.main().address_book().len(), 1);
}

/// What was looked for in the whole memory of this program: only Linux shows it.
#[cfg(target_os = "linux")]
mod in_the_memory {
    use super::{LegacyWallet, OldWallet, PrivateKey};
    use crate::script_signing::memory_search_test_support::{Masked, write_over_the_stack};

    /// The records of keys in the clear are wiped as soon as they are read.
    #[test]
    fn derived_nothing_of_the_records_is_left_in_the_memory_once_they_are_read() {
        let sought = keys_whose_records_were_read();
        write_over_the_stack(8);

        assert_eq!(sought.map(|key| key.places_in_memory()), [0; KEYS_READ]);
    }

    const KEYS_READ: usize = 8;

    #[inline(never)]
    fn keys_whose_records_were_read() -> [Masked; KEYS_READ] {
        let mut old = OldWallet::default();
        let sought = [(); KEYS_READ].map(|()| {
            let key = PrivateKey::random().unwrap();
            old = std::mem::take(&mut old).with_key(&key);
            // The second half: whoever takes back a piece of memory writes over its start.
            Masked::starting(&key.secret_bytes()[16..])
        });
        let records = old.records.into_iter().collect();
        let legacy = LegacyWallet::read(records).unwrap();
        assert!(sought[0].places_in_memory() > 0, "the wallet has it");
        drop(legacy);
        sought
    }
}

/// The oldest wallets wrote a key without its checksum.
#[test]
fn derived_a_key_without_its_checksum_reads() {
    let key = key_of(34);
    let public_key = behind_its_length(&key.public_key().to_bytes());
    let old = OldWallet::default().put(
        "key",
        &public_key,
        behind_its_length(&private_key_der(&key)),
    );

    assert!(has_private_key(old.migrated().main(), &key));
}
