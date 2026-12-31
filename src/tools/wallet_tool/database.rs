//! A wallet's place and file, recognised by its first bytes: the node's journal, or an older format
//! read only.

use std::path::{Path, PathBuf};

use super::database_state::refuse_unsettled;
use super::descriptor_wallet::{
    DescriptorWalletReader, SMALLEST_PAGE_BYTES, is_descriptor_wallet_of, read_descriptor_wallet,
};
use bitcoin2050_utxo_store::held_files;

use crate::chain::ChainName;
use crate::tools::args::ArgsManager;
use crate::tools::args::paths::{PathStyle, lexically_normal};
use crate::wallet::context::WALLET_FILE_NAME;
use crate::wallet::model::{CreateOptions, Wallet, WalletError};
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::log_file::{FORMAT_NAME, LogFileStore, is_legacy_wallet};
use crate::wallet::storage::memory::MemoryStore;
use crate::wallet::storage::{RecordBatch, StoreError, WalletStore};
use crate::wallet::wallet_name::check_wallet_place;

/// The directory of wallets under the network's data directory, when it exists.
const WALLETS_DIRECTORY_NAME: &str = "wallets";
/// The name for its file's format in `info`.
const DESCRIPTOR_FORMAT_NAME: &str = "sqlite";
/// The first bytes of our journal (`wallet::storage::log_file`).
const JOURNAL_MAGIC: &[u8; 8] = b"B2050WLT";
/// Where the journal keeps its network magic.
const JOURNAL_MAGIC_OFFSET: usize = 12;

/// An opened wallet file.
#[derive(Debug)]
pub enum WalletDatabase {
    /// The node's journal, locked while open.
    Journal(LogFileStore),
    /// The descriptor wallet, read in full.
    DescriptorWallet(DescriptorWalletReader),
}

/// A wallet just created.
pub struct CreatedWallet {
    /// The wallet, its records written.
    pub wallet: Wallet,
}

/// What a wallet file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Journal,
    DescriptorWallet,
    LegacyWallet,
}

/// The network magic of `chain`'s messages, which both kinds of file carry.
fn network_magic(chain: ChainName) -> [u8; 4] {
    *chain.p2p_network().magic().as_bytes()
}

/// The wallet directory: `wallets/` under the network's data directory when it is one, else the
/// data directory.
fn wallet_directory(args: &ArgsManager) -> PathBuf {
    let network_directory = args.data_directory_network();
    let wallets = network_directory.join(WALLETS_DIRECTORY_NAME);
    if wallets.is_dir() {
        return wallets;
    }
    network_directory
}

/// The path of the wallet `name`.
///
/// # Errors
///
/// The message for a name it refuses.
pub fn wallet_path_of(args: &ArgsManager, name: &str) -> Result<PathBuf, String> {
    let normal = if name.is_empty() {
        String::new()
    } else {
        lexically_normal(name)
    };
    let style = PathStyle::current();
    if style.with_its_separators(name) != normal {
        return Err("Wallet name given as a path must be normalized".to_owned());
    }
    let is_separator = |letter| style.is_separator(letter);
    let first_component = name.split(is_separator).next().unwrap_or_default();
    if !name.is_empty() && (first_component == "." || first_component == "..") {
        return Err("Wallet name given as a relative path cannot begin with ./ or ../, for wallets not in the walletdir, please use an absolute path.".to_owned());
    }
    if style.is_root_alone(&normal) {
        return Err("Wallet name cannot be the root path".to_owned());
    }
    let directory = wallet_directory(args);
    // An empty name gives the directory itself.
    let wallet_path = if name.is_empty() {
        directory.clone()
    } else {
        directory.join(name)
    };
    check_wallet_place(name, &directory, &wallet_path)?;
    Ok(wallet_path)
}

/// The kind of the file at `wallet_path`, `None` when it is none the tool knows, read from its
/// first bytes only, where the whole file was read.
fn file_kind(wallet_path: &Path, chain: ChainName) -> Option<FileKind> {
    let data_file = wallet_path.join(WALLET_FILE_NAME);
    if is_legacy_wallet_file(wallet_path) {
        return Some(FileKind::LegacyWallet);
    }
    let bytes = file_head(&data_file).ok()?;
    let magic = network_magic(chain);
    if is_descriptor_wallet_of(&bytes, magic) {
        return Some(FileKind::DescriptorWallet);
    }
    let journal_magic = bytes.get(JOURNAL_MAGIC_OFFSET..JOURNAL_MAGIC_OFFSET + 4);
    if bytes.starts_with(JOURNAL_MAGIC) && journal_magic == Some(magic.as_slice()) {
        return Some(FileKind::Journal);
    }
    None
}

/// The first [`SMALLEST_PAGE_BYTES`] of the file at `path`: enough to recognise its format.
fn file_head(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = held_files::open(path)?;
    let mut head = Vec::with_capacity(SMALLEST_PAGE_BYTES);
    let head_limit = u64::try_from(SMALLEST_PAGE_BYTES).unwrap_or(u64::MAX);
    std::io::Read::read_to_end(&mut std::io::Read::take(file, head_limit), &mut head)?;
    Ok(head)
}

/// The path itself if a file, else its `wallet.dat`.
fn is_legacy_wallet_file(wallet_path: &Path) -> bool {
    let data_file = if wallet_path.is_file() {
        wallet_path.to_path_buf()
    } else {
        wallet_path.join(WALLET_FILE_NAME)
    };
    let Ok(metadata) = std::fs::metadata(&data_file) else {
        return false;
    };
    file_head(&data_file).is_ok_and(|head| is_legacy_wallet(&head, metadata.len()))
}

/// What `dump` reads: an opened wallet, or the legacy file, which `dump` alone still
/// reads (`super::legacy_wallet`).
pub enum DumpSource {
    /// A wallet the tool opens.
    Database(WalletDatabase),
    /// The records of a legacy file, in key order.
    Legacy(Vec<(Vec<u8>, Vec<u8>)>),
}

/// The wallet at `wallet_path` for `dump`: a legacy file is read too.
///
/// # Errors
///
/// The message, as [`open_database`]; a legacy file that does not read, with why.
pub fn open_dump_source(wallet_path: &Path, chain: ChainName) -> Result<DumpSource, String> {
    if file_kind(wallet_path, chain) == Some(FileKind::Journal) {
        // What is left of a file that lost its end can be saved: nothing else opens it.
        let store = LogFileStore::open_what_is_left(
            &wallet_path.join(WALLET_FILE_NAME),
            bitcoin2050_block_files::NetworkMagic::from_bytes(network_magic(chain)),
        )
        .map_err(|error| store_error_text(&error, wallet_path))?;
        return Ok(DumpSource::Database(WalletDatabase::Journal(store)));
    }
    if file_kind(wallet_path, chain) != Some(FileKind::LegacyWallet) {
        return open_database(wallet_path, chain).map(DumpSource::Database);
    }
    let data_file = wallet_path.join(WALLET_FILE_NAME);
    let bytes = held_files::read(&data_file).map_err(|error| {
        format!(
            "Failed to open database path '{}': {error}",
            wallet_path.display()
        )
    })?;
    super::legacy_wallet::read_wallet_records(&bytes)
        .map(DumpSource::Legacy)
        .map_err(|error| {
            format!(
                "Failed to open database path '{}': {error}",
                wallet_path.display()
            )
        })
}

/// The existing wallet file at `wallet_path`.
///
/// # Errors
///
/// The message.
pub fn open_database(wallet_path: &Path, chain: ChainName) -> Result<WalletDatabase, String> {
    let shown_path = wallet_path.display();
    let exists = std::fs::symlink_metadata(wallet_path).is_ok();
    if !exists {
        return Err(format!(
            "Failed to load database path '{shown_path}'. Path does not exist."
        ));
    }
    let Some(kind) = file_kind(wallet_path, chain) else {
        return Err(format!(
            "Failed to load database path '{shown_path}'. Data is not in recognized format."
        ));
    };
    let data_file = wallet_path.join(WALLET_FILE_NAME);
    match kind {
        FileKind::LegacyWallet => Err(format!(
            "Failed to open database path '{shown_path}'. The wallet appears to be a Legacy wallet, which only the dump command reads."
        )),
        FileKind::Journal => {
            let store = LogFileStore::open(
                &data_file,
                bitcoin2050_block_files::NetworkMagic::from_bytes(network_magic(chain)),
            )
            .map_err(|error| store_error_text(&error, wallet_path))?;
            Ok(WalletDatabase::Journal(store))
        }
        FileKind::DescriptorWallet => {
            let bytes = held_files::read(&data_file)
                .map_err(|error| format!("{}: {error}", data_file.display()))?;
            refuse_unsettled(&data_file).map_err(|reason| {
                format!("Failed to load database path '{shown_path}'. {reason}")
            })?;
            let file = read_descriptor_wallet(&bytes)
                .map_err(|error| format!("Failed to load database path '{shown_path}'. {error}"))?;
            Ok(WalletDatabase::DescriptorWallet(file))
        }
    }
}

fn store_error_text(error: &StoreError, wallet_path: &Path) -> String {
    match error {
        StoreError::TooNew { .. } => format!("Error loading {}: {error}", wallet_path.display()),
        other => other.to_string(),
    }
}

/// Refuses a place that already holds a wallet.
///
/// # Errors
///
/// The message.
pub fn check_creatable(wallet_path: &Path, chain: ChainName) -> Result<(), String> {
    let exists = std::fs::symlink_metadata(wallet_path).is_ok();
    if exists && file_kind(wallet_path, chain).is_some() {
        return Err(format!(
            "Failed to create database path '{}'. Database already exists.",
            wallet_path.display()
        ));
    }
    Ok(())
}

/// A new, empty journal at `wallet_path`.
fn new_journal(wallet_path: &Path, chain: ChainName) -> Result<LogFileStore, String> {
    check_creatable(wallet_path, chain)?;
    std::fs::create_dir_all(wallet_path)
        .map_err(|error| format!("{}: {error}", wallet_path.display()))?;
    let magic = bitcoin2050_block_files::NetworkMagic::from_bytes(network_magic(chain));
    LogFileStore::create(&wallet_path.join(WALLET_FILE_NAME), magic)
        .map_err(|error| store_error_text(&error, wallet_path))
}

/// `create`: a descriptor wallet with eight active descriptors from a new seed, its keypool topped
/// up.
///
/// # Errors
///
/// The message when the place is taken, or the store's.
pub fn create_wallet(
    name: &str,
    wallet_path: &Path,
    chain: ChainName,
    creation_time: u64,
) -> Result<CreatedWallet, String> {
    let store = new_journal(wallet_path, chain)?;
    let options = CreateOptions {
        creation_time,
        ..CreateOptions::default()
    };
    let wallet = Wallet::create(
        name,
        chain,
        Box::new(store),
        WalletOptions::default(),
        &options,
    )
    .map_err(|error| format!("Wallet creation failed. {error}"))?;
    Ok(CreatedWallet { wallet })
}

/// `createfromdump`'s writing: the records in one batch.
///
/// # Errors
///
/// The message when the place is taken, or the store's.
pub fn create_from_records(
    wallet_path: &Path,
    chain: ChainName,
    records: &[(Vec<u8>, Vec<u8>)],
) -> Result<(), String> {
    let mut store = new_journal(wallet_path, chain)?;
    let mut batch = RecordBatch::new();
    for (key, value) in records {
        batch.put(key.clone(), value.clone());
    }
    store
        .apply(&batch)
        .map_err(|_| "Error: Unable to write record to new wallet".to_owned())
}

impl WalletDatabase {
    /// The format `info` names.
    #[must_use]
    pub fn format_name(&self) -> &'static str {
        match self {
            WalletDatabase::Journal(_) => FORMAT_NAME,
            WalletDatabase::DescriptorWallet(_) => DESCRIPTOR_FORMAT_NAME,
        }
    }

    /// The wallet its records hold.
    ///
    /// # Errors
    ///
    /// The message for a wallet that does not load.
    pub fn into_wallet(self, name: &str, chain: ChainName) -> Result<Wallet, String> {
        let store: Box<dyn WalletStore> = match self {
            WalletDatabase::Journal(store) => Box::new(store),
            WalletDatabase::DescriptorWallet(file) => {
                let mut memory = MemoryStore::new();
                let mut batch = RecordBatch::new();
                for (key, value) in file.records {
                    batch.put(key, value);
                }
                memory.apply(&batch).map_err(|error| error.to_string())?;
                Box::new(memory)
            }
        };
        Wallet::load(name, chain, store, WalletOptions::default()).map_err(|error| match error {
            WalletError::Corrupt(found) => {
                format!("Error loading {name}: Wallet corrupted ({found})")
            }
            other => format!("Error loading {name}: {other}"),
        })
    }
}

/// Whether every active descriptor is ranged, and one at least is active.
#[must_use]
pub fn is_hd_enabled(wallet: &Wallet) -> bool {
    let mut has_active = false;
    for output_type in crate::wallet::descriptor::OutputType::ALL {
        for is_internal in [false, true] {
            let Some(descriptor_id) = wallet.active_descriptor(output_type, is_internal) else {
                continue;
            };
            let Some(manager) = wallet.managers().get(&descriptor_id) else {
                continue;
            };
            if !manager.descriptor().is_range() {
                return false;
            }
            has_active = true;
        }
    }
    has_active
}
