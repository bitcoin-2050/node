//! The node's wallets: the wallet directory, the wallets loaded, and what loads at start.

mod migrate;
#[cfg(test)]
mod place_tests;
mod restore;
mod signer;
mod turns;

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError, Weak};
use std::time::Duration;

use bitcoin2050_utxo_store::held_files;

use crate::chain::ChainName;
use crate::clock::Instant;
use crate::logging::warn_at_the_start;
use crate::sync::STORAGE_DIRECTORY_NAME;
use crate::system_files::can_write_in;
use crate::wallet::arguments::WalletArguments;
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::model::catch_up::{CatchUpError, CatchUpNeed, WalletChain};
use crate::wallet::model::encryption::PassphraseError;
use crate::wallet::model::{CreateOptions, LastBlock, SignerDescriptor, Wallet, WalletError};
use crate::wallet::news::NewsBox;
use crate::wallet::options::WalletOptions;
use crate::wallet::rescan::{RescanSlot, tell_that_a_rescan_begins};
use crate::wallet::resubmission::NextSubmission;
use crate::wallet::settings_file::Settings;
use crate::wallet::storage::log_file::LogFileStore;
use crate::wallet::storage::{RecordBatch, StoreError, WalletStore};
use crate::wallet::wallet_name::{check_wallet_name, check_wallet_place};
pub use migrate::{MigrateWalletRequest, MigratedWallet};
use migrate::{finish_a_cut_migration, name_of_a_cut_migration};
use turns::{WalletTurn, WalletTurns};

/// The file of a wallet in its directory.
pub const WALLET_FILE_NAME: &str = "wallet.dat";
/// The directory of wallets under the data directory.
const WALLETS_DIRECTORY_NAME: &str = "wallets";
/// The settings key of the wallets to load at start.
const SETTINGS_WALLET_KEY: &str = "wallet";
/// What the list of the wallets says of one of before the descriptors; the refusal to open it has words of its own.
const LISTED_BEFORE_ITS_MIGRATION: &str = "This wallet is a legacy wallet and will need to be migrated with migratewallet before it can be loaded";
const WALLET_THAT_IS_NO_NAME: &str = "Invalid value detected for '-wallet' or '-nowallet'. '-wallet' requires a string value, while '-nowallet' accepts only '1' to disable all wallets";

/// Why a wallet could not be created, loaded or unloaded, sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletContextError {
    /// No such wallet.
    NotFound(String),
    /// The wallet is loaded already.
    AlreadyLoaded(String),
    /// The wallet exists already.
    AlreadyExists(String),
    /// A parameter is wrong.
    InvalidParameter(String),
    EncryptionFailed(String),
    /// The device of `-signer`, or what it gave.
    Signer(String),
    /// Any other error of a wallet.
    Failed(String),
}

/// What `createwallet` asks.
#[derive(Debug, Clone, Copy)]
pub struct CreateWalletRequest<'request> {
    /// The wallet's name.
    pub name: &'request str,
    /// Its flags.
    pub create: &'request CreateOptions,
    /// Its passphrase, when given.
    pub passphrase: Option<&'request str>,
    pub load_on_startup: Option<bool>,
}

/// A loaded wallet, shared by the RPC threads and the chain notifications.
#[derive(Debug)]
pub struct LoadedWallet {
    name: String,
    wallet: Mutex<Wallet>,
    next_submission: Mutex<NextSubmission>,
    /// How many times its blocks were read again: a submission that began before knows less than the wallet does.
    readings_again: AtomicU64,
    /// Held by whoever reads the blocks the wallet missed: one reader at a time.
    catch_up_turn: Mutex<()>,
    /// Whether those blocks are being read; changed with the wallet locked.
    is_catching_up: AtomicBool,
    rescan: RescanSlot,
    is_unloading: AtomicBool,
    /// Until when the calls that need its balance wait for a node just started to follow the chain:
    /// set by the first of them.
    first_answer_wait_ends: OnceLock<Instant>,
    /// What the node told it and that it does not know yet ([`super::news`]).
    news: NewsBox,
    /// Dropped last, once the wallet's file is closed: whoever unloads it waits for that.
    _held: Sender<Infallible>,
}

/// Another holds the wallet, and the reader does not wait.
#[derive(Debug)]
pub(super) struct HeldByAnother;

/// Why the blocks a wallet missed were not read up to the tip.
#[derive(Debug)]
pub(super) enum ReadingStopped<Held> {
    /// The wallet was taken: never, for a reader that waits.
    Held(Held),
    Failed(CatchUpError),
}

impl<Held> From<CatchUpError> for ReadingStopped<Held> {
    fn from(error: CatchUpError) -> ReadingStopped<Held> {
        ReadingStopped::Failed(error)
    }
}

/// A wallet of the context, and the end that hears when nothing holds it any more.
#[derive(Debug)]
struct HeldWallet {
    wallet: Arc<LoadedWallet>,
    released: Receiver<Infallible>,
}

impl LoadedWallet {
    fn new(name: &str, wallet: Wallet, held: Sender<Infallible>) -> LoadedWallet {
        LoadedWallet {
            name: name.to_owned(),
            wallet: Mutex::new(wallet),
            next_submission: Mutex::new(NextSubmission::AfterLoading(None)),
            readings_again: AtomicU64::new(0),
            catch_up_turn: Mutex::new(()),
            is_catching_up: AtomicBool::new(false),
            rescan: RescanSlot::default(),
            is_unloading: AtomicBool::new(false),
            first_answer_wait_ends: OnceLock::new(),
            news: NewsBox::default(),
            _held: held,
        }
    }

    /// `wallet`, loaded without a context.
    #[cfg(test)]
    pub(crate) fn alone(wallet: Wallet) -> LoadedWallet {
        LoadedWallet::new("test", wallet, mpsc::channel().0)
    }

    /// The wallet's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The wallet, locked for this caller, and told of all that the node had to tell it.
    pub fn lock(&self) -> MutexGuard<'_, Wallet> {
        let mut wallet = self.wallet.lock().unwrap_or_else(PoisonError::into_inner);
        self.take_the_news(&mut wallet);
        wallet
    }

    pub(super) fn news(&self) -> &NewsBox {
        &self.news
    }

    /// The wallet at the tip of `chain`, locked for this caller. The blocks it missed are read
    /// first, the wallet free for the others meanwhile.
    ///
    /// # Errors
    ///
    /// [`CatchUpError`]: the wallet keeps the blocks it connected before the failure.
    pub(super) fn catch_up(
        &self,
        chain: &dyn WalletChain,
        now: u32,
    ) -> Result<MutexGuard<'_, Wallet>, CatchUpError> {
        let _turn = self
            .catch_up_turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let waiting = || Ok::<_, Infallible>(self.lock());
        match self.read_missed_blocks(chain, now, waiting) {
            Ok(wallet) => Ok(wallet),
            Err(ReadingStopped::Failed(error)) => Err(error),
        }
    }

    /// [`LoadedWallet::catch_up`] for a reader that waits for nobody: once another holds the wallet, it is left to them with the
    /// blocks read so far, and the next reader goes on from there.
    ///
    /// # Errors
    ///
    /// [`ReadingStopped`].
    pub(super) fn catch_up_while_free(
        &self,
        chain: &dyn WalletChain,
        now: u32,
    ) -> Result<MutexGuard<'_, Wallet>, ReadingStopped<HeldByAnother>> {
        let _turn = match self.catch_up_turn.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(ReadingStopped::Held(HeldByAnother)),
        };
        let without_waiting = || self.try_lock().ok_or(HeldByAnother);
        self.read_missed_blocks(chain, now, without_waiting)
    }

    /// Reads the blocks the wallet missed, `lock` giving the wallet for those of one write at a time.
    fn read_missed_blocks<'wallet, Held>(
        &'wallet self,
        chain: &dyn WalletChain,
        now: u32,
        lock: impl Fn() -> Result<MutexGuard<'wallet, Wallet>, Held>,
    ) -> Result<MutexGuard<'wallet, Wallet>, ReadingStopped<Held>> {
        let read = self.read_to_the_tip(chain, now, &lock);
        if matches!(read, Err(ReadingStopped::Failed(_))) {
            let mut wallet = lock().map_err(ReadingStopped::Held)?;
            self.is_catching_up.store(false, Ordering::Release);
            wallet.keep_last_block().map_err(CatchUpError::from)?;
        }
        read
    }

    fn read_to_the_tip<'wallet, Held>(
        &'wallet self,
        chain: &dyn WalletChain,
        now: u32,
        lock: &impl Fn() -> Result<MutexGuard<'wallet, Wallet>, Held>,
    ) -> Result<MutexGuard<'wallet, Wallet>, ReadingStopped<Held>> {
        loop {
            let mut wallet = lock().map_err(ReadingStopped::Held)?;
            let was_ahead = wallet.read_ahead().is_some();
            let need = wallet.start_catch_up(chain)?;
            if let Some(read_ahead) = wallet.read_ahead().filter(|_| !was_ahead) {
                self.tell_that_the_node_is_behind(read_ahead);
            }
            let mut missed = match need {
                CatchUpNeed::Done(_) => {
                    self.is_catching_up.store(false, Ordering::Release);
                    self.read_the_mempool_again(&mut wallet, now);
                    return Ok(wallet);
                }
                CatchUpNeed::Blocks(missed) => missed,
            };
            let was_catching_up = self.is_catching_up.swap(true, Ordering::AcqRel);
            drop(wallet);
            if let Some(first) = missed.first_of_several(chain).filter(|_| !was_catching_up) {
                self.tell_how_many_blocks_it_missed(missed.count(), first.height);
                tell_that_a_rescan_begins(&self.name, &first, missed.uses_filters());
            }
            while let Some(together) = missed.read_next_together(chain)? {
                let connected_count = lock()
                    .map_err(ReadingStopped::Held)?
                    .connect_missed_blocks(&together, missed.watched(), now)
                    .map_err(CatchUpError::from)?;
                if connected_count == 0 {
                    break;
                }
            }
        }
    }

    fn tell_how_many_blocks_it_missed(&self, block_count: i32, first_height: i32) {
        log_wallet(
            WalletLogCategory::Default,
            &self.name,
            &format!("Rescanning last {block_count} blocks (from block {first_height})..."),
        );
    }

    fn tell_that_the_node_is_behind(&self, read_ahead: LastBlock) {
        log_wallet(
            WalletLogCategory::Default,
            &self.name,
            &format!(
                "The node is behind the last block that this wallet read, at height {}: its payments come back with the blocks that the node connects again",
                read_ahead.height
            ),
        );
    }

    /// Whether the blocks the wallet missed are being read, up to the tip, or were left for the next reader to go on with: a
    /// block of the chain told meanwhile comes with them. Asked with the wallet locked.
    pub(super) fn is_catching_up(&self) -> bool {
        self.is_catching_up.load(Ordering::Acquire)
    }

    /// The wallet, locked for this caller and told as by [`LoadedWallet::lock`], unless another holds it.
    pub(super) fn try_lock(&self) -> Option<MutexGuard<'_, Wallet>> {
        let mut wallet = match self.wallet.try_lock() {
            Ok(wallet) => wallet,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        self.take_the_news(&mut wallet);
        Some(wallet)
    }

    /// Wipes the key of `wallet`, this one's, if the time it was opened for was up at `now`. A
    /// rescan may need the key to the end: it keeps the wallet open.
    pub fn relock_if_expired(&self, wallet: &mut Wallet, now: Duration) {
        if self.rescan.progress().is_none() && wallet.relock_if_expired(now) {
            log_wallet(
                WalletLogCategory::Default,
                &self.name,
                "Locked again: the time given with the passphrase is up",
            );
        }
    }

    /// The place of its rescan.
    #[must_use]
    pub fn rescan(&self) -> &RescanSlot {
        &self.rescan
    }

    /// Whether it is being unloaded: whoever holds it lets it go as soon as it can.
    #[must_use]
    pub fn is_unloading(&self) -> bool {
        self.is_unloading.load(Ordering::Acquire)
    }

    /// Until when a call may wait for the node to follow the chain: `longest_wait` after the first
    /// call that asked, for that one and for those made meanwhile.
    pub(super) fn first_answer_wait_ends(&self, longest_wait: Duration) -> Instant {
        *self
            .first_answer_wait_ends
            .get_or_init(|| Instant::now() + longest_wait)
    }

    /// When its unconfirmed payments next go to the mempool.
    #[must_use]
    pub fn next_submission(&self) -> NextSubmission {
        *self
            .next_submission
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// How many times its blocks were read again so far.
    pub(super) fn readings_again(&self) -> u64 {
        self.readings_again.load(Ordering::Relaxed)
    }

    /// Sets when they next do, at the end of a submission that began after `readings_again` readings: one more since, and the wallet has payments that it did
    /// not know.
    pub(super) fn submit_next(&self, readings_again: u64, next: NextSubmission) {
        let mut next_submission = self
            .next_submission
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.readings_again() == readings_again {
            *next_submission = next;
        }
    }

    /// Its blocks were read again: the mempool is to be made known to it again, whatever is under way.
    pub fn note_blocks_read_again(&self) {
        let mut next_submission = self
            .next_submission
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.readings_again.fetch_add(1, Ordering::Relaxed);
        *next_submission = NextSubmission::AfterLoading(None);
    }
}

/// The node's wallets (`WalletContext`).
#[derive(Debug)]
pub struct WalletContext {
    chain: ChainName,
    data_directory: PathBuf,
    /// `-walletdir`.
    chosen_directory: Option<PathBuf>,
    options: WalletOptions,
    wallets: Mutex<Vec<HeldWallet>>,
    settings_lock: Mutex<()>,
    /// Whether the wallet without a name was opened at the start though nobody asked for it.
    opened_the_unnamed: AtomicBool,
    turns: WalletTurns,
}

/// `-walletdir` without the slashes that end it, else `<datadir>/wallets` when it is a directory, else `<datadir>`.
#[must_use]
pub fn wallet_directory_of(
    data_directory: &Path,
    wallet_directory_option: Option<&Path>,
) -> PathBuf {
    if let Some(directory) = wallet_directory_option {
        return directory.components().collect();
    }
    let wallets = data_directory.join(WALLETS_DIRECTORY_NAME);
    if wallets.is_dir() {
        return wallets;
    }
    data_directory.to_path_buf()
}

/// Whether a node that starts with `arguments`, its data in `data_directory`, opens a wallet.
#[must_use]
pub fn opens_a_wallet_at_the_start(arguments: &WalletArguments, data_directory: &Path) -> bool {
    if arguments.is_disabled || arguments.opens_none {
        return false;
    }
    let directory = wallet_directory_of(data_directory, arguments.wallet_directory.as_deref());
    // Settings that do not read stop the start a little later.
    let settings = arguments.settings_file.read_in(data_directory);
    let settings = settings.unwrap_or_default();
    !arguments.wallets.is_empty()
        || !listed_wallets(&settings).is_empty()
        || directory.join(WALLET_FILE_NAME).is_file()
}

/// Makes `<datadir>/wallets` for a node that has no chain yet. One that has a chain and no such directory keeps its
/// wallets in `<datadir>` itself, where they may be already.
///
/// # Errors
///
/// The message for a directory that cannot be made.
pub fn make_wallets_directory_at_first(data_directory: &Path) -> Result<(), String> {
    let wallets = data_directory.join(WALLETS_DIRECTORY_NAME);
    if wallets.exists() || data_directory.join(STORAGE_DIRECTORY_NAME).exists() {
        return Ok(());
    }
    std::fs::create_dir_all(&wallets)
        .map_err(|error| format!("Error creating the wallets directory: {error}"))
}

impl WalletContext {
    /// The wallets of a node on `chain` whose data lives in `data_directory`.
    ///
    /// # Errors
    ///
    /// The messages for a bad `-walletdir` and for a settings file that does not read.
    pub fn new(
        chain: ChainName,
        data_directory: &Path,
        wallet_directory_option: Option<&Path>,
        options: WalletOptions,
    ) -> Result<WalletContext, String> {
        options.settings_file.read_in(data_directory)?;
        if let Some(directory) = wallet_directory_option {
            check_wallet_directory_option(directory)?;
        }
        if wallet_directory_option.is_none() {
            make_wallets_directory_at_first(data_directory)?;
        }
        Ok(WalletContext {
            chain,
            data_directory: data_directory.to_path_buf(),
            chosen_directory: wallet_directory_option.map(Path::to_path_buf),
            options,
            wallets: Mutex::new(Vec::new()),
            settings_lock: Mutex::new(()),
            opened_the_unnamed: AtomicBool::new(false),
            turns: WalletTurns::default(),
        })
    }

    #[must_use]
    pub fn chain(&self) -> ChainName {
        self.chain
    }

    /// Where the wallets are, looked up each time: the folder for them may be made while the node runs.
    #[must_use]
    pub fn wallet_directory(&self) -> PathBuf {
        wallet_directory_of(&self.data_directory, self.chosen_directory.as_deref())
    }

    #[must_use]
    pub fn options(&self) -> &WalletOptions {
        &self.options
    }

    fn loaded(&self) -> MutexGuard<'_, Vec<HeldWallet>> {
        self.wallets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The loaded wallets, in loading order.
    #[must_use]
    pub fn wallets(&self) -> Vec<Arc<LoadedWallet>> {
        self.loaded()
            .iter()
            .map(|held| Arc::clone(&held.wallet))
            .collect()
    }

    /// The loaded wallets one after the other, each held only for its turn: whoever waits for one
    /// must not keep the others from being unloaded.
    pub fn wallets_in_turn(&self) -> impl Iterator<Item = Arc<LoadedWallet>> + use<> {
        let handles: Vec<Weak<LoadedWallet>> = self
            .loaded()
            .iter()
            .map(|held| Arc::downgrade(&held.wallet))
            .collect();
        handles.into_iter().filter_map(|handle| handle.upgrade())
    }

    /// Whether no wallet is loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.loaded().is_empty()
    }

    /// The loaded wallet named `name`.
    #[must_use]
    pub fn wallet(&self, name: &str) -> Option<Arc<LoadedWallet>> {
        self.loaded()
            .iter()
            .find(|held| held.wallet.name == name)
            .map(|held| Arc::clone(&held.wallet))
    }

    /// The directory of the wallet `name`.
    #[must_use]
    pub fn wallet_path(&self, name: &str) -> PathBuf {
        let given = Path::new(name);
        if given.is_absolute() {
            return given.to_path_buf();
        }
        self.wallet_directory().join(given)
    }

    /// The turn on the files of the wallet `name`, once whoever has it is done, and its files where they are looked for.
    fn wait_for_the_turn_of(&self, name: &str) -> Result<WalletTurn<'_>, WalletContextError> {
        let place = self.wallet_path(name);
        let turn = self.turns.wait_for(&place);
        finish_a_cut_migration(&place)?;
        Ok(turn)
    }

    /// The same; `None` while another call has it.
    fn turn_of_if_free(&self, name: &str) -> Result<Option<WalletTurn<'_>>, WalletContextError> {
        let place = self.wallet_path(name);
        let turn = self.turns.take_if_free(&place);
        if turn.is_some() {
            finish_a_cut_migration(&place)?;
        }
        Ok(turn)
    }

    fn refuse_a_place_for_no_wallet(&self, name: &str) -> Result<(), WalletContextError> {
        let place = self.wallet_path(name);
        check_wallet_place(name, &self.wallet_directory(), &place).map_err(|refusal| {
            WalletContextError::Failed(format!("{VERIFICATION_FAILED}{refusal}"))
        })
    }

    /// A new wallet in its directory, loaded, encrypted when a passphrase is given; the settings
    /// updated for `load_on_startup`. Returns the warnings.
    ///
    /// # Errors
    ///
    /// [`WalletContextError`] with the message.
    pub fn create_wallet(
        &self,
        request: &CreateWalletRequest<'_>,
    ) -> Result<Vec<String>, WalletContextError> {
        self.create_wallet_with(request, None)
    }

    /// [`WalletContext::create_wallet`], with the descriptors of a device when it keeps the keys.
    fn create_wallet_with(
        &self,
        request: &CreateWalletRequest<'_>,
        signer_descriptors: Option<Vec<SignerDescriptor>>,
    ) -> Result<Vec<String>, WalletContextError> {
        let CreateWalletRequest {
            name,
            create,
            passphrase,
            load_on_startup,
        } = *request;
        if name.is_empty() {
            return Err(WalletContextError::InvalidParameter(
                "Wallet name cannot be empty".to_owned(),
            ));
        }
        refuse_a_wrong_name(name)?;
        let is_born_encrypted = passphrase.is_some_and(|text| !text.is_empty());
        if is_born_encrypted
            && create.private_keys == crate::wallet::model::PrivateKeyPolicy::Disabled
        {
            return Err(WalletContextError::Failed("Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.".to_owned()));
        }
        let _turn = self.wait_for_the_turn_of(name)?;
        let store = self.create_store(name)?;
        let encryption = if is_born_encrypted {
            crate::wallet::model::EncryptionAtCreation::BornEncrypted
        } else {
            crate::wallet::model::EncryptionAtCreation::Clear
        };
        let create = CreateOptions {
            encryption,
            ..create.clone()
        };
        let mut wallet = Wallet::create(
            name,
            self.chain,
            Box::new(store),
            self.options.clone(),
            &create,
        )
        .map_err(|error| WalletContextError::Failed(format!("Wallet creation failed. {error}")))?;
        if let Some(text) = passphrase.filter(|text| !text.is_empty()) {
            wallet
                .encrypt_wallet(text.as_bytes(), create.creation_time)
                .map_err(|refusal| {
                    WalletContextError::EncryptionFailed(encryption_refusal_text(&refusal))
                })?;
        }
        if let Some(descriptors) = signer_descriptors {
            wallet
                .use_signer(descriptors, create.creation_time)
                .map_err(|error| {
                    WalletContextError::Failed(format!("Wallet creation failed. {error}"))
                })?;
        }
        log_wallet(
            WalletLogCategory::Default,
            name,
            "Wallet completed creation",
        );
        self.add_wallet(name, wallet);
        Ok(self.warnings_of_an_opening(name, load_on_startup))
    }

    /// A wallet file of its own at `destination`, that holds `records`; none is left when it cannot be
    /// written whole.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) fn write_wallet_file(
        &self,
        destination: &Path,
        records: &RecordBatch,
    ) -> Result<(), StoreError> {
        let mut store = LogFileStore::create(destination, store_magic(self.chain))?;
        let written = store.apply(records);
        drop(store);
        if written.is_err()
            && let Err(error) = held_files::remove_file(destination)
        {
            log_wallet(
                WalletLogCategory::Default,
                "",
                &format!(
                    "error: {} could not be removed after an export that failed: {error}",
                    destination.display()
                ),
            );
        }
        written
    }

    /// The store of a new wallet.
    fn create_store(&self, name: &str) -> Result<LogFileStore, WalletContextError> {
        let directory = self.wallet_path(name);
        let file = directory.join(WALLET_FILE_NAME);
        if file.exists() {
            return Err(WalletContextError::Failed(format!(
                "Wallet file verification failed. Failed to create database path '{}'. Database already exists.",
                directory.display()
            )));
        }
        self.refuse_a_place_for_no_wallet(name)?;
        refuse_a_file(&directory)?;
        std::fs::create_dir_all(&directory).map_err(|error| {
            WalletContextError::Failed(format!("Wallet file verification failed. {error}"))
        })?;
        let mut store = LogFileStore::create(&file, store_magic(self.chain)).map_err(|error| {
            WalletContextError::Failed(format!("Wallet file verification failed. {error}"))
        })?;
        store.set_disk_wait(self.options.disk_wait);
        Ok(store)
    }

    /// The wallet of the directory `name`, loaded; the settings updated for `load_on_startup`.
    /// Returns the warnings.
    ///
    /// # Errors
    ///
    /// [`WalletContextError`] with the message.
    pub fn load_wallet(
        &self,
        name: &str,
        load_on_startup: Option<bool>,
        attach: &dyn Fn(&mut Wallet) -> Result<(), String>,
    ) -> Result<Vec<String>, WalletContextError> {
        refuse_a_wrong_name(name)?;
        self.refuse_if_loaded(name)?;
        let Some(_turn) = self.turn_of_if_free(name)? else {
            return Err(WalletContextError::Failed(
                "Wallet already loading.".to_owned(),
            ));
        };
        self.load_in_turn(name, load_on_startup, attach)
    }

    /// Whether `one` and `other` name the same wallet: `savings/` is `savings`.
    fn is_same_place(&self, one: &str, other: &str) -> bool {
        self.wallet_path(one) == self.wallet_path(other)
    }

    fn refuse_if_loaded(&self, name: &str) -> Result<(), WalletContextError> {
        let mut loaded = self.wallets_in_turn();
        if !loaded.any(|wallet| self.is_same_place(wallet.name(), name)) {
            return Ok(());
        }
        Err(WalletContextError::AlreadyLoaded(format!(
            "Wallet \"{name}\" is already loaded."
        )))
    }

    /// [`WalletContext::load_wallet`] for a caller who has the wallet's turn.
    fn load_in_turn(
        &self,
        name: &str,
        load_on_startup: Option<bool>,
        attach: &dyn Fn(&mut Wallet) -> Result<(), String>,
    ) -> Result<Vec<String>, WalletContextError> {
        // Asked again: another call may have loaded it just before the turn was taken.
        self.refuse_if_loaded(name)?;
        let directory = self.wallet_path(name);
        let file = directory.join(WALLET_FILE_NAME);
        if !directory.exists() {
            return Err(WalletContextError::NotFound(format!(
                "Wallet file verification failed. Failed to load database path '{}'. Path does not exist.",
                directory.display()
            )));
        }
        self.refuse_a_place_for_no_wallet(name)?;
        refuse_a_file(&directory)?;
        if !file.exists() {
            return Err(not_a_wallet(&directory));
        }
        refuse_a_folder_closed_to_writing(&directory)?;
        let mut store = LogFileStore::open(&file, store_magic(self.chain))
            .map_err(|error| store_error_of(&error, &directory))?;
        store.set_disk_wait(self.options.disk_wait);
        if store.torn_bytes() > 0 {
            log_wallet(
                WalletLogCategory::Default,
                name,
                &format!(
                    "Cut off the last {} bytes of the wallet file, a write that a crash left unfinished",
                    store.torn_bytes()
                ),
            );
        }
        let mut wallet = Wallet::load(name, self.chain, Box::new(store), self.options.clone())
            .map_err(|error| {
                WalletContextError::Failed(format!(
                    "Wallet loading failed. {}",
                    load_error_text(&error)
                ))
            })?;
        attach(&mut wallet).map_err(|message| {
            WalletContextError::Failed(format!("Wallet loading failed. {message}"))
        })?;
        log_wallet(WalletLogCategory::Default, name, "Wallet completed loading");
        self.add_wallet(name, wallet);
        Ok(self.warnings_of_an_opening(name, load_on_startup))
    }

    fn add_wallet(&self, name: &str, wallet: Wallet) {
        let (held, released) = mpsc::channel();
        let wallet = Arc::new(LoadedWallet::new(name, wallet, held));
        self.loaded().push(HeldWallet { wallet, released });
    }

    /// Unloads `name`, the settings updated for `load_on_startup`.
    ///
    /// # Errors
    ///
    /// [`WalletContextError::NotFound`] with the message.
    pub fn unload_wallet(
        &self,
        name: &str,
        load_on_startup: Option<bool>,
    ) -> Result<Vec<String>, WalletContextError> {
        let removed = {
            let mut loaded = self.loaded();
            let position = loaded.iter().position(|held| held.wallet.name == name);
            position.map(|position| loaded.remove(position))
        };
        let Some(HeldWallet { wallet, released }) = removed else {
            return Err(WalletContextError::NotFound(
                "Requested wallet does not exist or is not loaded".to_owned(),
            ));
        };
        wallet.is_unloading.store(true, Ordering::Release);
        drop(wallet);
        // Nothing is ever sent: the wait ends when the last handle goes.
        released.recv().ok();
        Ok(self.update_settings(name, load_on_startup))
    }

    /// The directories under the wallet directory holding a wallet file, and a `wallet.dat` at its
    /// top as the wallet `""`.
    #[must_use]
    pub fn list_wallet_directory(&self) -> Vec<ListedWallet> {
        let mut names = Vec::new();
        let directory = self.wallet_directory();
        if directory.join(WALLET_FILE_NAME).is_file() {
            names.push(String::new());
        }
        collect_wallet_directories(&directory, &directory, &mut names);
        let mut listed = Vec::new();
        for name in names {
            listed.extend(self.as_listed(self.name_once_migrated(name)));
        }
        listed
    }

    /// `name`, or the one that a migration that was stopped had not given back yet, which it has then.
    fn name_once_migrated(&self, name: String) -> String {
        let Some(own_name) = name_of_a_cut_migration(&name) else {
            return name;
        };
        self.finish_the_migration_of(own_name);
        // One that is still there is somebody's, or the disk refused: it is listed as it is.
        if self.wallet_path(&name).exists() {
            return name;
        }
        own_name.to_owned()
    }

    /// How the wallet `name` is listed; `None` for a file that is no wallet, or one of another network. One that is there and will not open is
    /// listed, with why: whoever looks for it would believe it lost.
    fn as_listed(&self, name: String) -> Option<ListedWallet> {
        // One in use is held for its owner alone, and some systems let nobody else read it.
        if self.refuse_if_loaded(&name).is_err() {
            let warning = None;
            return Some(ListedWallet { name, warning });
        }
        let file = self.wallet_path(&name).join(WALLET_FILE_NAME);
        let warning = match LogFileStore::check_first_bytes(&file, store_magic(self.chain)) {
            Ok(()) => None,
            Err(StoreError::NotAWallet(_) | StoreError::WrongChain) => return None,
            Err(StoreError::LegacyWalletFile) => Some(LISTED_BEFORE_ITS_MIGRATION.to_owned()),
            Err(refusal) => Some(refusal.to_string()),
        };
        Some(ListedWallet { name, warning })
    }

    /// What to do with the wallet `name`, when it is one of before the descriptors.
    pub(super) fn why_it_waits_for_a_migration(&self, name: &str) -> Option<String> {
        let path = self.wallet_path(name);
        let file = if path.is_file() {
            path
        } else {
            path.join(WALLET_FILE_NAME)
        };
        match LogFileStore::check_first_bytes(&file, store_magic(self.chain)) {
            Err(legacy @ StoreError::LegacyWalletFile) => Some(legacy.to_string()),
            _ => None,
        }
    }

    /// The wallets to load at start: `-wallet` options, then the settings' list; when there is neither, the wallet that is in the wallets' folder
    /// itself, without a name, where the first nodes kept their only one. A list that is empty was left so by who wanted none.
    ///
    /// # Errors
    ///
    /// The message for a settings file that does not read.
    pub fn startup_wallet_names(&self, wallet_options: &[String]) -> Result<Vec<String>, String> {
        let settings = self.read_settings()?;
        let listed = names_listed_in(&settings)?;
        let is_told_which = !wallet_options.is_empty() || has_a_list(&settings);
        let mut names: Vec<String> = Vec::new();
        for name in wallet_options.iter().chain(&listed) {
            let is_known = names.iter().any(|known| self.is_same_place(known, name));
            if is_known {
                warn_at_the_start(&format!("Ignoring duplicate -wallet {name}."));
            } else {
                names.push(name.clone());
            }
        }
        let has_an_unnamed_wallet = self.wallet_path("").join(WALLET_FILE_NAME).is_file();
        if !is_told_which && has_an_unnamed_wallet {
            self.opened_the_unnamed.store(true, Ordering::Relaxed);
            names.push(String::new());
        }
        Ok(names)
    }

    fn read_settings(&self) -> Result<Settings, String> {
        let settings_file = &self.options.settings_file;
        settings_file.read_in(&self.data_directory)
    }

    /// What the caller who opened the wallet `name` is told: the fees that may be a mistake, and the settings that could not be
    /// updated.
    fn warnings_of_an_opening(&self, name: &str, load_on_startup: Option<bool>) -> Vec<String> {
        let mut warnings = self.options.high_fee_warnings();
        warnings.extend(self.update_settings(name, load_on_startup));
        warnings
    }

    /// Adds or removes `name` from the settings' `wallet` list; returns the warning when the file
    /// cannot be written.
    fn update_settings(&self, name: &str, load_on_startup: Option<bool>) -> Vec<String> {
        let Some(should_load) = load_on_startup else {
            return Vec::new();
        };
        let _guard = self
            .settings_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Err(reason) = self.list_in_settings(name, should_load) else {
            return Vec::new();
        };
        log_wallet(
            WalletLogCategory::Default,
            name,
            &format!("error: {reason}"),
        );
        let warning = if should_load {
            "Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup."
        } else {
            "Wallet load on startup setting could not be updated, so wallet may still be loaded next node startup."
        };
        vec![warning.to_owned()]
    }

    /// Writes `name` in the settings' `wallet` list, or takes it out of it.
    fn list_in_settings(&self, name: &str, should_load: bool) -> Result<(), String> {
        let mut settings = self.read_settings()?;
        let mut wallets = listed_wallets(&settings);
        // Once there is a list, the wallet without a name no longer opens by itself: when it did, the list begins with it.
        let is_first_list = !has_a_list(&settings);
        if is_first_list && self.opened_the_unnamed.load(Ordering::Relaxed) {
            wallets.push(serde_json::Value::String(String::new()));
        }
        let is_this_wallet = |value: &serde_json::Value| {
            let listed = value.as_str();
            listed.is_some_and(|listed| self.is_same_place(listed, name))
        };
        let is_listed = wallets.iter().any(is_this_wallet);
        let would_open_by_itself = is_first_list && self.is_same_place("", name);
        match (should_load, is_listed) {
            (true, false) => wallets.push(serde_json::Value::String(name.to_owned())),
            (false, true) => wallets.retain(|value| !is_this_wallet(value)),
            // Nothing leaves the list, and it has to be there.
            (false, false) if would_open_by_itself => {}
            (true, true) | (false, false) => return Ok(()),
        }
        settings.insert(
            SETTINGS_WALLET_KEY.to_owned(),
            serde_json::Value::Array(wallets),
        );
        let settings_file = &self.options.settings_file;
        settings_file.write_in(&self.data_directory, settings)
    }
}

/// Whether `settings` say which wallets to load at start, even that there are none.
fn has_a_list(settings: &Settings) -> bool {
    settings.contains_key(SETTINGS_WALLET_KEY)
}

fn names_listed_in(settings: &Settings) -> Result<Vec<String>, String> {
    let names = listed_wallets(settings)
        .into_iter()
        .map(|value| match value {
            serde_json::Value::String(name) => Ok(name),
            _ => Err(WALLET_THAT_IS_NO_NAME.to_owned()),
        });
    names.collect()
}

/// What `settings` say of the wallets to load at start: a list, one of them, or `false` for none.
fn listed_wallets(settings: &Settings) -> Vec<serde_json::Value> {
    match settings.get(SETTINGS_WALLET_KEY) {
        Some(serde_json::Value::Array(values)) => values.clone(),
        None | Some(serde_json::Value::Bool(false)) => Vec::new(),
        Some(other) => vec![other.clone()],
    }
}

/// A wallet of the wallets' folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedWallet {
    /// Its name.
    pub name: String,
    /// Why it will not open as it is.
    pub warning: Option<String>,
}

/// The chain's network magic, which a wallet file carries.
fn store_magic(chain: ChainName) -> bitcoin2050_block_files::NetworkMagic {
    let bytes = *chain.p2p_network().magic().as_bytes();
    bitcoin2050_block_files::NetworkMagic::from_bytes(bytes)
}

fn refuse_a_wrong_name(name: &str) -> Result<(), WalletContextError> {
    check_wallet_name(name).map_err(|refusal| WalletContextError::Failed(refusal.to_owned()))
}

/// The checks of `-walletdir`.
fn check_wallet_directory_option(directory: &Path) -> Result<(), String> {
    if !directory.exists() {
        return Err(format!(
            "Specified -walletdir \"{}\" does not exist",
            directory.display()
        ));
    }
    if !directory.is_dir() {
        return Err(format!(
            "Specified -walletdir \"{}\" is not a directory",
            directory.display()
        ));
    }
    if !directory.is_absolute() {
        return Err(format!(
            "Specified -walletdir \"{}\" is a relative path",
            directory.display()
        ));
    }
    Ok(())
}

/// The sub-directories of `directory` holding a wallet file, relative to `root`.
fn collect_wallet_directories(root: &Path, directory: &Path, names: &mut Vec<String>) {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(refusal) => {
            // Without it, wallets that are there would be missing from the list without a word.
            if directory == root {
                crate::log_warning!(
                    "Error scanning directory entries under {}: {refusal}",
                    directory.display()
                );
            } else {
                warn_of_a_place_not_looked_at(directory, &refusal);
            }
            return;
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    for path in paths {
        if !path.is_dir() {
            continue;
        }
        if holds_a_wallet_file(&path)
            && let Ok(relative) = path.strip_prefix(root)
        {
            names.push(relative.to_string_lossy().into_owned());
        }
        // A link may lead back up: what is behind it is not gone through, or it would be without end.
        if !path.is_symlink() {
            collect_wallet_directories(root, &path, names);
        }
    }
}

/// Whether there is a wallet file in `directory`. One that cannot be looked at, such as a link to itself, is told of.
fn holds_a_wallet_file(directory: &Path) -> bool {
    let file = directory.join(WALLET_FILE_NAME);
    match std::fs::metadata(&file) {
        Ok(metadata) => metadata.is_file(),
        Err(refusal) => {
            if refusal.kind() != std::io::ErrorKind::NotFound {
                warn_of_a_place_not_looked_at(&file, &refusal);
            }
            false
        }
    }
}

fn warn_of_a_place_not_looked_at(place: &Path, refusal: &std::io::Error) {
    crate::log_warning!(
        "Error while scanning wallet dir item: {refusal} [{}].",
        place.display()
    );
}

/// What a call that loads or makes a wallet is told first of a file that is none. At its start, the node tells the reason alone.
pub(super) const VERIFICATION_FAILED: &str = "Wallet file verification failed. ";

/// Whoever names the file of a backup is told where to put it.
fn refuse_a_file(directory: &Path) -> Result<(), WalletContextError> {
    if !directory.is_file() {
        return Ok(());
    }
    Err(WalletContextError::Failed(format!(
        "Wallet file verification failed. '{}' is a file, and a wallet is a directory: to open a backup, put it in a new directory under the name {WALLET_FILE_NAME}, then load that directory.",
        directory.display()
    )))
}

/// The payments would be made, and the wallet could not keep them: the file is written anew from time to time, beside itself.
fn refuse_a_folder_closed_to_writing(directory: &Path) -> Result<(), WalletContextError> {
    if can_write_in(directory) {
        return Ok(());
    }
    Err(WalletContextError::Failed(format!(
        "Wallet file verification failed. Failed to open the wallet in directory '{}': directory is not writable",
        directory.display()
    )))
}

/// What `createwallet` says of a new wallet that `refusal` kept from being encrypted, or from being sure to stay so.
fn encryption_refusal_text(refusal: &PassphraseError) -> String {
    match refusal {
        PassphraseError::NotConfirmed(reason) => format!(
            "Error: Wallet created and encrypted with this passphrase, but the disk did not confirm it: {reason}. Keep the passphrase, and load the wallet before using it."
        ),
        PassphraseError::AlreadyEncrypted
        | PassphraseError::NotEncrypted
        | PassphraseError::Incorrect
        | PassphraseError::Failed(_) => "Error: Wallet created but failed to encrypt.".to_owned(),
    }
}

/// A directory that holds no wallet, or a file that is none.
fn not_a_wallet(directory: &Path) -> WalletContextError {
    WalletContextError::NotFound(format!(
        "Wallet file verification failed. Failed to load database path '{}'. Data is not in recognized format.",
        directory.display()
    ))
}

/// A store's refusal.
fn store_error_of(error: &StoreError, directory: &Path) -> WalletContextError {
    match error {
        StoreError::NotAWallet(_) => not_a_wallet(directory),
        StoreError::LegacyWalletFile => WalletContextError::NotFound(format!(
            "Wallet file verification failed. Failed to open database path '{}'. {error}",
            directory.display()
        )),
        StoreError::WrongChain => {
            WalletContextError::NotFound(format!("Wallet file verification failed. {error}"))
        }
        StoreError::TooNew { .. } => WalletContextError::Failed(format!(
            "Wallet loading failed. Error loading {}: {error}",
            directory.display()
        )),
        StoreError::FileSystem(refusal) => WalletContextError::Failed(format!(
            "Wallet file verification failed. {}: {refusal}",
            directory.join(WALLET_FILE_NAME).display()
        )),
        StoreError::Corrupt { .. } | StoreError::EndMissing { .. } => {
            WalletContextError::Failed(format!(
                "Wallet file verification failed. {}: {error}",
                directory.join(WALLET_FILE_NAME).display()
            ))
        }
        StoreError::Locked
        | StoreError::DescriptorWalletFile
        | StoreError::BatchTooLarge { .. }
        | StoreError::NotConfirmed(_)
        | StoreError::ClosedUntilReopened
        | StoreError::CopyOverAWalletInUse => {
            WalletContextError::Failed(format!("Wallet file verification failed. {error}"))
        }
    }
}

fn load_error_text(error: &WalletError) -> String {
    match error {
        WalletError::Corrupt(found) => {
            format!("Error loading {WALLET_FILE_NAME}: Wallet corrupted ({found})")
        }
        WalletError::Store(_)
        | WalletError::Descriptor(_)
        | WalletError::Randomness
        | WalletError::Locked => error.to_string(),
    }
}

#[cfg(test)]
mod directory_tests {
    use super::*;

    fn data_directory(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("wallets-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn passing_a_new_node_has_a_folder_for_its_wallets() {
        let directory = data_directory("new");

        make_wallets_directory_at_first(&directory).unwrap();

        assert_eq!(
            wallet_directory_of(&directory, None),
            directory.join(WALLETS_DIRECTORY_NAME)
        );
    }

    /// Its wallets may be beside its chain: a folder made now would hide them.
    #[test]
    fn neutral_a_node_with_a_chain_and_no_such_folder_is_left_as_it_is() {
        let directory = data_directory("old");
        std::fs::create_dir_all(directory.join(STORAGE_DIRECTORY_NAME)).unwrap();

        make_wallets_directory_at_first(&directory).unwrap();

        assert!(!directory.join(WALLETS_DIRECTORY_NAME).exists());
        assert_eq!(wallet_directory_of(&directory, None), directory);
    }

    fn wallets_with_savings(name: &str) -> WalletContext {
        let options = WalletOptions {
            keypool_size: 1,
            ..WalletOptions::default()
        };
        let directory = data_directory(name);
        let wallets = WalletContext::new(ChainName::Regtest, &directory, None, options).unwrap();
        wallets
            .create_wallet(&CreateWalletRequest {
                name: "savings",
                create: &CreateOptions::default(),
                passphrase: None,
                load_on_startup: Some(true),
            })
            .unwrap();
        wallets
    }

    fn load_with_the_node(wallets: &WalletContext, name: &str) -> Result<(), WalletContextError> {
        let attach = |_wallet: &mut Wallet| -> Result<(), String> { Ok(()) };
        wallets.load_wallet(name, Some(true), &attach).map(drop)
    }

    /// Two names of one place would have the node load it twice at its next start, and refuse to start.
    #[test]
    fn breaking_a_wallet_listed_by_another_of_its_names_is_loaded_once() {
        let wallets = wallets_with_savings("two-names");
        wallets.unload_wallet("savings", None).unwrap();

        load_with_the_node(&wallets, "savings/").unwrap();

        let given = [wallets.wallet_path("savings").display().to_string()];
        assert_eq!(wallets.startup_wallet_names(&[]).unwrap(), ["savings"]);
        assert_eq!(wallets.startup_wallet_names(&given).unwrap(), given);
    }

    #[test]
    fn breaking_a_wallet_loaded_is_not_loaded_again_by_another_of_its_names() {
        let wallets = wallets_with_savings("loaded-names");

        let refusal = load_with_the_node(&wallets, "savings/");

        let expected = "Wallet \"savings/\" is already loaded.".to_owned();
        assert_eq!(refusal, Err(WalletContextError::AlreadyLoaded(expected)));
    }

    #[test]
    fn inverse_a_wallet_leaves_the_list_by_any_of_its_names() {
        let wallets = wallets_with_savings("leaves-the-list");
        wallets.unload_wallet("savings", None).unwrap();
        load_with_the_node(&wallets, "savings/").unwrap();

        wallets.unload_wallet("savings/", Some(false)).unwrap();

        assert_eq!(wallets.startup_wallet_names(&[]).unwrap(), [""; 0]);
    }

    /// Made while the node runs, the folder is where its wallets go from then on.
    #[test]
    fn inverse_a_folder_made_later_is_found() {
        let directory = data_directory("later");
        std::fs::create_dir_all(directory.join(STORAGE_DIRECTORY_NAME)).unwrap();
        let options = WalletOptions::default();
        let wallets = WalletContext::new(ChainName::Regtest, &directory, None, options).unwrap();
        assert_eq!(wallets.wallet_path("mine"), directory.join("mine"));

        let folder = directory.join(WALLETS_DIRECTORY_NAME);
        std::fs::create_dir_all(&folder).unwrap();

        assert_eq!(wallets.wallet_path("mine"), folder.join("mine"));
    }
}
