//! Our wallet container: the records in an append-only journal of sealed batches, in
//! `<walletdir>/<name>/wallet.dat`.
//!
//! The header says how far the file was written: each batch is on the disk before the mark moves past it. A file whose batches end before its mark
//! lost its end, in a copy that was interrupted or on a disk that failed, and is refused: opened, it would show less money than the wallet has, and no
//! word of it. What ends after the mark is a write that a crash cut, and nobody was told that it was done.
//!
//! A file with a damaged batch is refused too. Each batch stands alone, so what still reads can be saved: every other batch, and the records of the
//! damaged one that read.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::ByteReader;
use bitcoin2050_utxo_store::held_files;

use super::file_place::is_in_its_place;
use super::{ErasedValues, RecordBatch, RecordChange, StoreError, WalletStore, wipe_values};
use crate::system_files::{
    behind_its_links, for_its_owner_only, is_there, sync_name_of, write_all_at,
};
use crate::wallet::hashes::sha256;
use crate::wallet::serialize::write_var_bytes;
use zeroize::{Zeroize, Zeroizing};

/// The file's first bytes.
const FILE_MAGIC: &[u8; 8] = b"B2050WLT";
/// The format version this code writes.
const FORMAT_VERSION: u32 = 3;
/// No version of the node will ever number its format past this: the number is damaged.
const LAST_PLAUSIBLE_VERSION: u32 = 1_000;
/// The first format, read only: its batch lengths carry no check.
const FIRST_FORMAT_VERSION: u32 = 1;
/// The second one, read only: its header does not say how far the file was written.
const SECOND_FORMAT_VERSION: u32 = 2;
/// The magic, the version, the network: what the header of every format starts with.
const HEADER_START_BYTES: usize = 16;
/// The two places of the mark, which take turns: one is whole when the write of the other was cut.
const MARK_PLACES: usize = 2;
/// The bytes written so far, and their check.
const MARK_BYTES: usize = 8 + LENGTH_CHECK_BYTES;
const HEADER_BYTES: usize = HEADER_START_BYTES + MARK_PLACES * MARK_BYTES;
/// A journal without a batch.
const EMPTY_JOURNAL_BYTES: u64 = HEADER_BYTES as u64;
/// Bytes of a batch's length field, of that length's check, and of the batch's seal.
const BATCH_LENGTH_BYTES: usize = 4;
const LENGTH_CHECK_BYTES: usize = 4;
const BATCH_SEAL_BYTES: usize = 32;
/// The least a disk writes at once: a crash leaves such a sector written or not.
const DISK_SECTOR_BYTES: usize = 512;
/// The first bytes of a descriptor wallet.
const DESCRIPTOR_WALLET_MAGIC: &[u8; 16] = b"SQLite format 3\0";
/// A wallet of before the descriptors is a b-tree file of at least one page. Its magic stands past the start, in the order of bytes of the computer
/// that made it.
const LEGACY_WALLET_MIN_BYTES: u64 = 4096;
const LEGACY_MAGIC_OFFSET: usize = 12;
const LEGACY_MAGIC: u32 = 0x0005_3162;
/// The kinds of change in a body.
const CHANGE_PUT: u8 = 1;
const CHANGE_ERASE: u8 = 2;
/// A journal is rewritten when it is this many times its live records.
const COMPACTION_FACTOR: u64 = 3;
/// And at least this large, so that small wallets are never rewritten for nothing.
const COMPACTION_MIN_BYTES: u64 = 1 << 20;
/// The format's name in `getwalletinfo`.
pub const FORMAT_NAME: &str = "bitcoin-2050-journal";

/// Whether the journal still takes writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteState {
    /// The file ends with the last whole batch.
    Open,
    /// A refused write could not be undone: what the file holds is only known once it is read
    /// again.
    ClosedUntilReopened,
}

/// When a journal waits for the disk to have what it writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DiskWait {
    /// Before it says that a batch is written: a power cut loses none.
    #[default]
    AtEachWrite,
    /// Never: the system writes when it wants. For tests alone.
    Never,
}

/// A wallet's journal, open and locked.
#[derive(Debug)]
pub struct LogFileStore {
    path: PathBuf,
    file: File,
    network_magic: NetworkMagic,
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Where the last whole batch ends, and the next one goes.
    file_bytes: u64,
    /// What opening cut off, the trace of a crash.
    torn_bytes: u64,
    /// What was written after the end of the file, and is no longer there.
    missing_bytes: u64,
    /// Where each damaged batch starts, in a journal opened for what is left of it.
    damaged_offsets: Vec<u64>,
    /// The keys of the records read from these batches, whose seal proves nothing any more.
    unproven_keys: BTreeSet<Vec<u8>>,
    /// Where the mark goes next.
    next_mark_place: usize,
    write_state: WriteState,
    disk_wait: DiskWait,
    /// How many times the disk was waited for.
    #[cfg(test)]
    waits_for_the_disk: std::sync::atomic::AtomicUsize,
    /// The file left its path, and the log says it already.
    is_said_to_have_left: bool,
}

/// The formats a journal is read in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JournalFormat {
    /// [`FIRST_FORMAT_VERSION`].
    First,
    /// [`SECOND_FORMAT_VERSION`].
    Second,
    /// [`FORMAT_VERSION`].
    Current,
}

impl JournalFormat {
    /// What stands before a batch's body.
    const fn batch_prefix_bytes(self) -> usize {
        match self {
            JournalFormat::First => BATCH_LENGTH_BYTES,
            JournalFormat::Second | JournalFormat::Current => {
                BATCH_LENGTH_BYTES + LENGTH_CHECK_BYTES
            }
        }
    }

    /// Where its first batch goes.
    const fn header_bytes(self) -> usize {
        match self {
            JournalFormat::First | JournalFormat::Second => HEADER_START_BYTES,
            JournalFormat::Current => HEADER_BYTES,
        }
    }
}

/// What reading a journal found.
struct ReadJournal {
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    format: JournalFormat,
    /// Where the last whole batch ends: anything after it is cut off.
    valid_bytes: u64,
    /// How far the header says that it was written; 0 when its format does not say.
    written_bytes: u64,
    /// Where each damaged batch starts.
    damaged_offsets: Vec<u64>,
    /// The keys of the records that no whole batch wrote after a damaged one did.
    unproven_keys: BTreeSet<Vec<u8>>,
    /// Whether the file still holds records erased since, private keys perhaps.
    holds_erased_records: bool,
}

/// A journal just written, open and not yet locked.
struct WrittenJournal {
    file: File,
    file_bytes: u64,
}

impl LogFileStore {
    /// A new, empty journal at `path`.
    ///
    /// # Errors
    ///
    /// [`StoreError::FileSystem`], including `AlreadyExists` when the file is there.
    pub fn create(path: &Path, network_magic: NetworkMagic) -> Result<LogFileStore, StoreError> {
        let mut file = create_private_file(path)?;
        lock_exclusively(&file)?;
        file.write_all(&header_bytes(network_magic, EMPTY_JOURNAL_BYTES))?;
        file.sync_all()?;
        sync_parent_directory(path)?;
        Ok(LogFileStore {
            path: path.to_path_buf(),
            file,
            network_magic,
            records: BTreeMap::new(),
            file_bytes: EMPTY_JOURNAL_BYTES,
            torn_bytes: 0,
            missing_bytes: 0,
            damaged_offsets: Vec::new(),
            unproven_keys: BTreeSet::new(),
            next_mark_place: 0,
            write_state: WriteState::Open,
            disk_wait: DiskWait::default(),
            #[cfg(test)]
            waits_for_the_disk: std::sync::atomic::AtomicUsize::default(),
            is_said_to_have_left: false,
        })
    }

    /// The journal at `path`, read back, its torn end cut off, rewritten when it is of the first
    /// format, holds erased records or has grown large.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn open(path: &Path, network_magic: NetworkMagic) -> Result<LogFileStore, StoreError> {
        LogFileStore::open_with(path, network_magic, Damage::Refused)
    }

    /// Whether the file at `path` is a wallet of this format and of this network, by its first bytes alone.
    ///
    /// # Errors
    ///
    /// Those of [`LogFileStore::open`] that its first bytes tell.
    pub fn check_first_bytes(path: &Path, network_magic: NetworkMagic) -> Result<(), StoreError> {
        let mut first_bytes = Vec::with_capacity(HEADER_START_BYTES);
        let file = held_files::open(path)?;
        let file_bytes = file.metadata()?.len();
        file.take(HEADER_START_BYTES as u64)
            .read_to_end(&mut first_bytes)?;
        refuse_another_format(&first_bytes, file_bytes)?;
        if first_bytes.len() < HEADER_START_BYTES {
            return Err(StoreError::NotAWallet("shorter than a header".to_owned()));
        }
        check_header(&first_bytes, network_magic).map(|_format| ())
    }

    /// What is left of the journal at `path`, whose end may be lost and whose batches may be damaged: to save it into another wallet.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub fn open_what_is_left(
        path: &Path,
        network_magic: NetworkMagic,
    ) -> Result<LogFileStore, StoreError> {
        LogFileStore::open_with(path, network_magic, Damage::Accepted)
    }

    fn open_with(
        path: &Path,
        network_magic: NetworkMagic,
        damage: Damage,
    ) -> Result<LogFileStore, StoreError> {
        // It is made again smaller now and then: beside the file itself, and never in the place of a link to it.
        let path = behind_its_links(path)?;
        let mut file = held_files::open_with(OpenOptions::new().read(true).write(true), &path)?;
        lock_exclusively(&file)?;
        let mut contents = Vec::new();
        file.read_to_end(&mut contents)?;
        let journal = read_journal(&contents, network_magic, damage)?;
        let file_bytes = u64::try_from(contents.len()).unwrap_or(u64::MAX);
        let missing_bytes = journal.written_bytes.saturating_sub(journal.valid_bytes);
        // A file that lost something stays as it is found: more may still be learnt from it.
        let is_whole = missing_bytes == 0 && journal.damaged_offsets.is_empty();
        if is_whole && journal.valid_bytes < file_bytes {
            file.set_len(journal.valid_bytes)?;
            file.sync_all()?;
        }
        let mut store = LogFileStore {
            path,
            file,
            network_magic,
            records: journal.records,
            file_bytes: journal.valid_bytes,
            torn_bytes: file_bytes.saturating_sub(journal.valid_bytes),
            missing_bytes,
            damaged_offsets: journal.damaged_offsets,
            unproven_keys: journal.unproven_keys,
            next_mark_place: next_mark_place_in(&contents),
            write_state: WriteState::Open,
            disk_wait: DiskWait::default(),
            #[cfg(test)]
            waits_for_the_disk: std::sync::atomic::AtomicUsize::default(),
            is_said_to_have_left: false,
        };
        let needs_rewriting = journal.format != JournalFormat::Current
            || journal.holds_erased_records
            || store.is_much_larger_than_its_records();
        if is_whole && needs_rewriting {
            let mut records = std::mem::take(&mut store.records);
            let rewritten = store.replace_file(&records);
            std::mem::swap(&mut store.records, &mut records);
            rewritten?;
        }
        Ok(store)
    }

    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The bytes opening cut off, the trace of a crash; 0 for a file that was whole.
    #[must_use]
    pub fn torn_bytes(&self) -> u64 {
        self.torn_bytes
    }

    /// The bytes that were written and are no longer in the file; 0 for a whole one.
    #[must_use]
    pub fn missing_bytes(&self) -> u64 {
        self.missing_bytes
    }

    /// Where each damaged batch of the file starts; none for a whole one.
    #[must_use]
    pub fn damaged_offsets(&self) -> &[u64] {
        &self.damaged_offsets
    }

    /// How many of the records come from a damaged batch: they read, and nothing tells that they are what was written.
    #[must_use]
    pub fn unproven_count(&self) -> usize {
        self.unproven_keys
            .iter()
            .filter(|key| self.records.contains_key(*key))
            .count()
    }

    /// Takes away the records that `is_kept` refuses, from the memory alone, and says how many they were. Meant for what is left of a damaged file, which
    /// takes no write.
    pub fn leave_out(&mut self, is_kept: impl Fn(&[u8], &[u8]) -> bool) -> usize {
        let count_before = self.records.len();
        self.records.retain(|key, value| {
            let is_kept = is_kept(key, value);
            if !is_kept {
                value.zeroize();
            }
            is_kept
        });
        count_before.saturating_sub(self.records.len())
    }

    /// Whether the file is [`COMPACTION_FACTOR`] times larger than its live records.
    fn is_much_larger_than_its_records(&self) -> bool {
        let live_bytes = u64::try_from(live_size_bytes(&self.records)).unwrap_or(u64::MAX);
        let threshold = live_bytes
            .saturating_mul(COMPACTION_FACTOR)
            .max(COMPACTION_MIN_BYTES);
        self.file_bytes > threshold
    }

    /// Replaces the file by one that holds `records` alone.
    fn replace_file(&mut self, records: &BTreeMap<Vec<u8>, Vec<u8>>) -> Result<(), StoreError> {
        let compact_path = self.path.with_extension("compact");
        let written = write_and_lock(&compact_path, self.network_magic, records)?;
        held_files::rename(&compact_path, &self.path)?;
        self.file = written.file;
        self.file_bytes = written.file_bytes;
        self.next_mark_place = 0;
        if let Err(unconfirmed) = sync_name_of(&self.path) {
            self.write_state = WriteState::ClosedUntilReopened;
            return Err(StoreError::NotConfirmed(unconfirmed));
        }
        Ok(())
    }

    /// Appends `sealed` after the last whole batch, wherever the file was last read or written.
    fn append(&mut self, sealed: &[u8]) -> Result<(), StoreError> {
        let written = write_all_at(&self.file, sealed, self.file_bytes)
            .and_then(|()| self.wait_for_the_disk());
        if let Err(error) = written {
            self.cut_after_the_last_whole_batch();
            return Err(StoreError::FileSystem(error));
        }
        let sealed_bytes = u64::try_from(sealed.len()).unwrap_or(u64::MAX);
        self.file_bytes = self.file_bytes.saturating_add(sealed_bytes);
        self.move_the_mark();
        Ok(())
    }

    /// Waits until the disk has what was written, unless the journal was opened not to.
    fn wait_for_the_disk(&self) -> io::Result<()> {
        if self.disk_wait == DiskWait::Never {
            return Ok(());
        }
        #[cfg(test)]
        self.waits_for_the_disk
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.file.sync_all()
    }

    /// Waits for the disk as `disk_wait` says from the next batch on.
    pub fn set_disk_wait(&mut self, disk_wait: DiskWait) {
        if disk_wait == DiskWait::Never {
            crate::log_warning!(
                "The wallets do not wait for the disk (-unsafesqlitesync): a machine that stops at once may lose what they wrote last."
            );
        }
        self.disk_wait = disk_wait;
    }

    /// The last batch is on the disk, whatever becomes of the mark: one that cannot be written stays behind, and only a lost end would tell.
    fn move_the_mark(&mut self) {
        let place = HEADER_START_BYTES.saturating_add(self.next_mark_place * MARK_BYTES);
        let place = u64::try_from(place).unwrap_or(u64::MAX);
        let mark = mark_bytes(self.file_bytes);
        if write_all_at(&self.file, &mark, place).is_ok() {
            self.next_mark_place = (self.next_mark_place + 1) % MARK_PLACES;
        }
    }

    /// Undoes a refused write; when the disk refuses that too, no later write is taken, and it is tried again at each of them and when the wallet
    /// closes: a batch left whole would be read back, though the wallet said that it was not written.
    fn cut_after_the_last_whole_batch(&mut self) {
        let cut = self
            .file
            .set_len(self.file_bytes)
            .and_then(|()| self.wait_for_the_disk());
        if cut.is_err() {
            self.write_state = WriteState::ClosedUntilReopened;
        }
    }

    /// Says it once in the log, before the next write, when the path of the wallet no longer names its open file.
    fn tell_if_the_file_left(&mut self) {
        let has_left = !is_in_its_place(&self.file, &self.path);
        if has_left && !self.is_said_to_have_left {
            crate::log_warning!(
                "{} was renamed or removed while the wallet is open, or another file took its place: what the wallet writes now is not there. Save it with backupwallet before you unload it or stop the node.",
                self.path.display()
            );
        }
        self.is_said_to_have_left = has_left;
    }

    /// The records after `batch`, in a file that never held what it erases. Confirmed or not, the new file is the one that will be read: its records
    /// are the wallet's from then on.
    fn apply_by_replacing_the_file(&mut self, batch: &RecordBatch) -> Result<(), StoreError> {
        let mut records = self.records.clone();
        batch.apply_to(&mut records);
        let replaced = self.replace_file(&records);
        if matches!(replaced, Ok(()) | Err(StoreError::NotConfirmed(_))) {
            std::mem::swap(&mut self.records, &mut records);
        }
        wipe_values(&mut records);
        replaced
    }
}

/// The records may hold private keys: their values are wiped when the store goes. And the file is unlocked before it
/// closes: a program that another thread is starting has a copy of the handle until its `exec`, and the wallet,
/// opened again meanwhile, would be said to be in use.
impl Drop for LogFileStore {
    fn drop(&mut self) {
        wipe_values(&mut self.records);
        if self.write_state == WriteState::ClosedUntilReopened {
            self.cut_after_the_last_whole_batch();
        }
        // Were this to fail, the close that follows would still let the file go.
        let _unlocked = self.file.unlock().is_ok();
    }
}

impl WalletStore for LogFileStore {
    fn records(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        &self.records
    }

    fn apply(&mut self, batch: &RecordBatch) -> Result<(), StoreError> {
        if batch.is_empty() {
            return Ok(());
        }
        if self.missing_bytes > 0 {
            // Written here, it would take the place of the lost end, and the mark would say that nothing was lost.
            return Err(StoreError::EndMissing {
                written_bytes: self.file_bytes.saturating_add(self.missing_bytes),
                whole_bytes: self.file_bytes,
            });
        }
        if let Some(offset) = self.damaged_offsets.first() {
            return Err(StoreError::Corrupt { offset: *offset });
        }
        if self.write_state == WriteState::ClosedUntilReopened {
            self.cut_after_the_last_whole_batch();
            return Err(StoreError::ClosedUntilReopened);
        }
        self.tell_if_the_file_left();
        match batch.erased_values() {
            ErasedValues::MustLeaveTheFile => self.apply_by_replacing_the_file(batch),
            ErasedValues::MayStayInTheFile => {
                let sealed = Zeroizing::new(seal_batch(batch.changes(), self.file_bytes)?);
                self.append(&sealed)?;
                batch.apply_to(&mut self.records);
                Ok(())
            }
        }
    }

    fn backup(&self, destination: &Path) -> Result<(), StoreError> {
        let destination = behind_its_links(destination)?;
        refuse_a_wallet_in_use(&destination)?;
        let temporary = destination.with_extension("partial");
        write_compact_copy(&temporary, self.network_magic, &self.records)?;
        if let Err(refusal) = held_files::rename(&temporary, &destination) {
            // The copy would stay under a name that nobody asked for; the refusal is what is told.
            held_files::remove_file(&temporary).ok();
            return Err(StoreError::FileSystem(refusal));
        }
        sync_parent_directory(&destination)?;
        Ok(())
    }

    fn format_name(&self) -> &'static str {
        FORMAT_NAME
    }
}

/// Takes the exclusive lock of `file`, without waiting.
fn lock_exclusively(file: &File) -> Result<(), StoreError> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => Err(StoreError::Locked),
        Err(std::fs::TryLockError::Error(error)) => Err(StoreError::FileSystem(error)),
    }
}

/// Refuses to put a copy in the place of a wallet in use, the copied one or another, by whatever way its path is
/// written: the program that has it open would go on writing to a file without a name, and all of it would be lost
/// with that program.
fn refuse_a_wallet_in_use(path: &Path) -> Result<(), StoreError> {
    // A pipe would make its reader wait, and only a file holds a wallet. One that cannot be looked at may be in use.
    let is_a_file = is_there(path)? && std::fs::metadata(path)?.is_file();
    if !is_a_file {
        return Ok(());
    }
    let file = held_files::open_with(OpenOptions::new().read(true), path)?;
    match lock_exclusively(&file) {
        Err(StoreError::Locked) => Err(StoreError::CopyOverAWalletInUse),
        other => other,
    }
}

/// Takes away the wallet file at `path`. Whoever opens one locks it: without the lock, someone is using
/// the file, and it stays.
///
/// # Errors
///
/// [`StoreError::Locked`] for a file in use, or [`StoreError::FileSystem`].
pub fn remove_unless_open(path: &Path) -> Result<(), StoreError> {
    let file = held_files::open_with(OpenOptions::new().read(true).write(true), path)?;
    lock_exclusively(&file)?;
    held_files::remove_file(path)?;
    Ok(())
}

/// Synchronizes the directory holding `path`, so that a new or renamed file survives a crash.
fn sync_parent_directory(path: &Path) -> Result<(), StoreError> {
    sync_name_of(path)?;
    Ok(())
}

/// A new file at `path`, that only its owner may read.
fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    held_files::open_with(for_its_owner_only(&mut options), path)
}

/// What a record put takes in a body beside its key and value, as the compaction's threshold counts
/// it.
const RECORD_PUT_OVERHEAD_BYTES: usize = 10;

/// The bytes the live records take in a body.
fn live_size_bytes(records: &BTreeMap<Vec<u8>, Vec<u8>>) -> usize {
    let mut total: usize = 0;
    for (key, value) in records {
        total = total.saturating_add(put_size_bytes(key, value));
    }
    total
}

/// The bytes that a record put takes in a body, at most.
fn put_size_bytes(key: &[u8], value: &[u8]) -> usize {
    key.len()
        .saturating_add(value.len())
        .saturating_add(RECORD_PUT_OVERHEAD_BYTES)
}

/// An empty body with all its room: one that grew would leave pieces of the private keys in the places that it had before.
fn body_with_room_for(size_bytes: usize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Vec::with_capacity(size_bytes))
}

/// The bytes of the header of a journal of `written_bytes`.
fn header_bytes(network_magic: NetworkMagic, written_bytes: u64) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_BYTES);
    header.extend_from_slice(FILE_MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    header.extend_from_slice(network_magic.as_bytes());
    for _ in 0..MARK_PLACES {
        header.extend_from_slice(&mark_bytes(written_bytes));
    }
    header
}

/// The mark of a file written up to `written_bytes`.
fn mark_bytes(written_bytes: u64) -> [u8; MARK_BYTES] {
    let mut mark = [0; MARK_BYTES];
    let counted = written_bytes.to_le_bytes();
    let digest = sha256(&counted);
    for (mark_byte, byte) in mark.iter_mut().zip(counted.iter().chain(&digest)) {
        *mark_byte = *byte;
    }
    mark
}

/// What each place of the mark says in the header of `contents`; `None` for one that is damaged.
fn marks_of(contents: &[u8]) -> Vec<Option<u64>> {
    let written = |place: &[u8]| {
        let counted = u64::from_le_bytes(*place.first_chunk::<8>()?);
        (place == mark_bytes(counted)).then_some(counted)
    };
    let places = contents.get(HEADER_START_BYTES..HEADER_BYTES);
    let places = places.unwrap_or_default().chunks(MARK_BYTES);
    places.map(written).collect()
}

/// How far the header of `contents` says that the file was written: a header whose two places are damaged is refused.
fn written_bytes_of(contents: &[u8]) -> Result<u64, StoreError> {
    let newest = marks_of(contents).into_iter().flatten().max();
    newest.ok_or(StoreError::Corrupt {
        offset: u64::try_from(HEADER_START_BYTES).unwrap_or(u64::MAX),
    })
}

/// Where the next mark goes in the file of `contents`: the place that is damaged, or that says the least. The newest mark stays as it is until the
/// other one is written.
fn next_mark_place_in(contents: &[u8]) -> usize {
    let places = (0..).zip(marks_of(contents));
    let oldest = places.min_by_key(|(_place, written_bytes)| *written_bytes);
    oldest.map_or(0, |(place, _written_bytes)| place)
}

/// A journal's bytes holding `records` as one batch. The records are sealed from where they stand,
/// without a copy of each, and the bytes are wiped once used.
fn compact_contents(
    network_magic: NetworkMagic,
    records: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    if records.is_empty() {
        return Ok(Zeroizing::new(header_bytes(
            network_magic,
            EMPTY_JOURNAL_BYTES,
        )));
    }
    let mut body = body_with_room_for(live_size_bytes(records));
    for (key, value) in records {
        write_put(&mut body, key, value);
    }
    let sealed = Zeroizing::new(seal_body(&body, EMPTY_JOURNAL_BYTES)?);
    let sealed_bytes = u64::try_from(sealed.len()).unwrap_or(u64::MAX);
    let written_bytes = EMPTY_JOURNAL_BYTES.saturating_add(sealed_bytes);
    let mut contents = Zeroizing::new(header_bytes(network_magic, written_bytes));
    contents.extend_from_slice(&sealed);
    Ok(contents)
}

/// A new journal at `path` holding `records` alone, synchronized.
fn write_compact_copy(
    path: &Path,
    network_magic: NetworkMagic,
    records: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<WrittenJournal, StoreError> {
    let contents = compact_contents(network_magic, records)?;
    remove_leftover(path)?;
    let mut file = create_private_file(path)?;
    let written = file.write_all(&contents).and_then(|()| file.sync_all());
    if let Err(error) = written {
        // The refusal is what the caller must hear; a leftover that stays is removed by the next
        // copy.
        remove_leftover(path).ok();
        return Err(StoreError::FileSystem(error));
    }
    Ok(WrittenJournal {
        file,
        file_bytes: u64::try_from(contents.len()).unwrap_or(u64::MAX),
    })
}

/// [`write_compact_copy`], locked before it takes the wallet's name.
fn write_and_lock(
    path: &Path,
    network_magic: NetworkMagic,
    records: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<WrittenJournal, StoreError> {
    let written = write_compact_copy(path, network_magic, records)?;
    lock_exclusively(&written.file)?;
    Ok(written)
}

/// Removes what an interrupted copy left at `path`: the copy is then created anew, with its private
/// mode, and never written through a file or a link found there.
fn remove_leftover(path: &Path) -> Result<(), StoreError> {
    match held_files::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error.into()),
        Ok(()) | Err(_) => Ok(()),
    }
}

/// The bytes that `change` takes in a body, at most.
fn change_size_bytes(change: &RecordChange) -> usize {
    match change {
        RecordChange::Put { key, value } => put_size_bytes(key, value),
        RecordChange::Erase { key } => put_size_bytes(key, &[]),
    }
}

/// The bytes of a batch that goes at `offset`: its length and check, its body, its seal.
fn seal_batch(changes: &[RecordChange], offset: u64) -> Result<Vec<u8>, StoreError> {
    let mut body = body_with_room_for(changes.iter().map(change_size_bytes).sum());
    for change in changes {
        match change {
            RecordChange::Put { key, value } => write_put(&mut body, key, value),
            RecordChange::Erase { key } => {
                body.push(CHANGE_ERASE);
                write_var_bytes(&mut body, key);
            }
        }
    }
    seal_body(&body, offset)
}

/// One record put, as a batch's body holds it: the change's tag, the key, the value.
fn write_put(body: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    body.push(CHANGE_PUT);
    write_var_bytes(body, key);
    write_var_bytes(body, value);
}

/// The check of the length of the batch at `offset`.
fn length_check(offset: u64, length_bytes: [u8; BATCH_LENGTH_BYTES]) -> [u8; LENGTH_CHECK_BYTES] {
    let mut checked = offset.to_le_bytes().to_vec();
    checked.extend_from_slice(&length_bytes);
    let digest = sha256(&checked);
    let mut check = [0; LENGTH_CHECK_BYTES];
    for (check_byte, digest_byte) in check.iter_mut().zip(digest) {
        *check_byte = digest_byte;
    }
    check
}

/// A batch's bytes around `body`: its length and check, the body, its seal.
fn seal_body(body: &[u8], offset: u64) -> Result<Vec<u8>, StoreError> {
    let body_length = u32::try_from(body.len()).map_err(|_| StoreError::BatchTooLarge {
        body_bytes: body.len(),
    })?;
    let length_bytes = body_length.to_le_bytes();
    let framing_bytes = JournalFormat::Current.batch_prefix_bytes() + BATCH_SEAL_BYTES;
    let mut sealed = Vec::with_capacity(body.len().saturating_add(framing_bytes));
    sealed.extend_from_slice(&length_bytes);
    sealed.extend_from_slice(&length_check(offset, length_bytes));
    sealed.extend_from_slice(body);
    sealed.extend_from_slice(&sha256(body));
    Ok(sealed)
}

/// What to do of a journal that is damaged, or that ends before its mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Damage {
    Refused,
    /// What is left is read.
    Accepted,
}

/// Reads a whole journal (`contents`), checking its header against `network_magic`.
fn read_journal(
    contents: &[u8],
    network_magic: NetworkMagic,
    damage: Damage,
) -> Result<ReadJournal, StoreError> {
    refuse_another_format(contents, u64::try_from(contents.len()).unwrap_or(u64::MAX))?;
    let Some((header, _)) = contents.split_at_checked(HEADER_START_BYTES) else {
        return Err(StoreError::NotAWallet("shorter than a header".to_owned()));
    };
    let format = check_header(header, network_magic)?;
    let written_bytes = match format {
        JournalFormat::First | JournalFormat::Second => 0,
        JournalFormat::Current => written_bytes_of(contents)?,
    };
    let mut records = BTreeMap::new();
    let mut offset = format.header_bytes();
    let mut holds_erased_records = false;
    let mut damaged_offsets = Vec::new();
    let mut unproven_keys = BTreeSet::new();
    while offset < contents.len() {
        let read = match sealed_batch_at(contents, offset, format) {
            Some(batch) => {
                forget_what_is_proven(batch.body, &mut unproven_keys);
                apply_body(batch.body, &mut records)
                    .map(|applied| (applied, offset.saturating_add(batch.total_bytes)))
            }
            None if is_torn_end(contents, offset, format) => break,
            None => Err(()),
        };
        if let Ok((applied, next_offset)) = read {
            holds_erased_records |= applied == AppliedBody::WithErasedRecords;
            offset = next_offset;
            continue;
        }
        let damaged_offset = u64::try_from(offset).unwrap_or(u64::MAX);
        if damage == Damage::Refused {
            return Err(StoreError::Corrupt {
                offset: damaged_offset,
            });
        }
        let next_offset = next_batch_after(contents, offset, format);
        let keys = apply_what_reads(contents, offset..next_offset, format, &mut records);
        unproven_keys.extend(keys);
        damaged_offsets.push(damaged_offset);
        offset = next_offset;
    }
    // The length of the file tells nothing: a copy may take its place first, and leave zeros where it stopped.
    let valid_bytes = u64::try_from(offset).unwrap_or(u64::MAX);
    if valid_bytes < written_bytes && damage == Damage::Refused {
        return Err(StoreError::EndMissing {
            written_bytes,
            whole_bytes: valid_bytes,
        });
    }
    Ok(ReadJournal {
        records,
        format,
        valid_bytes,
        written_bytes,
        damaged_offsets,
        unproven_keys,
        holds_erased_records,
    })
}

/// Whether a file of `file_bytes` that starts with `first_bytes` is a wallet of before the descriptors.
#[must_use]
pub fn is_legacy_wallet(first_bytes: &[u8], file_bytes: u64) -> bool {
    let after_the_start = first_bytes.get(LEGACY_MAGIC_OFFSET..).unwrap_or_default();
    let Some(magic) = after_the_start.first_chunk::<4>() else {
        return false;
    };
    let is_a_tree =
        [u32::from_le_bytes(*magic), u32::from_be_bytes(*magic)].contains(&LEGACY_MAGIC);
    is_a_tree && file_bytes >= LEGACY_WALLET_MIN_BYTES
}

/// Refuses the wallet of another program under its own name: its owner has to know that it is whole, and how to bring it here.
fn refuse_another_format(first_bytes: &[u8], file_bytes: u64) -> Result<(), StoreError> {
    if first_bytes.starts_with(FILE_MAGIC) {
        return Ok(());
    }
    if first_bytes.starts_with(DESCRIPTOR_WALLET_MAGIC) {
        return Err(StoreError::DescriptorWalletFile);
    }
    if is_legacy_wallet(first_bytes, file_bytes) {
        return Err(StoreError::LegacyWalletFile);
    }
    Ok(())
}

fn check_header(header: &[u8], network_magic: NetworkMagic) -> Result<JournalFormat, StoreError> {
    let Some((magic, rest)) = header.split_first_chunk::<8>() else {
        return Err(StoreError::NotAWallet("no header".to_owned()));
    };
    if magic != FILE_MAGIC {
        return Err(StoreError::NotAWallet("unknown file magic".to_owned()));
    }
    let Some((version, network)) = rest.split_first_chunk::<4>() else {
        return Err(StoreError::NotAWallet("no format version".to_owned()));
    };
    let format = match u32::from_le_bytes(*version) {
        FIRST_FORMAT_VERSION => JournalFormat::First,
        SECOND_FORMAT_VERSION => JournalFormat::Second,
        FORMAT_VERSION => JournalFormat::Current,
        format_version if (FORMAT_VERSION..=LAST_PLAUSIBLE_VERSION).contains(&format_version) => {
            return Err(StoreError::TooNew {
                format_version,
                last_known: FORMAT_VERSION,
            });
        }
        unknown => {
            return Err(StoreError::NotAWallet(format!(
                "format version {unknown} is none of {FIRST_FORMAT_VERSION} to {FORMAT_VERSION}"
            )));
        }
    };
    if network != network_magic.as_bytes() {
        return Err(StoreError::WrongChain);
    }
    Ok(format)
}

/// A batch's body inside the file, and the bytes the whole batch takes.
struct BatchSlice<'file> {
    body: &'file [u8],
    total_bytes: usize,
}

/// The body length the batch at `offset` gives, `None` when it is missing or fails its check.
fn body_length_at(contents: &[u8], offset: usize, format: JournalFormat) -> Option<usize> {
    let rest = contents.get(offset..)?;
    let (length_bytes, after_length) = rest.split_first_chunk::<BATCH_LENGTH_BYTES>()?;
    if format != JournalFormat::First {
        let check = after_length.first_chunk::<LENGTH_CHECK_BYTES>()?;
        let file_offset = u64::try_from(offset).ok()?;
        if *check != length_check(file_offset, *length_bytes) {
            return None;
        }
    }
    usize::try_from(u32::from_le_bytes(*length_bytes)).ok()
}

/// The batch at `offset`, `None` unless it is whole and its seal is good.
fn sealed_batch_at(
    contents: &[u8],
    offset: usize,
    format: JournalFormat,
) -> Option<BatchSlice<'_>> {
    let body_length = body_length_at(contents, offset, format)?;
    let after_prefix = contents.get(offset.checked_add(format.batch_prefix_bytes())?..)?;
    let (body, after_body) = after_prefix.split_at_checked(body_length)?;
    let seal = after_body.first_chunk::<BATCH_SEAL_BYTES>()?;
    if *seal != sha256(body) {
        return None;
    }
    let total_bytes = format
        .batch_prefix_bytes()
        .checked_add(body_length)?
        .checked_add(BATCH_SEAL_BYTES)?;
    Some(BatchSlice { body, total_bytes })
}

/// Whether what stands at `offset`, which is no sealed batch, is the trace of a crash during the
/// last write.
fn is_torn_end(contents: &[u8], offset: usize, format: JournalFormat) -> bool {
    if format == JournalFormat::First || is_followed_by_a_batch(contents, offset) {
        return false;
    }
    let present_bytes = contents.len().saturating_sub(offset);
    let prefix_bytes = format.batch_prefix_bytes();
    let is_end_missing = match body_length_at(contents, offset, format) {
        Some(body_length) => {
            let framing_bytes = prefix_bytes.saturating_add(BATCH_SEAL_BYTES);
            body_length.saturating_add(framing_bytes) > present_bytes
        }
        None => present_bytes < prefix_bytes,
    };
    is_end_missing || has_unwritten_sector(contents, offset)
}

/// Whether a batch starts after `offset`.
fn is_followed_by_a_batch(contents: &[u8], offset: usize) -> bool {
    later_batch_offset(contents, offset).is_some()
}

/// Where the first batch after `offset` starts: a length and its check are bound to their place in the file.
fn later_batch_offset(contents: &[u8], offset: usize) -> Option<usize> {
    let first_later_offset = offset.saturating_add(1);
    (first_later_offset..contents.len())
        .find(|later| body_length_at(contents, *later, JournalFormat::Current).is_some())
}

/// Where the damaged batch at `offset` ends: its length says it when it passes its check, and the next batch otherwise.
fn next_batch_after(contents: &[u8], offset: usize, format: JournalFormat) -> usize {
    let told_length = match format {
        JournalFormat::First => None,
        JournalFormat::Second | JournalFormat::Current => body_length_at(contents, offset, format),
    };
    let next_offset = match told_length {
        Some(body_length) => Some(
            offset
                .saturating_add(format.batch_prefix_bytes())
                .saturating_add(body_length)
                .saturating_add(BATCH_SEAL_BYTES),
        ),
        None => later_batch_offset(contents, offset),
    };
    next_offset.map_or(contents.len(), |next_offset| {
        next_offset.min(contents.len())
    })
}

/// The keys that `body` puts, up to the first change that does not read.
fn keys_put_by(body: &[u8]) -> BTreeSet<Vec<u8>> {
    let mut put = BTreeMap::new();
    // What does not read is told by whoever applies the body.
    let _read_to_its_end = apply_body(body, &mut put).is_ok();
    wipe_values(&mut put);
    put.into_keys().collect()
}

/// The records that the whole batch of `body` writes again are proven, whatever a damaged one said of them before.
fn forget_what_is_proven(body: &[u8], unproven_keys: &mut BTreeSet<Vec<u8>>) {
    if unproven_keys.is_empty() {
        return;
    }
    for key in keys_put_by(body) {
        unproven_keys.remove(&key);
    }
}

/// Applies the changes of the damaged batch that takes `span`, up to the first one that does not read; the keys of the records that it puts.
fn apply_what_reads(
    contents: &[u8],
    span: Range<usize>,
    format: JournalFormat,
    records: &mut BTreeMap<Vec<u8>, Vec<u8>>,
) -> BTreeSet<Vec<u8>> {
    let body_start = span.start.saturating_add(format.batch_prefix_bytes());
    let body_end = span.end.saturating_sub(BATCH_SEAL_BYTES);
    let body = contents.get(body_start..body_end).unwrap_or_default();
    // What follows a change that does not read has no place of its own any more.
    let _read_to_its_end = apply_body(body, records).is_ok();
    keys_put_by(body)
}

/// Whether a disk sector from `offset` on reads as zeros, as one a crash left unwritten.
fn has_unwritten_sector(contents: &[u8], offset: usize) -> bool {
    let mut sector_start = offset;
    while sector_start < contents.len() {
        let next_sector = (sector_start / DISK_SECTOR_BYTES + 1).saturating_mul(DISK_SECTOR_BYTES);
        let sector_end = next_sector.min(contents.len());
        let sector = contents.get(sector_start..sector_end).unwrap_or_default();
        if sector.iter().all(|byte| *byte == 0) {
            return true;
        }
        sector_start = sector_end;
    }
    false
}

/// What applying a body did, besides setting records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppliedBody {
    /// Nothing else.
    OnlyPuts,
    /// It erased records, whose values an earlier batch still holds.
    WithErasedRecords,
}

/// Applies the changes of a sealed body; `Err` when it does not read to its end.
fn apply_body(body: &[u8], records: &mut BTreeMap<Vec<u8>, Vec<u8>>) -> Result<AppliedBody, ()> {
    let mut reader = ByteReader::new(body);
    let mut applied = AppliedBody::OnlyPuts;
    while reader.unread_byte_count() > 0 {
        let kind = reader.read_u8().map_err(|_| ())?;
        let key = reader
            .read_length_prefixed_bytes()
            .map_err(|_| ())?
            .to_vec();
        match kind {
            CHANGE_PUT => {
                let value = reader
                    .read_length_prefixed_bytes()
                    .map_err(|_| ())?
                    .to_vec();
                records.insert(key, value);
            }
            CHANGE_ERASE => {
                records.remove(&key);
                applied = AppliedBody::WithErasedRecords;
            }
            _ => return Err(()),
        }
    }
    Ok(applied)
}

/// The records of a journal's bytes, for the fuzz target: the same reading as
/// [`LogFileStore::open`].
///
/// # Errors
///
/// [`StoreError`].
pub fn decode_journal(
    contents: &[u8],
    network_magic: NetworkMagic,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, StoreError> {
    read_journal(contents, network_magic, Damage::Refused).map(|journal| journal.records)
}

/// A journal's bytes holding `records` as one batch, for the fuzz target and the tests.
#[must_use]
pub fn encode_journal(
    network_magic: NetworkMagic,
    records: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Vec<u8> {
    match compact_contents(network_magic, records) {
        Ok(contents) => contents.to_vec(),
        // The fuzz target's and the tests' records stay far below the batch's 4 GiB: a body refused
        // leaves the header alone, which their reading then shows.
        Err(_) => header_bytes(network_magic, EMPTY_JOURNAL_BYTES),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;

    fn temporary_directory(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder().join(format!(
            "b2050-wallet-journal-{name}-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn batch_of(pairs: &[(&[u8], &[u8])]) -> RecordBatch {
        let mut batch = RecordBatch::new();
        for (key, value) in pairs {
            batch.put(key.to_vec(), value.to_vec());
        }
        batch
    }

    /// The permission bits of the group and of the others.
    #[cfg(unix)]
    const GROUP_AND_OTHER_BITS: u32 = 0o077;

    #[cfg(unix)]
    fn group_and_other_bits_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & GROUP_AND_OTHER_BITS
    }

    /// A new wallet file is its owner's only, whatever the umask of the process.
    #[cfg(unix)]
    #[test]
    fn breaking_a_new_wallet_file_is_readable_by_its_owner_only() {
        let directory = temporary_directory("private-create");
        let path = directory.join("wallet.dat");

        LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();

        assert_eq!(group_and_other_bits_of(&path), 0);
    }

    /// A backup is its owner's only, and so is a backup made over the leftover of an interrupted
    /// one that was readable by all.
    #[cfg(unix)]
    #[test]
    fn breaking_a_backup_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let directory = temporary_directory("private-backup");
        let path = directory.join("wallet.dat");
        let destination = directory.join("backup.dat");
        let leftover = destination.with_extension("partial");
        std::fs::write(&leftover, b"interrupted").unwrap();
        std::fs::set_permissions(&leftover, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
        store.apply(&batch_of(&[(b"key", b"secret")])).unwrap();

        store.backup(&destination).unwrap();

        assert_eq!(group_and_other_bits_of(&destination), 0);
        let restored = LogFileStore::open(&destination, NetworkMagic::REGTEST).unwrap();
        assert_eq!(
            restored.records().get(b"key".as_slice()),
            Some(&b"secret".to_vec())
        );
    }

    /// `-unsafesqlitesync`: the batches are written and read back as ever, and the disk is waited for no more; without it, at each batch.
    #[test]
    fn neutral_a_wallet_that_waits_for_no_disk_writes_the_same() {
        let directory = temporary_directory("no-disk-wait");
        let mut written = Vec::new();
        for (disk_wait, expected_waits) in [(DiskWait::AtEachWrite, 2), (DiskWait::Never, 0)] {
            let path = directory.join(format!("{disk_wait:?}.dat"));
            let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
            store.set_disk_wait(disk_wait);
            for value in [b"first", b"other"] {
                store.apply(&batch_of(&[(b"key", value)])).unwrap();
            }
            let waits = store.waits_for_the_disk.load(Ordering::Relaxed);
            assert_eq!(waits, expected_waits, "{disk_wait:?}");
            drop(store);
            written.push(std::fs::read(&path).unwrap());
        }

        assert_eq!(written[0], written[1]);
    }

    /// Whoever keeps copies on another disk reaches it by a link. Put in the place of the link, the copy would not be there, and they are told that it is.
    #[cfg(unix)]
    #[test]
    fn breaking_a_backup_through_a_link_goes_where_the_link_leads() {
        let directory = temporary_directory("backup-by-a-link");
        let other_disk = directory.join("other-disk");
        std::fs::create_dir(&other_disk).unwrap();
        let mut store =
            LogFileStore::create(&directory.join("wallet.dat"), NetworkMagic::REGTEST).unwrap();
        store.backup(&other_disk.join("older.dat")).unwrap();
        store.apply(&batch_of(&[(b"key", b"new")])).unwrap();
        let links = ["older.dat", "not-there-yet.dat", ""].map(|name| {
            let link = directory.join(format!("link-to-{name}"));
            std::os::unix::fs::symlink(other_disk.join(name), &link).unwrap();
            link
        });
        let [to_an_older_copy, to_nothing, to_a_folder] = &links;

        store.backup(to_an_older_copy).unwrap();
        store.backup(to_nothing).unwrap();
        store.backup(to_a_folder).unwrap_err();

        assert!(links.iter().all(|link| link.is_symlink()), "{links:?}");
        for name in ["older.dat", "not-there-yet.dat"] {
            let copy = LogFileStore::open(&other_disk.join(name), NetworkMagic::REGTEST).unwrap();
            assert_eq!(
                copy.records().get(b"key".as_slice()),
                Some(&b"new".to_vec()),
                "{name}"
            );
        }
    }

    #[test]
    fn passing_records_survive_closing_and_reopening() {
        let directory = temporary_directory("reopen");
        let path = directory.join("wallet.dat");
        {
            let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
            store
                .apply(&batch_of(&[(b"a", b"1"), (b"b", b"2")]))
                .unwrap();
            let mut erase = RecordBatch::new();
            erase.erase(b"a".to_vec());
            store.apply(&erase).unwrap();
        }
        let reopened = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        assert_eq!(reopened.records().len(), 1);
        assert_eq!(
            reopened.records().get(b"b".as_slice()),
            Some(&b"2".to_vec())
        );
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn breaking_a_damaged_batch_before_the_end_is_refused_and_other_files_are_named() {
        let mut records = BTreeMap::new();
        records.insert(b"k".to_vec(), b"v".to_vec());
        let mut contents = encode_journal(NetworkMagic::REGTEST, &records);
        let second = encode_journal(NetworkMagic::REGTEST, &records);
        contents.extend_from_slice(second.get(HEADER_BYTES..).unwrap());
        let first_batch_offset = u64::try_from(HEADER_BYTES).unwrap();
        // Flip a byte of the first batch's body.
        contents[HEADER_BYTES + BATCH_LENGTH_BYTES + 1] ^= 0xff;
        assert!(matches!(
            decode_journal(&contents, NetworkMagic::REGTEST),
            Err(StoreError::Corrupt { offset }) if offset == first_batch_offset
        ));
        assert!(matches!(
            decode_journal(b"SQLite format 3\0rest", NetworkMagic::REGTEST),
            Err(StoreError::DescriptorWalletFile)
        ));
        let regtest = encode_journal(NetworkMagic::REGTEST, &records);
        assert!(matches!(
            decode_journal(&regtest, NetworkMagic::MAINNET),
            Err(StoreError::WrongChain)
        ));
    }

    #[test]
    fn neutral_a_torn_last_batch_is_cut_off_without_touching_the_rest() {
        let directory = temporary_directory("torn");
        let path = directory.join("wallet.dat");
        {
            let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
            store.apply(&batch_of(&[(b"kept", b"1")])).unwrap();
            store.apply(&batch_of(&[(b"torn", b"2")])).unwrap();
        }
        let full_length = std::fs::metadata(&path).unwrap().len();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(full_length - 5).unwrap();
        drop(file);
        put_the_mark_back(&path, HEADER_BYTES);
        let reopened = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        assert_eq!(reopened.records().len(), 1);
        assert!(reopened.records().contains_key(b"kept".as_slice()));
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The mark of the file at `path` as a crash finds it when it cuts the write of the batch at `offset`: it did not move past it yet.
    fn put_the_mark_back(path: &Path, offset: usize) {
        let mut contents = std::fs::read(path).unwrap();
        let header = header_bytes(NetworkMagic::REGTEST, u64::try_from(offset).unwrap());
        contents[..HEADER_BYTES].copy_from_slice(&header);
        std::fs::write(path, contents).unwrap();
    }

    /// Cut anywhere, between two batches too: what is missing was written, and the file is refused as it is. What is left can be saved.
    #[test]
    fn breaking_a_file_that_lost_its_end_is_refused_wherever_it_stops() {
        let directory = temporary_directory("lost-end");
        let path = directory.join("wallet.dat");
        let offset = write_two_batches(&path, b"2");
        let whole = std::fs::read(&path).unwrap();
        for length in HEADER_BYTES..whole.len() {
            let still_whole = if length >= offset {
                offset
            } else {
                HEADER_BYTES
            };
            check_lost_end(&path, &whole[..length], whole.len(), still_whole);
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A copy that takes its whole place before it is filled, or a disk that lost sectors: the length is right, and the end reads as zeros.
    #[test]
    fn breaking_an_end_that_reads_as_zeros_is_refused_like_a_missing_one() {
        let directory = temporary_directory("end-of-zeros");
        let path = directory.join("wallet.dat");
        let offset = write_two_batches(&path, &[7; 3 * DISK_SECTOR_BYTES]);
        let whole = std::fs::read(&path).unwrap();
        for zeros_from in [offset, offset + DISK_SECTOR_BYTES] {
            let mut damaged = whole.clone();
            damaged[zeros_from..].fill(0);
            check_lost_end(&path, &damaged, whole.len(), offset);
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// `contents`, of which `still_whole` bytes read out of the `written` ones, are refused, shown as they are when that is asked, and left alone.
    fn check_lost_end(path: &Path, contents: &[u8], written: usize, still_whole: usize) {
        std::fs::write(path, contents).unwrap();

        let refused = LogFileStore::open(path, NetworkMagic::REGTEST).unwrap_err();
        let left = LogFileStore::open_what_is_left(path, NetworkMagic::REGTEST).unwrap();

        let StoreError::EndMissing {
            written_bytes,
            whole_bytes,
        } = refused
        else {
            panic!("{still_whole} bytes left: {refused}");
        };
        assert_eq!(usize::try_from(written_bytes).unwrap(), written);
        assert_eq!(usize::try_from(whole_bytes).unwrap(), still_whole);
        assert_eq!(
            left.records().len(),
            usize::from(still_whole > HEADER_BYTES)
        );
        assert_eq!(left.missing_bytes(), written_bytes - whole_bytes);
        drop(left);
        assert_eq!(std::fs::read(path).unwrap(), contents);
    }

    /// One place of the mark damaged, the other answers; both, and the header says nothing that can be trusted.
    #[test]
    fn breaking_a_damaged_mark_never_hides_a_lost_end() {
        let directory = temporary_directory("damaged-mark");
        let path = directory.join("wallet.dat");
        write_two_batches(&path, b"2");
        let whole = std::fs::read(&path).unwrap();
        for position in HEADER_START_BYTES..HEADER_START_BYTES + MARK_BYTES {
            let mut damaged = whole.clone();
            damaged[position] ^= 0x04;
            let one_place = decode_journal(&damaged, NetworkMagic::REGTEST).unwrap();
            damaged[position + MARK_BYTES] ^= 0x04;
            let both = decode_journal(&damaged, NetworkMagic::REGTEST);

            assert_eq!(one_place.len(), 2, "byte {position}");
            let header_offset = u64::try_from(HEADER_START_BYTES).unwrap();
            assert!(
                matches!(both, Err(StoreError::Corrupt { offset }) if offset == header_offset),
                "byte {position}"
            );
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The header follows every write: closed at any moment, and copied, the file says that it is whole.
    #[test]
    fn derived_the_mark_is_at_the_end_of_the_file_after_each_write() {
        let directory = temporary_directory("mark-follows");
        let path = directory.join("wallet.dat");
        let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
        for number in 0..5_u8 {
            store.apply(&batch_of(&[(&[number], b"value")])).unwrap();
            drop(store);
            let contents = std::fs::read(&path).unwrap();
            let written_bytes = written_bytes_of(&contents).unwrap();
            assert_eq!(usize::try_from(written_bytes).unwrap(), contents.len());
            store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// Opened and closed as often as one wants, the file says how far it was written before its last batch, and after it: one place at least tells of
    /// a lost end when the other is damaged.
    #[test]
    fn derived_the_places_of_the_mark_take_turns_from_one_opening_to_the_next() {
        let directory = temporary_directory("marks-in-turn");
        let path = directory.join("wallet.dat");
        drop(LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap());
        let mut length_before = EMPTY_JOURNAL_BYTES;
        for number in 0..5_u8 {
            let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
            store.apply(&batch_of(&[(&[number], b"value")])).unwrap();
            drop(store);

            let contents = std::fs::read(&path).unwrap();
            let length = u64::try_from(contents.len()).unwrap();
            let mut marks = marks_of(&contents);
            marks.sort_unstable();
            assert_eq!(marks, [Some(length_before), Some(length)], "{number}");
            length_before = length;
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// Five openings, a batch in each: the newest mark damaged and the last batch lost, the other one still tells it, but for the batch it was not
    /// written for.
    #[test]
    fn breaking_a_mark_damaged_after_several_openings_still_tells_a_lost_end() {
        let directory = temporary_directory("damaged-after-openings");
        let path = directory.join("wallet.dat");
        let mut ends = Vec::new();
        drop(LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap());
        for number in 0..5_u8 {
            let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
            store.apply(&batch_of(&[(&[number], b"value")])).unwrap();
            ends.push(usize::try_from(store.file_bytes).unwrap());
        }
        let mut damaged = std::fs::read(&path).unwrap();
        let marks = marks_of(&damaged);
        let newest = (0..MARK_PLACES).max_by_key(|place| marks[*place]).unwrap();
        damaged[HEADER_START_BYTES + newest * MARK_BYTES] ^= 0x04;

        for whole_batches in 1..4 {
            let end = ends[whole_batches - 1];
            std::fs::write(&path, &damaged[..end]).unwrap();
            let refused = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap_err();
            let StoreError::EndMissing {
                written_bytes,
                whole_bytes,
            } = refused
            else {
                panic!("{whole_batches} batches left: {refused}");
            };
            assert_eq!(usize::try_from(written_bytes).unwrap(), ends[3]);
            assert_eq!(usize::try_from(whole_bytes).unwrap(), end);
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// What is left of a journal that lost its end is read to be saved elsewhere: it takes no write, and goes on telling that its end is lost.
    #[test]
    fn breaking_what_is_left_of_a_journal_takes_no_write() {
        let directory = temporary_directory("what-is-left-takes-no-write");
        let path = directory.join("wallet.dat");
        let still_whole = write_two_batches(&path, &[7; 3 * DISK_SECTOR_BYTES]);
        let whole = std::fs::read(&path).unwrap();
        let cut = &whole[..still_whole + DISK_SECTOR_BYTES];
        std::fs::write(&path, cut).unwrap();
        let mut left = LogFileStore::open_what_is_left(&path, NetworkMagic::REGTEST).unwrap();

        for value in [b"third".as_slice(), b"fourth"] {
            let refused = left.apply(&batch_of(&[(value, value)])).unwrap_err();
            let StoreError::EndMissing {
                written_bytes,
                whole_bytes,
            } = refused
            else {
                panic!("{refused}");
            };
            assert_eq!(usize::try_from(written_bytes).unwrap(), whole.len());
            assert_eq!(usize::try_from(whole_bytes).unwrap(), still_whole);
        }

        assert_eq!(left.records().len(), 1);
        drop(left);
        check_lost_end(&path, cut, whole.len(), still_whole);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// Asked for what is left of a file that lost nothing, it is the whole wallet, and takes writes.
    #[test]
    fn neutral_a_whole_journal_opened_as_what_is_left_takes_writes() {
        let directory = temporary_directory("what-is-left-is-whole");
        let path = directory.join("wallet.dat");
        write_two_batches(&path, b"2");
        let mut left = LogFileStore::open_what_is_left(&path, NetworkMagic::REGTEST).unwrap();

        left.apply(&batch_of(&[(b"third", b"3")])).unwrap();

        drop(left);
        let reopened = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        assert_eq!(reopened.records().len(), 3);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The whole file put back in the place of the one that lost its end: the wallet opens, and takes writes again.
    #[test]
    fn inverse_a_journal_put_back_whole_takes_writes_again() {
        let directory = temporary_directory("put-back-whole");
        let path = directory.join("wallet.dat");
        let still_whole = write_two_batches(&path, b"2");
        let whole = std::fs::read(&path).unwrap();
        check_lost_end(&path, &whole[..still_whole], whole.len(), still_whole);

        std::fs::write(&path, &whole).unwrap();
        let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        store.apply(&batch_of(&[(b"third", b"3")])).unwrap();

        assert_eq!(store.records().len(), 3);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A journal of two batches at `path`; the offset of the second one.
    fn write_two_batches(path: &Path, second_value: &[u8]) -> usize {
        let mut store = LogFileStore::create(path, NetworkMagic::REGTEST).unwrap();
        store.apply(&batch_of(&[(b"first", b"1")])).unwrap();
        let offset = usize::try_from(store.file_bytes).unwrap();
        store
            .apply(&batch_of(&[(b"second", second_value)]))
            .unwrap();
        offset
    }

    /// The journal's bytes changed by `damage`, then what opening it gives: its keys, or where it
    /// is damaged.
    fn open_after(path: &Path, damage: impl FnOnce(&mut Vec<u8>)) -> Result<Vec<Vec<u8>>, u64> {
        let mut contents = std::fs::read(path).unwrap();
        damage(&mut contents);
        std::fs::write(path, &contents).unwrap();
        let opened = LogFileStore::open(path, NetworkMagic::REGTEST);
        match opened {
            Ok(store) => Ok(store.records().keys().cloned().collect()),
            Err(StoreError::Corrupt { offset }) => {
                assert_eq!(
                    std::fs::read(path).unwrap(),
                    contents,
                    "the file was changed"
                );
                Err(offset)
            }
            Err(other) => panic!("another error: {other}"),
        }
    }

    /// A bit flipped anywhere in the last batch is damage, since the whole of it was written: it is
    /// refused, not cut off without a word.
    #[test]
    fn breaking_any_byte_damaged_in_the_last_batch_is_refused() {
        let directory = temporary_directory("damaged-last");
        let path = directory.join("wallet.dat");
        let offset = write_two_batches(&path, b"2");
        let whole = std::fs::read(&path).unwrap();
        for position in offset..whole.len() {
            std::fs::write(&path, &whole).unwrap();

            let opened = open_after(&path, |contents| contents[position] ^= 0x40);

            assert_eq!(
                opened,
                Err(u64::try_from(offset).unwrap()),
                "byte {position}"
            );
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The disk took a batch whole, then refused to say that it kept it, and refused to give it back: the wallet was told that nothing was written. As
    /// soon as the disk takes a change again, at the next write or when the wallet is closed, the file does not have that batch either.
    #[test]
    fn breaking_a_batch_refused_does_not_come_back_when_the_wallet_is_opened_again() {
        for has_a_later_write in [false, true] {
            let directory = temporary_directory(&format!("refused-{has_a_later_write}"));
            let path = directory.join("wallet.dat");
            write_two_batches(&path, b"2");
            let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
            let refused = batch_of(&[(b"third", b"3")]);
            let sealed = seal_batch(refused.changes(), store.file_bytes).unwrap();
            write_all_at(&store.file, &sealed, store.file_bytes).unwrap();
            store.write_state = WriteState::ClosedUntilReopened;

            if has_a_later_write {
                let later = store.apply(&batch_of(&[(b"fourth", b"4")]));
                assert!(matches!(later, Err(StoreError::ClosedUntilReopened)));
                assert_eq!(std::fs::metadata(&path).unwrap().len(), store.file_bytes);
            }
            drop(store);

            let opened = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
            assert_eq!(opened.records().len(), 2);
            assert!(!opened.records().contains_key(&b"third"[..]));
            std::fs::remove_dir_all(&directory).ok();
        }
    }

    /// When the disk refuses a write and its undoing, no later write is taken: it would follow a
    /// half-written batch. Here the file is open for reading only.
    #[test]
    fn breaking_a_write_that_cannot_be_undone_closes_the_journal() {
        let directory = temporary_directory("closed");
        let path = directory.join("wallet.dat");
        write_two_batches(&path, b"2");
        let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        store.file = File::open(&path).unwrap();

        let refused = store.apply(&batch_of(&[(b"third", b"3")]));
        store.file = OpenOptions::new().write(true).open(&path).unwrap();
        let refused_later = store.apply(&batch_of(&[(b"fourth", b"4")]));

        assert!(matches!(refused, Err(StoreError::FileSystem(_))));
        assert!(matches!(
            refused_later,
            Err(StoreError::ClosedUntilReopened)
        ));
        assert_eq!(store.records().len(), 2);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The disk took the new file and its name, then refused to say that it keeps the name: what is in memory is what the file says, and no later write
    /// is taken.
    #[cfg(unix)]
    #[test]
    fn breaking_a_replaced_file_that_is_not_confirmed_is_what_the_memory_holds() {
        use std::os::unix::fs::PermissionsExt;

        let directory = temporary_directory("not-confirmed");
        let path = directory.join("wallet.dat");
        write_two_batches(&path, b"2");
        let set_rights = |mode: u32| {
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        let mut replacing = batch_of(&[(b"third", b"3")]);
        replacing.remove_erased_values_from_the_file();
        // A folder that can be written in and not opened takes a new name, and cannot be brought to the disk.
        set_rights(0o300);
        let is_above_the_rights = std::fs::read_dir(&directory).is_ok();

        let refused = store.apply(&replacing);
        let refused_later = store.apply(&batch_of(&[(b"fourth", b"4")]));
        set_rights(0o700);
        let in_memory = store.records().clone();
        drop(store);

        let opened = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        assert_eq!(&in_memory, opened.records());
        assert!(in_memory.contains_key(&b"third"[..]));
        if !is_above_the_rights {
            assert!(matches!(refused, Err(StoreError::NotConfirmed(_))));
            assert!(matches!(
                refused_later,
                Err(StoreError::ClosedUntilReopened)
            ));
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The first format has no check on its lengths: a file of it that does not read to its end is
    /// refused, whatever the reason, rather than cut off.
    #[test]
    fn breaking_a_first_format_journal_that_does_not_read_whole_is_refused() {
        let directory = temporary_directory("first-damaged");
        let path = directory.join("wallet.dat");
        let whole = first_format_journal(&[(b"first", b"1"), (b"second", b"2")]);
        std::fs::write(&path, &whole).unwrap();
        let second_offset = HEADER_START_BYTES + (whole.len() - HEADER_START_BYTES - 1) / 2;

        let opened = open_after(&path, |contents| contents.truncate(whole.len() - 5));

        assert_eq!(opened, Err(u64::try_from(second_offset).unwrap()));
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A journal as the first format wrote it, one batch per record.
    fn first_format_journal(records: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut contents = FILE_MAGIC.to_vec();
        contents.extend_from_slice(&FIRST_FORMAT_VERSION.to_le_bytes());
        contents.extend_from_slice(NetworkMagic::REGTEST.as_bytes());
        for (key, value) in records {
            let mut body = Vec::new();
            write_put(&mut body, key, value);
            contents.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
            contents.extend_from_slice(&body);
            contents.extend_from_slice(&sha256(&body));
        }
        contents
    }

    /// A first-format wallet opens with all it held, and is of the current format after.
    #[test]
    fn passing_a_first_format_journal_is_read_then_rewritten() {
        let directory = temporary_directory("first-format");
        let path = directory.join("wallet.dat");
        let contents = first_format_journal(&[(b"first", b"1"), (b"second", b"2")]);
        std::fs::write(&path, contents).unwrap();

        let mut store = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        store.apply(&batch_of(&[(b"third", b"3")])).unwrap();
        let expected = store.records().clone();
        drop(store);

        assert_eq!(expected.len(), 3);
        let rewritten = std::fs::read(&path).unwrap();
        assert_eq!(rewritten[8..12], FORMAT_VERSION.to_le_bytes());
        assert_eq!(
            decode_journal(&rewritten, NetworkMagic::REGTEST).unwrap(),
            expected
        );
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The traces a crash leaves are cut off, and what was written before stays: the end missing,
    /// wherever it stops, or a sector never written.
    #[test]
    fn neutral_every_trace_of_a_crash_is_cut_off() {
        const LONG_VALUE: [u8; 2_000] = [0x33; 2_000];
        // Each opening waits for the disk: they go side by side, each thread on its own file.
        const THREAD_COUNT: usize = 8;
        let directory = temporary_directory("crash-traces");
        let path = directory.join("wallet.dat");
        let offset = write_two_batches(&path, &LONG_VALUE);
        put_the_mark_back(&path, offset);
        let whole = std::fs::read(&path).unwrap();
        let kept = Ok(vec![b"first".to_vec()]);
        std::thread::scope(|scope| {
            for thread_index in 0..THREAD_COUNT {
                let cut_path = directory.join(format!("cut-{thread_index}.dat"));
                let lengths = (offset + 1 + thread_index..whole.len()).step_by(THREAD_COUNT);
                let (whole, kept) = (&whole, &kept);
                scope.spawn(move || {
                    for length in lengths {
                        std::fs::write(&cut_path, whole).unwrap();
                        let opened = open_after(&cut_path, |contents| contents.truncate(length));
                        assert_eq!(&opened, kept, "cut at {length}");
                    }
                });
            }
        });
        for sector in 1..whole.len() / DISK_SECTOR_BYTES {
            std::fs::write(&path, &whole).unwrap();
            let start = sector * DISK_SECTOR_BYTES;
            let opened = open_after(&path, |contents| {
                contents[start..start + DISK_SECTOR_BYTES].fill(0);
            });
            assert_eq!(opened, kept, "sector {sector} unwritten");
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A value erased for good is in the file neither after its batch, nor after an opening for one
    /// erased before.
    #[test]
    fn derived_an_erased_value_leaves_the_file() {
        const SECRET: &[u8] = b"a private key in the clear";
        let directory = temporary_directory("erased");
        let path = directory.join("wallet.dat");
        // Read once closed: on Windows, nobody else reads a file that is locked.
        let closed_with_secret = |store: LogFileStore| {
            drop(store);
            let contents = std::fs::read(&path).unwrap();
            contents
                .windows(SECRET.len())
                .any(|window| window == SECRET)
        };
        let open = || LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
        let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
        for key in [b"now", b"old"] {
            store.apply(&batch_of(&[(key, SECRET)])).unwrap();
        }
        let mut erased_at_once = RecordBatch::new();
        erased_at_once.erase(b"now".to_vec());
        erased_at_once.erase(b"old".to_vec());
        erased_at_once.put(b"kept".to_vec(), b"1".to_vec());
        erased_at_once.remove_erased_values_from_the_file();
        assert!(closed_with_secret(store));

        store = open();
        store.apply(&erased_at_once).unwrap();
        assert!(!closed_with_secret(store), "after the batch");

        store = open();
        store.apply(&batch_of(&[(b"old", SECRET)])).unwrap();
        let mut erased_later = RecordBatch::new();
        erased_later.erase(b"old".to_vec());
        store.apply(&erased_later).unwrap();
        assert!(closed_with_secret(store));

        let reopened = open();
        assert_eq!(reopened.records().len(), 1);
        assert!(!closed_with_secret(reopened), "after an opening");
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The wallet is on another disk, an encrypted one, and a link stands in its place. Encrypted or made smaller, it stays there: put in the place of the link,
    /// the new file would be on the disk that its owner avoids, and the former one would keep the private keys in the clear.
    #[cfg(unix)]
    #[test]
    fn breaking_a_wallet_behind_a_link_is_made_again_where_it_is() {
        const SECRET: &[u8] = b"a private key in the clear";
        let directory = temporary_directory("wallet-by-a-link");
        let other_disk = directory.join("other-disk");
        std::fs::create_dir(&other_disk).unwrap();
        let (file, link) = (other_disk.join("wallet.dat"), directory.join("wallet.dat"));
        let mut store = LogFileStore::create(&file, NetworkMagic::REGTEST).unwrap();
        store.apply(&batch_of(&[(b"key", SECRET)])).unwrap();
        drop(store);
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let mut encrypted = RecordBatch::new();
        encrypted.erase(b"key".to_vec());
        encrypted.put(b"ckey".to_vec(), b"sealed".to_vec());
        encrypted.remove_erased_values_from_the_file();

        let mut opened = LogFileStore::open(&link, NetworkMagic::REGTEST).unwrap();
        opened.apply(&encrypted).unwrap();
        drop(opened);

        assert!(link.is_symlink());
        let contents = std::fs::read(&file).unwrap();
        assert!(!contents.windows(SECRET.len()).any(|part| part == SECRET));
        assert!(contents.windows(6).any(|part| part == b"sealed"));
        let names = std::fs::read_dir(&directory).unwrap().count();
        assert_eq!(names, 2, "the folder of the other disk, and the link");
    }

    #[test]
    fn inverse_a_backup_reopens_with_the_same_records_and_a_second_opener_is_locked_out() {
        let directory = temporary_directory("backup");
        let path = directory.join("wallet.dat");
        let mut store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
        store.apply(&batch_of(&[(b"x", b"9")])).unwrap();
        let copy_path = directory.join("copy.dat");
        store.backup(&copy_path).unwrap();
        assert!(matches!(
            LogFileStore::open(&path, NetworkMagic::REGTEST),
            Err(StoreError::Locked)
        ));
        let copy = LogFileStore::open(&copy_path, NetworkMagic::REGTEST).unwrap();
        assert_eq!(copy.records(), store.records());
        assert!(matches!(
            LogFileStore::create(&path, NetworkMagic::REGTEST),
            Err(StoreError::FileSystem(_))
        ));
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn breaking_a_copy_over_a_wallet_in_use_is_refused_and_leaves_nothing() {
        let directory = temporary_directory("copy-over-a-wallet");
        let own_path = directory.join("wallet.dat");
        let other_path = directory.join("other.dat");
        let store = LogFileStore::create(&own_path, NetworkMagic::REGTEST).unwrap();
        let other = LogFileStore::create(&other_path, NetworkMagic::REGTEST).unwrap();
        for in_use in [&own_path, &other_path] {
            let refusal = store.backup(in_use).unwrap_err();
            assert!(
                matches!(refusal, StoreError::CopyOverAWalletInUse),
                "{refusal}"
            );
        }
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 2);
        drop((store, other));
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn neutral_a_copy_takes_the_place_of_an_older_copy() {
        let directory = temporary_directory("copy-over-a-copy");
        let copy_path = directory.join("copy.dat");
        let mut store =
            LogFileStore::create(&directory.join("wallet.dat"), NetworkMagic::REGTEST).unwrap();
        store.backup(&copy_path).unwrap();
        store.apply(&batch_of(&[(b"later", b"1")])).unwrap();

        store.backup(&copy_path).unwrap();

        let copy = LogFileStore::open(&copy_path, NetworkMagic::REGTEST).unwrap();
        assert_eq!(copy.records(), store.records());
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn breaking_a_copy_asked_for_in_a_folder_leaves_nothing_beside_it() {
        let directory = temporary_directory("copy-onto-a-folder");
        let folder = directory.join("folder");
        std::fs::create_dir(&folder).unwrap();
        let store =
            LogFileStore::create(&directory.join("wallet.dat"), NetworkMagic::REGTEST).unwrap();

        let refusal = store.backup(&folder).unwrap_err();

        assert!(matches!(refusal, StoreError::FileSystem(_)), "{refusal}");
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 2);
        drop(store);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// Another thread starts a program: until its `exec`, the child has a copy of our handle, and with it the lock.
    #[test]
    fn inverse_a_closed_wallet_opens_while_a_starting_program_has_a_copy_of_its_lock() {
        let directory = temporary_directory("starting-program");
        let path = directory.join("wallet.dat");
        let store = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
        let copy_of_a_starting_program = store.file.try_clone().unwrap();
        drop(store);

        let opened = LogFileStore::open(&path, NetworkMagic::REGTEST);

        assert!(opened.is_ok(), "{:?}", opened.err());
        drop(copy_of_a_starting_program);
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn derived_encoding_then_decoding_gives_the_records_back() {
        let mut records = BTreeMap::new();
        records.insert(vec![1, 2, 3], vec![4; 300]);
        records.insert(vec![], vec![]);
        let contents = encode_journal(NetworkMagic::MAINNET, &records);
        assert_eq!(
            decode_journal(&contents, NetworkMagic::MAINNET).unwrap(),
            records
        );
    }
}
