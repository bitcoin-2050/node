//! Which payments given to this node no peer has asked for yet, in a file of their own that is written each time that changes. The file of the
//! mempool says it too, and is only written when the node stops: after a cut the wallet gives its payments back, and nobody would know which of
//! them the other nodes never heard of. They would wait for a day before they are told again.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};

use bitcoin2050_primitives::Txid;
use bitcoin2050_utxo_store::held_files;

use super::MempoolRuntime;
use crate::mempool::Mempool;

/// Beside the file of the mempool: one identifier on each line.
const FILE_NAME: &str = "unheard.txt";
/// The extension of the file while it is written.
const PARTIAL_EXTENSION: &str = "new";
/// The digits of an identifier, and the end of its line.
const LINE_BYTES: usize = 64 + 1;
/// The one under way as the node stops, and one for what changed meanwhile.
const WRITES_AT_THE_END: usize = 2;
/// The most that are read: more payments than wait for a block at once.
const MOST_PAYMENTS: usize = 1_000_000;

/// What the file is to say, and what it says.
#[derive(Debug, Default)]
pub(super) struct UnheardFile {
    /// Where it is; none while nothing is kept from one run to the next.
    path: Option<PathBuf>,
    /// Those of the last run that the mempool does not have again yet: their wallet may be opened later.
    awaited: BTreeSet<Txid>,
    /// What the file says.
    written: BTreeSet<Txid>,
    writer: Option<JoinHandle<()>>,
}

/// Whether the last run left such a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LastRunMarks {
    /// It is newer than what the file of the mempool says of the same payments, which is left aside.
    InTheirOwnFile,
    /// There is none: another node, or an older one, wrote the file of the mempool.
    InTheMempoolFile,
}

impl UnheardFile {
    /// Takes what the last run left beside the file of the mempool, `mempool_file`, and keeps it up to date from now on.
    pub(super) fn open_beside(&mut self, mempool_file: &Path) -> LastRunMarks {
        let path = mempool_file.with_file_name(FILE_NAME);
        let read = read_payments(&path);
        self.path = Some(path);
        match read {
            Ok(payments) => {
                self.written.clone_from(&payments);
                self.awaited = payments;
                LastRunMarks::InTheirOwnFile
            }
            Err(error) => {
                if error.kind() != io::ErrorKind::NotFound {
                    crate::log_warning!("mempool: {FILE_NAME} not read: {error}");
                }
                LastRunMarks::InTheMempoolFile
            }
        }
    }

    /// Marks in `held` the payments of the last run that came back since: nobody had asked for them.
    fn mark_those_back(&mut self, held: &mut Mempool) {
        self.awaited.retain(|txid| {
            let is_back = held.contains_txid(txid);
            if is_back {
                held.add_unbroadcast(*txid);
            }
            !is_back
        });
    }

    /// Those of `held` that nobody asked for, and those that may still come back.
    fn to_write(&self, held: &Mempool) -> BTreeSet<Txid> {
        let mut payments = self.awaited.clone();
        payments.extend(held.unbroadcast_txids());
        payments
    }

    fn end_the_writing(&mut self) {
        if let Some(writer) = self.writer.take() {
            // A thread that panicked has nothing left to write.
            writer.join().ok();
        }
    }

    fn is_writing(&self) -> bool {
        self.writer
            .as_ref()
            .is_some_and(|writer| !writer.is_finished())
    }
}

/// The writing under way ends with the node: the last one may be the one that counts.
impl Drop for UnheardFile {
    fn drop(&mut self) {
        self.end_the_writing();
    }
}

impl MempoolRuntime {
    /// Marks the payments of the last run that came back in this turn, and that no peer had asked for.
    pub(super) fn mark_unheard_payments(&mut self, held: &mut Mempool) {
        self.unheard_file.mark_those_back(held);
    }

    /// Those that a block has are of no concern any more.
    pub(super) fn forget_unheard_payments(&mut self, confirmed: &[Txid]) {
        if self.unheard_file.awaited.is_empty() {
            return;
        }
        for txid in confirmed {
            self.unheard_file.awaited.remove(txid);
        }
    }

    /// The same as the node stops, waited for: the next run believes this file rather than that of the mempool.
    pub fn write_unheard_file_at_shutdown(&mut self) {
        let held = self.shared.clone();
        for _ in 0..WRITES_AT_THE_END {
            self.keep_unheard_file(&held.read());
            self.unheard_file.end_the_writing();
        }
    }

    /// Writes which payments of `held` nobody has asked for, if that changed: on a thread of its own, the loop has blocks to take.
    pub(super) fn keep_unheard_file(&mut self, held: &Mempool) {
        let kept = &mut self.unheard_file;
        let Some(path) = kept.path.clone() else {
            return;
        };
        if kept.is_writing() {
            return;
        }
        let payments = kept.to_write(held);
        if payments == kept.written {
            return;
        }
        kept.written.clone_from(&payments);
        let write = move || {
            if let Err(error) = write_payments(&path, &payments) {
                crate::log_warning!("mempool: {FILE_NAME} not written: {error}");
            }
        };
        let started = thread::Builder::new().name("unheard-file".to_owned());
        match started.spawn(write) {
            Ok(writer) => kept.writer = Some(writer),
            Err(error) => crate::log_warning!("mempool: {FILE_NAME} is not written: {error}"),
        }
    }
}

fn read_payments(path: &Path) -> io::Result<BTreeSet<Txid>> {
    let most_bytes = u64::try_from(MOST_PAYMENTS * LINE_BYTES).unwrap_or(u64::MAX);
    let mut text = String::new();
    let file = held_files::open(path)?;
    let read_count = file
        .take(most_bytes.saturating_add(1))
        .read_to_string(&mut text)?;
    if u64::try_from(read_count).unwrap_or(u64::MAX) > most_bytes {
        return Err(io::Error::other("more payments than wait for a block"));
    }
    let payments = text.lines().map(str::parse);
    payments
        .collect::<Result<_, _>>()
        .map_err(|_not_one| io::Error::other("a line that is no identifier"))
}

/// Through a file beside it: a cut leaves the one of before, or this one.
fn write_payments(path: &Path, payments: &BTreeSet<Txid>) -> io::Result<()> {
    let mut text = String::with_capacity(payments.len().saturating_mul(LINE_BYTES));
    for txid in payments {
        text.push_str(&txid.to_string());
        text.push('\n');
    }
    let partial = path.with_extension(PARTIAL_EXTENSION);
    let mut file = held_files::create(&partial)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    held_files::rename(&partial, path)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::*;
    use crate::test_folders::own_folder;

    fn payment(number: u8) -> Txid {
        Txid::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn opened_in(folder: &Path) -> (UnheardFile, LastRunMarks) {
        let mut file = UnheardFile::default();
        let marks = file.open_beside(&folder.join("mempool.dat"));
        (file, marks)
    }

    #[test]
    fn inverse_what_is_written_is_what_the_next_run_awaits() {
        let folder = own_folder();
        let payments = BTreeSet::from([payment(1), payment(2)]);
        write_payments(&folder.join(FILE_NAME), &payments).unwrap();

        let (file, marks) = opened_in(&folder);

        assert_eq!(marks, LastRunMarks::InTheirOwnFile);
        assert_eq!(file.awaited, payments);
    }

    /// Damaged, it tells nothing of any payment, and what the file of the mempool says is taken.
    #[test]
    fn breaking_a_file_that_does_not_read_marks_nothing() {
        let folder = own_folder();
        for damaged in ["no identifier\n", "00ff\n", "\u{0}\u{0}"] {
            std::fs::write(folder.join(FILE_NAME), damaged).unwrap();
            let (file, marks) = opened_in(&folder);
            assert_eq!(marks, LastRunMarks::InTheMempoolFile, "{damaged:?}");
            assert_eq!(file.awaited, BTreeSet::new());
        }
    }

    #[test]
    fn neutral_without_a_file_nothing_is_awaited() {
        let (file, marks) = opened_in(&own_folder());
        assert_eq!(marks, LastRunMarks::InTheMempoolFile);
        assert_eq!(file.awaited, BTreeSet::new());
    }
}
