//! The coins as they were after an earlier block, without touching those of the node: what the blocks
//! since then changed, put beside a walk of the coins of today.
//!
//! The changes are kept sorted in memory, and written beside the file being made each time they are
//! too many: any depth takes the same memory.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;

use bitcoin2050_snapshot::compare_in_database_order;
use bitcoin2050_utxo_store::{BlockChanges, Coin, OutPoint, SpentCoins, held_files};

/// The changes kept in memory before they are written: some 256 MiB with their scripts.
pub const MOST_CHANGES_IN_MEMORY: usize = 1_000_000;
/// What a change says of its output: it was not there, or it held a coin.
const ABSENT: u8 = 0;
const PRESENT: u8 = 1;

/// An output, in the order of the walks and of the snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place(OutPoint);

impl Ord for Place {
    fn cmp(&self, other: &Place) -> Ordering {
        compare_in_database_order(&self.0, &other.0)
    }
}

impl PartialOrd for Place {
    fn partial_cmp(&self, other: &Place) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// An output, and the coin it held at the block gone back to; `None` when it was not there.
type Change = (Place, Option<Coin>);

/// What an output held at the block gone back to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldThen {
    /// What it holds today.
    AsToday,
    /// Nothing: it did not exist yet.
    Nothing,
    Coin(Coin),
}

/// What the blocks undone so far changed.
#[derive(Debug)]
pub struct RolledBackCoins {
    in_memory: BTreeMap<Place, Option<Coin>>,
    most_in_memory: usize,
    /// The files of the changes written, the oldest first: each knows better than those before it.
    runs: Vec<PathBuf>,
    /// The start of their names.
    run_prefix: PathBuf,
}

impl RolledBackCoins {
    /// No block undone yet. What does not fit in memory goes to files whose names start with
    /// `run_prefix`, removed at the end.
    #[must_use]
    pub fn new(run_prefix: PathBuf, most_in_memory: usize) -> RolledBackCoins {
        RolledBackCoins {
            in_memory: BTreeMap::new(),
            most_in_memory,
            runs: Vec::new(),
            run_prefix,
        }
    }

    /// Undoes the block of `changes`, which spent `spent`. The blocks are given from the last one down.
    ///
    /// # Errors
    ///
    /// A file cannot be written.
    pub fn undo_block(&mut self, changes: &BlockChanges, spent: &SpentCoins) -> io::Result<()> {
        let mut spent_coins = spent.spent.iter().rev();
        // From the last transaction: an output made and spent in the block was there neither before it
        // nor after it.
        for transaction in changes.transactions.iter().rev() {
            for creation in &transaction.created {
                self.in_memory.insert(Place(creation.outpoint), None);
            }
            for (outpoint, coin) in spent_coins.by_ref().take(transaction.spent.len()) {
                self.in_memory.insert(Place(*outpoint), Some(coin.clone()));
            }
        }
        for (outpoint, coin) in &spent.replaced {
            self.in_memory.insert(Place(*outpoint), Some(coin.clone()));
        }
        if self.in_memory.len() >= self.most_in_memory {
            self.write_run()?;
        }
        Ok(())
    }

    fn write_run(&mut self) -> io::Result<()> {
        let mut name = self.run_prefix.as_os_str().to_owned();
        name.push(format!(".{}", self.runs.len()));
        let path = PathBuf::from(name);
        let mut run = BufWriter::new(held_files::create(&path)?);
        self.runs.push(path);
        for (Place(outpoint), coin) in std::mem::take(&mut self.in_memory) {
            write_change(&mut run, &outpoint, coin.as_ref())?;
        }
        run.flush()
    }

    /// Every change in order, one for each output.
    ///
    /// # Errors
    ///
    /// A file cannot be read.
    pub fn sorted(&self) -> io::Result<SortedChanges<'_>> {
        let mut sources: Vec<Source<'_>> = Vec::with_capacity(self.runs.len() + 1);
        for run in &self.runs {
            sources.push(Source::Written(BufReader::new(held_files::open(run)?)));
        }
        sources.push(Source::InMemory(self.in_memory.iter()));
        let mut waiting = Vec::with_capacity(sources.len());
        for source in sources {
            waiting.push(Waiting::first_of(source)?);
        }
        Ok(SortedChanges { waiting })
    }
}

impl Drop for RolledBackCoins {
    fn drop(&mut self) {
        for run in &self.runs {
            if let Err(error) = held_files::remove_file(run) {
                crate::log_warning!(
                    "{} is of no use any more, and stays: {error}",
                    run.display()
                );
            }
        }
    }
}

enum Source<'changes> {
    Written(BufReader<File>),
    InMemory(std::collections::btree_map::Iter<'changes, Place, Option<Coin>>),
}

impl Source<'_> {
    fn next(&mut self) -> io::Result<Option<Change>> {
        match self {
            Source::Written(run) => read_change(run),
            Source::InMemory(changes) => {
                Ok(changes.next().map(|(place, coin)| (*place, coin.clone())))
            }
        }
    }
}

/// A source, and its next change.
struct Waiting<'changes> {
    source: Source<'changes>,
    next: Option<Change>,
}

impl<'changes> Waiting<'changes> {
    fn first_of(mut source: Source<'changes>) -> io::Result<Waiting<'changes>> {
        let next = source.next()?;
        Ok(Waiting { source, next })
    }

    fn take(&mut self) -> io::Result<Option<Change>> {
        let following = self.source.next()?;
        Ok(std::mem::replace(&mut self.next, following))
    }
}

/// The changes of all the sources, the last word on each output.
pub struct SortedChanges<'changes> {
    /// In the order of the sources: the last knows best.
    waiting: Vec<Waiting<'changes>>,
}

impl SortedChanges<'_> {
    /// The next output changed.
    fn first_place(&self) -> Option<Place> {
        let next = self.waiting.iter().filter_map(|one| one.next.as_ref());
        next.map(|(place, _)| *place).min()
    }

    /// Takes the change of `place` out of every source, and gives the last word on it.
    fn take(&mut self, place: Place) -> io::Result<Option<Coin>> {
        let mut coin = None;
        for one in &mut self.waiting {
            if one.next.as_ref().is_some_and(|(next, _)| *next == place)
                && let Some((_, known)) = one.take()?
            {
                coin = known;
            }
        }
        Ok(coin)
    }

    /// Gives `visit` the coins that were there before `outpoint` and are not among those of today,
    /// then says what `outpoint` held.
    ///
    /// # Errors
    ///
    /// A file cannot be read, or `visit` refuses a coin.
    pub fn up_to(
        &mut self,
        outpoint: &OutPoint,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> io::Result<()>,
    ) -> io::Result<HeldThen> {
        let wanted = Place(*outpoint);
        while let Some(place) = self.first_place() {
            match place.cmp(&wanted) {
                Ordering::Less => self.give(place, visit)?,
                Ordering::Equal => {
                    let coin = self.take(place)?;
                    return Ok(coin.map_or(HeldThen::Nothing, HeldThen::Coin));
                }
                Ordering::Greater => break,
            }
        }
        Ok(HeldThen::AsToday)
    }

    /// Gives `visit` the coins left, once the walk of today's is over.
    ///
    /// # Errors
    ///
    /// Those of [`SortedChanges::up_to`].
    pub fn rest(
        &mut self,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> io::Result<()>,
    ) -> io::Result<()> {
        while let Some(place) = self.first_place() {
            self.give(place, visit)?;
        }
        Ok(())
    }

    fn give(
        &mut self,
        place: Place,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> io::Result<()>,
    ) -> io::Result<()> {
        match self.take(place)? {
            Some(coin) => visit(&place.0, &coin),
            None => Ok(()),
        }
    }
}

fn write_change(run: &mut impl Write, outpoint: &OutPoint, coin: Option<&Coin>) -> io::Result<()> {
    run.write_all(&outpoint.txid)?;
    run.write_all(&outpoint.output_index.to_le_bytes())?;
    let Some(coin) = coin else {
        return run.write_all(&[ABSENT]);
    };
    run.write_all(&[PRESENT, u8::from(coin.is_coinbase)])?;
    run.write_all(&coin.height.to_le_bytes())?;
    run.write_all(&coin.amount_sats.to_le_bytes())?;
    let script_bytes = u32::try_from(coin.script_pubkey.len()).map_err(io::Error::other)?;
    run.write_all(&script_bytes.to_le_bytes())?;
    run.write_all(&coin.script_pubkey)
}

/// The next change of `run`, `None` at its end.
fn read_change(run: &mut BufReader<File>) -> io::Result<Option<Change>> {
    let mut txid = [0; 32];
    let is_at_the_end = run.fill_buf()?.is_empty();
    if is_at_the_end {
        return Ok(None);
    }
    run.read_exact(&mut txid)?;
    let output_index = u32::from_le_bytes(read_array(run)?);
    let place = Place(OutPoint { txid, output_index });
    let [presence] = read_array(run)?;
    if presence == ABSENT {
        return Ok(Some((place, None)));
    }
    let [is_coinbase] = read_array(run)?;
    let height = u32::from_le_bytes(read_array(run)?);
    let amount_sats = u64::from_le_bytes(read_array(run)?);
    let script_bytes = u32::from_le_bytes(read_array(run)?);
    let mut script = Vec::new();
    run.take(u64::from(script_bytes)).read_to_end(&mut script)?;
    let coin = Coin {
        height,
        is_coinbase: is_coinbase == PRESENT,
        amount_sats,
        script_pubkey: script.into(),
    };
    Ok(Some((place, Some(coin))))
}

fn read_array<const SIZE: usize>(run: &mut impl Read) -> io::Result<[u8; SIZE]> {
    let mut bytes = [0; SIZE];
    run.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests;
