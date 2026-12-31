//! A snapshot loaded while the node runs (`loadtxoutset`), on the disk. Its coins are made in a folder of their own, beside those of the node, which go on
//! meanwhile. Once they are whole, the two change places: the coins and the blocks of before become those of the background chainstate, which validates the
//! history from where it was, and those of the snapshot take their place.
//!
//! The change is made of steps, each a change of name, and the name of a file says how many are done. Wherever it is cut, the next start does the others.
//! When the disk refuses one, those that were done are undone, and the file says that too: cut on the way back, the next start goes on that way.
//! Nothing is written from the first step on: a disk that is full refuses to write, and takes a change of name.

use std::io;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::BlockHash;

use super::{
    ChainstatesError, background_directory, background_persistence, data_directory, is_there,
    read_snapshot_marker, remove_directory_if_any, remove_file_if_any, rename_unless_done,
    snapshot_marker_file, sync_if_there, write_snapshot_marker,
};
use crate::archive::small_files::write_replacing;
use crate::sync::Persistence;

/// The folder of a snapshot that is being loaded.
const LOADING_DIRECTORY_NAME: &str = "snapshot-loading";
/// The start of the name of the file that says how far the change is.
const PROGRESS_FILE_PREFIX: &str = "snapshot-exchange";
/// What that file holds, for whoever opens it: its name alone counts.
const PROGRESS_FILE_CONTENT: &str = "The coins of a snapshot and those of this node are changing places. The name of this file says how far they are: leave it there, the node finishes when it starts.\n";
/// The steps of a change.
const STEP_COUNT: usize = 8;

/// Where a snapshot is loaded while the chainstate of `persistence` goes on: on the same disks, for the change of places to be a change of names.
#[must_use]
pub fn loading_persistence(persistence: &Persistence) -> Persistence {
    let state_file_name = persistence.state_file.file_name().unwrap_or_default();
    Persistence {
        state_file: loading_directory(persistence).join(state_file_name),
        blocks_root: persistence
            .blocks_root
            .as_ref()
            .map(|root| root.join(LOADING_DIRECTORY_NAME)),
        ..persistence.clone()
    }
}

fn loading_directory(persistence: &Persistence) -> PathBuf {
    data_directory(persistence).join(LOADING_DIRECTORY_NAME)
}

/// Which way a change goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// To the coins of the snapshot.
    Onward,
    /// Back to those of the node: a step was refused.
    Back,
}

impl Direction {
    const ALL: [Direction; 2] = [Direction::Onward, Direction::Back];

    const fn name(self) -> &'static str {
        match self {
            Direction::Onward => "onward",
            Direction::Back => "back",
        }
    }
}

/// How far a change is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Progress {
    direction: Direction,
    /// How many of the steps are done, from the first. The disk may be one step further than what is told: each is told once it is made or undone.
    steps_done: usize,
}

impl Progress {
    const START: Progress = Progress::onward(0);

    const fn onward(steps_done: usize) -> Progress {
        Progress {
            direction: Direction::Onward,
            steps_done,
        }
    }

    const fn back(steps_done: usize) -> Progress {
        Progress {
            direction: Direction::Back,
            steps_done,
        }
    }

    fn file_in(self, persistence: &Persistence) -> PathBuf {
        let direction = self.direction.name();
        let name = format!("{PROGRESS_FILE_PREFIX}-{direction}-{}", self.steps_done);
        data_directory(persistence).join(name)
    }

    /// What the disk tells of a change that is not over; `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`ChainstatesError::MarkerUnreadable`]: the disk does not say. Taken for none, the coins half way would be removed with what a loading left.
    fn read(persistence: &Persistence) -> Result<Option<Progress>, ChainstatesError> {
        for progress in Progress::every() {
            if is_there(&progress.file_in(persistence))? {
                return Ok(Some(progress));
            }
        }
        Ok(None)
    }

    fn every() -> impl Iterator<Item = Progress> {
        Direction::ALL.into_iter().flat_map(|direction| {
            (0..=STEP_COUNT).map(move |steps_done| Progress {
                direction,
                steps_done,
            })
        })
    }
}

/// What a change asks of the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gesture<'paths> {
    /// Gives a file or a folder another name. One that is not there has it already.
    Rename {
        from: &'paths Path,
        destination: &'paths Path,
    },
    RemoveFile(&'paths Path),
    RemoveDirectory(&'paths Path),
}

/// Makes `gesture`: it is on the disk once this returns.
fn make(gesture: Gesture<'_>) -> Result<(), ChainstatesError> {
    match gesture {
        Gesture::Rename { from, destination } => rename_for_good(from, destination),
        Gesture::RemoveFile(path) => {
            remove_file_if_any(path)?;
            sync_parent_of(path)
        }
        Gesture::RemoveDirectory(directory) => remove_directory_if_any(directory),
    }
}

fn rename_for_good(from: &Path, destination: &Path) -> Result<(), ChainstatesError> {
    rename_unless_done(from, destination).map_err(|error| ChainstatesError::CleanupFailed {
        from: from.to_path_buf(),
        destination: Some(destination.to_path_buf()),
        kind: error.kind(),
    })?;
    sync_parent_of(from)?;
    sync_parent_of(destination)
}

fn sync_parent_of(path: &Path) -> Result<(), ChainstatesError> {
    path.parent().map_or(Ok(()), sync_if_there)
}

/// A file or a folder that takes another name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Move {
    from: PathBuf,
    destination: PathBuf,
}

impl Move {
    fn way_on(&self) -> Gesture<'_> {
        Gesture::Rename {
            from: &self.from,
            destination: &self.destination,
        }
    }

    fn way_back(&self) -> Gesture<'_> {
        Gesture::Rename {
            from: &self.destination,
            destination: &self.from,
        }
    }
}

/// The steps, in their order: what the node had goes to the background, then what was loaded takes its place. Whichever way it goes, a step finds nothing
/// under the name that it gives: the one before took it away.
fn moves_of(persistence: &Persistence) -> [Move; STEP_COUNT] {
    let background = background_persistence(persistence);
    let loaded = loading_persistence(persistence);
    let kept_in_memory = Move {
        from: persistence.state_file.clone(),
        destination: background.state_file.clone(),
    };
    let [chain_name_back, blocks_back, coins_back] = moves_between(persistence, &background);
    let [chain_name_in, blocks_in, coins_in] = moves_between(&loaded, persistence);
    let snapshot_named = Move {
        from: snapshot_marker_file(&loaded),
        destination: snapshot_marker_file(persistence),
    };
    [
        kept_in_memory,
        chain_name_back,
        blocks_back,
        coins_back,
        chain_name_in,
        blocks_in,
        coins_in,
        snapshot_named,
    ]
}

fn moves_between(left: &Persistence, taken: &Persistence) -> [Move; 3] {
    let paths = |persistence: &Persistence| {
        [
            persistence.chain_marker_file(),
            persistence.storage_directory(),
            persistence.chainstate_directory(),
        ]
    };
    let [chain_name, blocks, coins] = paths(left);
    let [chain_name_there, blocks_there, coins_there] = paths(taken);
    let moved = |from, destination| Move { from, destination };
    [
        moved(chain_name, chain_name_there),
        moved(blocks, blocks_there),
        moved(coins, coins_there),
    ]
}

/// Why the snapshot did not take the place of the coins of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotExchanged {
    /// Each file is where it was: the node goes on with its coins.
    AsBefore(ChainstatesError),
    /// The disk refused a step, then the way back. The files are between the two: nobody opens them before a start has finished the change.
    HalfWay(ChainstatesError),
}

/// Where the files are once a change is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExchangeEnd {
    SnapshotInPlace,
    AsBefore,
}

/// A change of places, whose gestures `disk` makes.
struct Exchange<'node> {
    persistence: &'node Persistence,
    moves: [Move; STEP_COUNT],
    disk: &'node dyn Fn(Gesture<'_>) -> Result<(), ChainstatesError>,
}

impl<'node> Exchange<'node> {
    fn between(persistence: &'node Persistence) -> Exchange<'node> {
        Exchange {
            persistence,
            moves: moves_of(persistence),
            disk: &make,
        }
    }

    /// Everything that has to be written, before the first step.
    fn prepare(&self, base_block_hash: &BlockHash) -> Result<(), ChainstatesError> {
        if let Some(over) = Progress::read(self.persistence)? {
            (self.disk)(Gesture::RemoveFile(&over.file_in(self.persistence)))?;
        }
        // The node has one chainstate: what is there is the rest of a removal.
        self.remove(&background_directories(self.persistence))?;
        for directory in background_directories(self.persistence) {
            make_directory(&directory)?;
        }
        write_snapshot_marker(&loading_persistence(self.persistence), base_block_hash)?;
        let path = Progress::START.file_in(self.persistence);
        write_replacing(&path, PROGRESS_FILE_CONTENT.as_bytes()).map_err(|error| {
            ChainstatesError::MarkerUnwritten {
                path,
                kind: error.kind(),
            }
        })
    }

    /// Does the steps after the first `steps_done`; when the disk refuses one, undoes them all.
    fn go_on_or_back(&self, steps_done: usize) -> Result<(), NotExchanged> {
        let Err(refusal) = self.go_on(steps_done) else {
            return Ok(());
        };
        crate::log_warning!(
            "[snapshot] {refusal} The coins of the node are put back in their place."
        );
        let begun = self.turn_back().map_err(NotExchanged::HalfWay)?;
        self.go_back(begun).map_err(NotExchanged::HalfWay)?;
        Err(NotExchanged::AsBefore(refusal))
    }

    fn go_on(&self, steps_done: usize) -> Result<(), ChainstatesError> {
        for (position, step) in self.moves.iter().enumerate().skip(steps_done) {
            // In this order: a stop between the two has the next start make a step that is made, which changes nothing. The other way round, it would
            // leave one out.
            (self.disk)(step.way_on())?;
            self.tell(Progress::onward(position.saturating_add(1)))?;
        }
        Ok(())
    }

    /// Tells that the change goes back from now on, and how many steps there are to undo.
    fn turn_back(&self) -> Result<usize, ChainstatesError> {
        let told = Progress::read(self.persistence)?.unwrap_or(Progress::START);
        // The one that was refused may be made, or half made.
        let begun = told.steps_done.saturating_add(1).min(STEP_COUNT);
        self.tell(Progress::back(begun))?;
        Ok(begun)
    }

    /// Undoes the first `steps_done` steps, the last of them first.
    fn go_back(&self, steps_done: usize) -> Result<(), ChainstatesError> {
        let done = self.moves.iter().enumerate().take(steps_done);
        for (position, step) in done.rev() {
            (self.disk)(step.way_back())?;
            self.tell(Progress::back(position))?;
        }
        Ok(())
    }

    /// Notes how far the change is, in the file that tells it. It is looked for: a refusal may have come after it had its new name.
    fn tell(&self, progress: Progress) -> Result<(), ChainstatesError> {
        let next = progress.file_in(self.persistence);
        let Some(told) = Progress::read(self.persistence)? else {
            return Err(ChainstatesError::MarkerUnreadable {
                path: next,
                kind: io::ErrorKind::NotFound,
            });
        };
        (self.disk)(Gesture::Rename {
            from: &told.file_in(self.persistence),
            destination: &next,
        })
    }

    /// Once every file has its last name: removes what is left of the change. What the disk keeps of it takes room and harms nothing: the next start
    /// tries again.
    fn clean(&self, end: ExchangeEnd) {
        if let Err(left) = self.remove_what_is_left(end) {
            crate::log_warning!("{left}");
        }
    }

    fn remove_what_is_left(&self, end: ExchangeEnd) -> Result<(), ChainstatesError> {
        if end == ExchangeEnd::AsBefore {
            self.remove(&background_directories(self.persistence))?;
        }
        if let Some(told) = Progress::read(self.persistence)? {
            (self.disk)(Gesture::RemoveFile(&told.file_in(self.persistence)))?;
        }
        self.remove(&loading_directories(self.persistence))
    }

    fn remove(&self, directories: &[PathBuf]) -> Result<(), ChainstatesError> {
        for directory in directories {
            (self.disk)(Gesture::RemoveDirectory(directory))?;
        }
        Ok(())
    }

    /// The whole change, from its beginning.
    fn run(&self, base_block_hash: &BlockHash) -> Result<(), NotExchanged> {
        let exchanged = self
            .prepare(base_block_hash)
            .map_err(NotExchanged::AsBefore)
            .and_then(|()| self.go_on_or_back(Progress::START.steps_done));
        match &exchanged {
            Ok(()) => self.clean(ExchangeEnd::SnapshotInPlace),
            Err(NotExchanged::AsBefore(_)) => self.clean(ExchangeEnd::AsBefore),
            Err(NotExchanged::HalfWay(_)) => {}
        }
        exchanged
    }

    /// What is left to do of a change that a stop cut.
    fn finish(&self) -> Result<Option<BlockHash>, ChainstatesError> {
        let Some(told) = Progress::read(self.persistence)? else {
            // A loading may have been cut.
            if let Err(left) = self.remove(&loading_directories(self.persistence)) {
                crate::log_warning!("{left}");
            }
            return Ok(None);
        };
        let end = self.go_to_the_end(told)?;
        self.clean(end);
        match end {
            ExchangeEnd::SnapshotInPlace => read_snapshot_marker(self.persistence),
            ExchangeEnd::AsBefore => Ok(None),
        }
    }

    fn go_to_the_end(&self, told: Progress) -> Result<ExchangeEnd, ChainstatesError> {
        let steps_done = told.steps_done;
        match told.direction {
            Direction::Onward => {
                crate::log_info!(
                    "[snapshot] the coins of a snapshot were taking the place of the node's when it stopped: {steps_done} steps of {STEP_COUNT} are done, and the others now"
                );
                match self.go_on_or_back(steps_done) {
                    Ok(()) => Ok(ExchangeEnd::SnapshotInPlace),
                    Err(NotExchanged::AsBefore(_)) => Ok(ExchangeEnd::AsBefore),
                    Err(NotExchanged::HalfWay(refusal)) => Err(refusal),
                }
            }
            Direction::Back => {
                crate::log_info!(
                    "[snapshot] the coins of the node were going back to their place when it stopped: {steps_done} steps are left to undo, and are now"
                );
                self.go_back(steps_done)?;
                Ok(ExchangeEnd::AsBefore)
            }
        }
    }
}

/// Puts the snapshot loaded on `base_block_hash` in the place of the chainstate of `persistence`, whose files nobody holds open.
///
/// # Errors
///
/// [`NotExchanged`]: a step was refused.
pub fn exchange_chainstates(
    persistence: &Persistence,
    base_block_hash: BlockHash,
) -> Result<(), NotExchanged> {
    Exchange::between(persistence).run(&base_block_hash)
}

/// Finishes, at a start, the change of places that a stop cut, whichever way it went, and removes a snapshot whose loading was cut; the base block of the
/// one that took its place.
///
/// # Errors
///
/// [`ChainstatesError`]: the disk refused a step, and the way back; the next start tries again.
pub fn finish_exchange(persistence: &Persistence) -> Result<Option<BlockHash>, ChainstatesError> {
    Exchange::between(persistence).finish()
}

/// Removes what a loading left.
///
/// # Errors
///
/// [`ChainstatesError::CleanupFailed`].
pub fn forget_loading(persistence: &Persistence) -> Result<(), ChainstatesError> {
    Exchange::between(persistence).remove(&loading_directories(persistence))
}

fn loading_directories(persistence: &Persistence) -> [PathBuf; 2] {
    directories_of(
        &loading_persistence(persistence),
        loading_directory(persistence),
    )
}

fn background_directories(persistence: &Persistence) -> [PathBuf; 2] {
    directories_of(
        &background_persistence(persistence),
        background_directory(persistence),
    )
}

/// The state goes last: what is left of a removal cut short is looked for beside it.
fn directories_of(chainstate: &Persistence, state_directory: PathBuf) -> [PathBuf; 2] {
    [
        chainstate.root_of_the_blocks().to_path_buf(),
        state_directory,
    ]
}

fn make_directory(directory: &Path) -> Result<(), ChainstatesError> {
    std::fs::create_dir_all(directory).map_err(|error| ChainstatesError::MarkerUnwritten {
        path: directory.to_path_buf(),
        kind: error.kind(),
    })
}

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod tests;
