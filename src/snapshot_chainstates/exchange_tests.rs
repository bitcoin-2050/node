use std::cell::Cell;
use std::num::NonZeroUsize;
use std::path::Path;

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::{
    Exchange, Gesture, NotExchanged, PROGRESS_FILE_CONTENT, Progress, STEP_COUNT,
    exchange_chainstates, finish_exchange, loading_persistence, make, moves_of,
};
use crate::snapshot_chainstates::{
    ChainstatesError, ChainstatesOnDisk, background_directory, background_persistence,
    inspect_chainstates, read_snapshot_marker, remove_directory_if_any, remove_file_if_any,
    rename_unless_done, write_snapshot_marker,
};
use crate::sync::Persistence;
use crate::test_folders::own_folder;

fn persistence_in(name: &str) -> Persistence {
    let directory = own_folder().join(name);
    std::fs::create_dir_all(&directory).unwrap();
    Persistence {
        blocks_root: None,
        state_file: directory.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(250).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

fn base_block() -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([7; 32]))
}

/// Coins, blocks, and the name of their chain, each file saying `whose` they are.
fn fill(persistence: &Persistence, whose: &str) {
    for directory in [
        persistence.chainstate_directory(),
        persistence.storage_directory(),
    ] {
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("file"), whose).unwrap();
    }
    std::fs::write(persistence.chain_marker_file(), whose).unwrap();
}

/// Whose the coins, the blocks and the name of the chain are, there.
fn owners_of(persistence: &Persistence) -> [Option<String>; 3] {
    let read = |path: &Path| std::fs::read_to_string(path).ok();
    [
        read(&persistence.chainstate_directory().join("file")),
        read(&persistence.storage_directory().join("file")),
        read(&persistence.chain_marker_file()),
    ]
}

fn all_of(whose: &str) -> [Option<String>; 3] {
    [(); 3].map(|()| Some(whose.to_owned()))
}

/// A node with its coins, and a snapshot loaded beside them.
fn node_and_snapshot(name: &str) -> Persistence {
    let persistence = persistence_in(name);
    fill(&persistence, "node");
    let loaded = loading_persistence(&persistence);
    fill(&loaded, "snapshot");
    write_snapshot_marker(&loaded, &base_block()).unwrap();
    persistence
}

/// Has the disk tell that the change is there.
fn tell(persistence: &Persistence, progress: Progress) {
    std::fs::write(progress.file_in(persistence), PROGRESS_FILE_CONTENT).unwrap();
}

fn assert_exchanged(persistence: &Persistence) {
    assert_in_place(persistence, CoinsOfTheNode::OnTheDisk);
}

/// The snapshot has the place, and the node that had it validates the history behind.
fn assert_in_place(persistence: &Persistence, coins: CoinsOfTheNode) {
    assert_eq!(files_of(persistence), (None, all_of("snapshot")));
    let background = background_persistence(persistence);
    assert_eq!(files_of(&background), files_of_the_node(coins));
    assert_eq!(read_snapshot_marker(persistence), Ok(Some(base_block())));
    assert_eq!(Progress::read(persistence), Ok(None));
    let loaded = loading_persistence(persistence);
    assert!(!loaded.state_file.parent().unwrap().exists());
    let expected = ChainstatesOnDisk::UnvalidatedSnapshot {
        base_block_hash: base_block(),
    };
    assert_eq!(inspect_chainstates(persistence), Ok(expected));
}

#[test]
fn passing_the_snapshot_takes_the_place_of_the_coins_of_the_node() {
    let persistence = node_and_snapshot("exchanged");

    exchange_chainstates(&persistence, base_block()).unwrap();

    assert_exchanged(&persistence);
}

/// Cut after any number of steps, or in the middle of the count, the change is finished at the next start.
#[test]
fn breaking_a_change_cut_anywhere_is_finished_at_the_next_start() {
    for steps_made in 0..=STEP_COUNT {
        for steps_told in steps_made.saturating_sub(1)..=steps_made {
            let persistence = node_and_snapshot(&format!("cut-{steps_made}-{steps_told}"));
            let background = background_persistence(&persistence);
            std::fs::create_dir_all(background.state_file.parent().unwrap()).unwrap();
            for step in moves_of(&persistence).iter().take(steps_made) {
                make(step.way_on()).unwrap();
            }
            tell(&persistence, Progress::onward(steps_told));

            let finished = finish_exchange(&persistence);

            assert_eq!(finished, Ok(Some(base_block())));
            assert_exchanged(&persistence);
        }
    }
}

/// A loading that was cut leaves nothing, and the coins of the node are as they were.
#[test]
fn neutral_a_snapshot_half_loaded_is_removed_at_the_next_start() {
    let persistence = node_and_snapshot("half-loaded");

    assert_eq!(finish_exchange(&persistence), Ok(None));

    assert_eq!(owners_of(&persistence), all_of("node"));
    let loaded = loading_persistence(&persistence);
    assert!(!loaded.state_file.parent().unwrap().exists());
    assert_eq!(
        inspect_chainstates(&persistence),
        Ok(ChainstatesOnDisk::Single)
    );
}

/// Whichever step the system refuses, what was moved comes back, and the node goes on with its coins.
#[test]
fn inverse_a_change_that_fails_gives_the_node_its_coins_back() {
    // The first one moves nothing here: the node has no coins in one file.
    for refused_step in 1..STEP_COUNT {
        let persistence = node_and_snapshot(&format!("refused-{refused_step}"));
        let mut exchange = Exchange::between(&persistence);
        exchange.moves[refused_step].destination = persistence.state_file.join("nowhere/file");

        let refused = exchange.run(&base_block());

        let expected = matches!(
            refused,
            Err(NotExchanged::AsBefore(
                ChainstatesError::CleanupFailed { .. }
            ))
        );
        assert!(expected, "{refused:?}");
        assert_as_before(&persistence, CoinsOfTheNode::OnTheDisk);
    }
}

/// A backup reads one of the blocks for longer than the node waits. No file has left its folder, and once the backup is over the same change is made.
#[cfg(windows)]
#[test]
fn breaking_a_block_file_held_by_another_program_leaves_the_node_its_coins() {
    use std::os::windows::fs::OpenOptionsExt;

    /// Others may read the file meanwhile, and not move it: how most programs of Windows open one.
    const FILE_SHARE_READ: u32 = 1;
    let persistence = node_and_snapshot("held");
    let blocks = persistence.storage_directory();
    std::fs::write(blocks.join("another"), "node").unwrap();
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(blocks.join("file"))
        .unwrap();

    let refused = exchange_chainstates(&persistence, base_block());

    let expected = matches!(
        refused,
        Err(NotExchanged::AsBefore(
            ChainstatesError::CleanupFailed { .. }
        ))
    );
    assert!(expected, "{refused:?}");
    assert_eq!(std::fs::read_dir(&blocks).unwrap().count(), 2);
    assert_as_before(&persistence, CoinsOfTheNode::OnTheDisk);
    drop(held);
    let loaded = loading_persistence(&persistence);
    fill(&loaded, "snapshot");
    exchange_chainstates(&persistence, base_block()).unwrap();
    assert_exchanged(&persistence);
}

/// The coins that the node kept in memory, written in one file, go with its blocks: found again at a start, they would be taken for the node's.
#[test]
fn derived_the_coins_of_a_node_that_kept_them_in_memory_go_to_the_background() {
    let persistence = node_and_snapshot("in-memory");
    std::fs::remove_dir_all(persistence.chainstate_directory()).unwrap();
    std::fs::write(&persistence.state_file, "node").unwrap();

    exchange_chainstates(&persistence, base_block()).unwrap();

    assert!(!persistence.state_file.exists());
    let background = background_persistence(&persistence);
    let kept = std::fs::read_to_string(&background.state_file).unwrap();
    assert_eq!(kept, "node");
    assert_eq!(owners_of(&persistence), all_of("snapshot"));
}

/// How the node keeps the coins that the snapshot takes the place of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoinsOfTheNode {
    OnTheDisk,
    /// Written in one file when its session ended.
    InMemory,
}

const BOTH_FORMS: [CoinsOfTheNode; 2] = [CoinsOfTheNode::OnTheDisk, CoinsOfTheNode::InMemory];

/// A node with its coins, its files made anew in `name`, and a snapshot loaded beside them.
fn node_with(coins: CoinsOfTheNode, name: &str) -> Persistence {
    std::fs::remove_dir_all(own_folder().join(name)).ok();
    let persistence = node_and_snapshot(name);
    if coins == CoinsOfTheNode::InMemory {
        std::fs::remove_dir_all(persistence.chainstate_directory()).unwrap();
        std::fs::write(&persistence.state_file, "node").unwrap();
    }
    persistence
}

/// The file of the coins kept in memory, then what [`owners_of`] tells.
fn files_of(persistence: &Persistence) -> (Option<String>, [Option<String>; 3]) {
    let in_one_file = std::fs::read_to_string(&persistence.state_file).ok();
    (in_one_file, owners_of(persistence))
}

fn files_of_the_node(coins: CoinsOfTheNode) -> (Option<String>, [Option<String>; 3]) {
    let mut owners = all_of("node");
    match coins {
        CoinsOfTheNode::OnTheDisk => (None, owners),
        CoinsOfTheNode::InMemory => (owners[0].take(), owners),
    }
}

/// The node has its coins, and nothing tells that a snapshot was there.
fn assert_as_before(persistence: &Persistence, coins: CoinsOfTheNode) {
    assert_eq!(files_of(persistence), files_of_the_node(coins));
    assert_eq!(read_snapshot_marker(persistence), Ok(None));
    assert_eq!(Progress::read(persistence), Ok(None));
    assert!(!background_directory(persistence).exists());
    let loaded = loading_persistence(persistence);
    assert!(!loaded.state_file.parent().unwrap().exists());
    let found = inspect_chainstates(persistence);
    assert_eq!(found, Ok(ChainstatesOnDisk::Single));
}

/// One or the other, whole; which one.
fn assert_whole(persistence: &Persistence, coins: CoinsOfTheNode) -> &'static str {
    if owners_of(persistence) == all_of("snapshot") {
        assert_in_place(persistence, coins);
        return "snapshot";
    }
    assert_as_before(persistence, coins);
    "node"
}

/// What becomes of the one gesture that is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    NotMade,
    /// The file has its new name, and the disk does not confirm it.
    MadeAndNotConfirmed,
}

const BOTH_REFUSALS: [Refusal; 2] = [Refusal::NotMade, Refusal::MadeAndNotConfirmed];

/// A disk that refuses one gesture, and makes no more from another one on: the power is cut.
#[derive(Debug, Default)]
struct FaultyDisk {
    refused: Option<(usize, Refusal)>,
    cut_at: Option<usize>,
    asked: Cell<usize>,
}

impl FaultyDisk {
    fn refusing(position: usize, refusal: Refusal) -> FaultyDisk {
        FaultyDisk {
            refused: Some((position, refusal)),
            ..FaultyDisk::default()
        }
    }

    fn cut_at(self, position: usize) -> FaultyDisk {
        FaultyDisk {
            cut_at: Some(position),
            ..self
        }
    }

    fn make(&self, gesture: Gesture<'_>) -> Result<(), ChainstatesError> {
        let position = self.asked.get();
        self.asked.set(position + 1);
        let refusal = Err(ChainstatesError::MarkerUnwritten {
            path: format!("gesture {position}").into(),
            kind: std::io::ErrorKind::StorageFull,
        });
        if self.cut_at.is_some_and(|cut_at| position >= cut_at) {
            return refusal;
        }
        match self.refused {
            Some((refused, Refusal::NotMade)) if refused == position => refusal,
            Some((refused, Refusal::MadeAndNotConfirmed)) if refused == position => {
                make_at_once(gesture).and(refusal)
            }
            _ => make_at_once(gesture),
        }
    }

    /// The command, on this disk.
    fn exchange(&self, persistence: &Persistence) -> Result<(), NotExchanged> {
        let disk = |gesture: Gesture<'_>| self.make(gesture);
        let exchange = Exchange {
            disk: &disk,
            ..Exchange::between(persistence)
        };
        exchange.run(&base_block())
    }

    /// A start, on this disk.
    fn start(&self, persistence: &Persistence) -> Result<Option<BlockHash>, ChainstatesError> {
        let disk = |gesture: Gesture<'_>| self.make(gesture);
        let exchange = Exchange {
            disk: &disk,
            ..Exchange::between(persistence)
        };
        exchange.finish()
    }
}

/// Without waiting for the disk: these tests make a hundred thousand gestures.
fn make_at_once(gesture: Gesture<'_>) -> Result<(), ChainstatesError> {
    match gesture {
        Gesture::Rename { from, destination } => {
            rename_unless_done(from, destination).unwrap();
            Ok(())
        }
        Gesture::RemoveFile(path) => remove_file_if_any(path),
        Gesture::RemoveDirectory(directory) => remove_directory_if_any(directory),
    }
}

/// How many gestures a whole change asks of `disk`.
fn gestures_of(disk: &FaultyDisk, coins: CoinsOfTheNode) -> usize {
    let persistence = node_with(coins, "gestures");
    let _told = disk.exchange(&persistence);
    disk.asked.get()
}

/// The disk refuses one gesture, any of them, made or not: the command ends with one or the other whole, and tells which. The snapshot whose folder does not
/// go is in place all the same: taken for refused, it would leave its mark on the coins of the node, which would validate its history a second time.
#[test]
fn breaking_a_gesture_refused_anywhere_leaves_one_or_the_other_whole() {
    let mut ends = std::collections::BTreeSet::new();
    for coins in BOTH_FORMS {
        for refused in 0..gestures_of(&FaultyDisk::default(), coins) {
            for refusal in BOTH_REFUSALS {
                let persistence = node_with(coins, "refused-anywhere");
                let disk = FaultyDisk::refusing(refused, refusal);

                let exchanged = disk.exchange(&persistence);

                let told = match exchanged {
                    Ok(()) => "snapshot",
                    Err(NotExchanged::AsBefore(_)) => "node",
                    Err(NotExchanged::HalfWay(error)) => panic!("{coins:?} {refused}: {error}"),
                };
                let owners = owners_of(&persistence);
                assert_eq!(owners[1].as_deref(), Some(told), "{coins:?} {refused}");
                assert_eq!(
                    inspect_chainstates(&persistence).unwrap() == ChainstatesOnDisk::Single,
                    told == "node",
                    "{coins:?} {refused} {refusal:?}"
                );
                finish_exchange(&persistence).unwrap();
                assert_eq!(assert_whole(&persistence, coins), told);
                ends.insert(told);
            }
        }
    }
    assert_eq!(ends.len(), 2);
}

/// The power is cut at any gesture, on the way on or, after a refusal at any gesture, on the way back: the next start has one or the other, whole.
#[test]
fn breaking_a_cut_anywhere_whichever_way_leaves_one_or_the_other_whole() {
    for coins in BOTH_FORMS {
        let gesture_count = gestures_of(&FaultyDisk::default(), coins);
        for cut_at in 0..=gesture_count {
            assert_whole_after_a_cut(&FaultyDisk::default().cut_at(cut_at), coins);
        }
        for refused in 0..gesture_count {
            for refusal in BOTH_REFUSALS {
                let disk = || FaultyDisk::refusing(refused, refusal);
                for cut_at in refused + 1..=gestures_of(&disk(), coins) {
                    assert_whole_after_a_cut(&disk().cut_at(cut_at), coins);
                }
            }
        }
    }
}

fn assert_whole_after_a_cut(disk: &FaultyDisk, coins: CoinsOfTheNode) {
    let persistence = node_with(coins, "cut-anywhere");
    let _never_told = disk.exchange(&persistence);

    let finished = finish_exchange(&persistence);

    assert!(finished.is_ok(), "{disk:?} {coins:?}: {finished:?}");
    let whose = assert_whole(&persistence, coins);
    // `None` too when the change was over, but for what it had left.
    if finished.unwrap().is_some() {
        assert_eq!(whose, "snapshot", "{disk:?}");
    }
}

/// A node whose change was cut at the gesture `cut_at`.
fn node_cut_at(cut_at: usize, coins: CoinsOfTheNode, name: &str) -> Persistence {
    let persistence = node_with(coins, name);
    let _never_told = FaultyDisk::default().cut_at(cut_at).exchange(&persistence);
    persistence
}

/// A start that finds the change cut, on a disk that refuses one gesture more: the node starts all the same, on one or the other.
#[test]
fn breaking_a_start_whose_disk_refuses_a_gesture_ends_the_change_one_way_or_the_other() {
    let coins = CoinsOfTheNode::OnTheDisk;
    let gesture_count = gestures_of(&FaultyDisk::default(), coins);
    for cut_at in 0..=gesture_count {
        for refused in 0..=gesture_count {
            let persistence = node_cut_at(cut_at, coins, "refused-start");

            let started = FaultyDisk::refusing(refused, Refusal::NotMade).start(&persistence);

            assert!(started.is_ok(), "{cut_at} {refused}: {started:?}");
            finish_exchange(&persistence).unwrap();
            assert_whole(&persistence, coins);
        }
    }
}

/// A start that finds the change cut, and is cut itself: the one after it finds enough to finish.
#[test]
fn breaking_a_start_that_is_cut_as_well_leaves_enough_to_the_next_one() {
    let coins = CoinsOfTheNode::OnTheDisk;
    let gesture_count = gestures_of(&FaultyDisk::default(), coins);
    for cut_at in 0..=gesture_count {
        for cut_again_at in 0..=gesture_count {
            let persistence = node_cut_at(cut_at, coins, "cut-start");
            let start_cut = FaultyDisk::default().cut_at(cut_again_at);
            let _never_told = start_cut.start(&persistence);

            let finished = finish_exchange(&persistence);

            assert!(finished.is_ok(), "{cut_at} {cut_again_at}: {finished:?}");
            assert_whole(&persistence, coins);
        }
    }
}

/// The gestures that clear the place before the first step.
const GESTURES_BEFORE_THE_STEPS: usize = 2;
/// Each step is made, then told.
const GESTURES_OF_A_STEP: usize = 2;

/// Nobody may take for whole the files that the disk refused to put back: the command is told so, and what the disk tells is enough for the next start.
/// Refused at any step, the way back is cut at any of its gestures: the one that tells it, and those that undo.
#[test]
fn breaking_a_way_back_refused_is_told_apart_from_a_change_undone() {
    let coins = CoinsOfTheNode::OnTheDisk;
    for refused_step in 0..STEP_COUNT {
        let refused = GESTURES_BEFORE_THE_STEPS + refused_step * GESTURES_OF_A_STEP;
        let way_back = refused + 1;
        let end_of_the_way_back = way_back + 1 + (refused_step + 1) * GESTURES_OF_A_STEP;
        for cut_at in way_back..end_of_the_way_back {
            let persistence = node_with(coins, "half-way");
            let disk = FaultyDisk::refusing(refused, Refusal::NotMade).cut_at(cut_at);

            let told = disk.exchange(&persistence);

            let is_half_way = matches!(told, Err(NotExchanged::HalfWay(_)));
            assert!(is_half_way, "{refused_step} {cut_at}: {told:?}");
            assert!(Progress::read(&persistence).unwrap().is_some());
            finish_exchange(&persistence).unwrap();
            assert_whole(&persistence, coins);
        }
    }
}
