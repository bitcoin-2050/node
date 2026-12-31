//! What the two chainstates of a node started from a snapshot share while the history under the
//! snapshot is validated in the background.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::arguments::MINIMUM_PRUNE_TARGET_MEBIBYTES;
use crate::assume_valid::SharedAssumedHeight;
use crate::coins_cache::{CoinsCacheBudget, MEBIBYTE_BYTES};
use crate::lent_blocks::LentBlocks;

/// The whole, in percent.
const WHOLE_PERCENT: u64 = 100;
/// The active chainstate's part while it catches up, and the background's once it has.
const LARGE_SHARE_PERCENT: u64 = 95;
/// The other part (`* 0.05`).
const SMALL_SHARE_PERCENT: u64 = 5;
/// While a historical chainstate exists, the prune target is shared by two.
const CHAINSTATES_SHARING_THE_PRUNE_TARGET: u64 = 2;
/// The smallest prune target, in bytes.
const MIN_DISK_SPACE_FOR_BLOCK_FILES_BYTES: u64 = MINIMUM_PRUNE_TARGET_MEBIBYTES * MEBIBYTE_BYTES;

/// Which of the two chainstates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainstateRole {
    /// The chainstate the node follows the tip with: the snapshot's.
    Active,
    /// The chainstate validating the history from the genesis block to the snapshot's base block.
    Background,
}

impl ChainstateRole {
    const fn other(self) -> ChainstateRole {
        match self {
            ChainstateRole::Active => ChainstateRole::Background,
            ChainstateRole::Background => ChainstateRole::Active,
        }
    }
}

/// Where the two chainstates stand, for the split of the cache and of the prune target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainstatesPhase {
    /// Both exist, and the active chainstate is in its initial download.
    ActiveInInitialDownload,
    /// Both exist, and the active chainstate left its initial download.
    ActiveOutOfInitialDownload,
    /// The snapshot is validated, or the background chainstate stopped for good: the active
    /// chainstate is the only one.
    SingleChainstate,
}

/// The part of the room left by the engines that `role` gets in `phase`, in percent.
#[must_use]
pub const fn cache_share_percent(role: ChainstateRole, phase: ChainstatesPhase) -> u64 {
    match (phase, role) {
        (ChainstatesPhase::ActiveInInitialDownload, ChainstateRole::Active)
        | (ChainstatesPhase::ActiveOutOfInitialDownload, ChainstateRole::Background) => {
            LARGE_SHARE_PERCENT
        }
        (ChainstatesPhase::ActiveInInitialDownload, ChainstateRole::Background)
        | (ChainstatesPhase::ActiveOutOfInitialDownload, ChainstateRole::Active) => {
            SMALL_SHARE_PERCENT
        }
        (ChainstatesPhase::SingleChainstate, ChainstateRole::Active) => WHOLE_PERCENT,
        (ChainstatesPhase::SingleChainstate, ChainstateRole::Background) => 0,
    }
}

/// `percent` of `bytes`, rounded down.
fn percent_of(bytes: u64, percent: u64) -> u64 {
    let product = u128::from(bytes) * u128::from(percent) / u128::from(WHOLE_PERCENT);
    u64::try_from(product).unwrap_or(u64::MAX)
}

/// The bound of one chainstate: its engine's resident memory, plus its part of what both engines
/// leave of `total_bytes` (none when they take it all).
#[must_use]
pub fn chainstate_bound_bytes(
    total_bytes: u64,
    own_engine_bytes: u64,
    other_engine_bytes: u64,
    share_percent: u64,
) -> u64 {
    let room_bytes = total_bytes
        .saturating_sub(own_engine_bytes)
        .saturating_sub(other_engine_bytes);
    own_engine_bytes.saturating_add(percent_of(room_bytes, share_percent))
}

/// What one chainstate may keep of its blocks: the whole target with one chainstate.
#[must_use]
pub fn own_prune_target_bytes(
    target_bytes: u64,
    other_usage_bytes: u64,
    phase: ChainstatesPhase,
) -> u64 {
    match phase {
        ChainstatesPhase::SingleChainstate => target_bytes,
        ChainstatesPhase::ActiveInInitialDownload
        | ChainstatesPhase::ActiveOutOfInitialDownload => {
            let halved_bytes = target_bytes / CHAINSTATES_SHARING_THE_PRUNE_TARGET;
            let shared_bytes = halved_bytes.max(MIN_DISK_SPACE_FOR_BLOCK_FILES_BYTES);
            shared_bytes.saturating_sub(other_usage_bytes)
        }
    }
}

/// What both chainstates read and write.
#[derive(Debug)]
struct SharedState {
    /// The coins share of `-dbcache`: the two bounds add up to it.
    total_cache_bytes: u64,
    phase: Mutex<PhaseState>,
    phase_changed: Condvar,
    /// Each chainstate's engine resident memory and block files, as last noted.
    active: NotedUsage,
    background: NotedUsage,
    /// The height below which the node skips scripts, worked out by the active chainstate on the
    /// best header chain.
    assumed_valid_height: SharedAssumedHeight,
    /// The historical blocks the background chainstate borrows from the active one's peers.
    loan: LentBlocks,
}

/// The phase, and whether the active chainstate caught up with its peers.
#[derive(Debug, Clone, Copy)]
struct PhaseState {
    phase: ChainstatesPhase,
    /// How many times it changed: what a waiter compares, since the phase may have come back to
    /// what it was before the waiter's thread ran again.
    change_count: u64,
    has_active_caught_up: bool,
}

/// Whether the background chainstate may start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundStart {
    /// The active chainstate caught up: start.
    Start,
    /// Not yet.
    Waiting,
    /// A single chainstate again: the background one is not needed.
    NotNeeded,
}

/// What one chainstate last noted of itself.
#[derive(Debug, Default)]
struct NotedUsage {
    engine_resident_bytes: AtomicU64,
    block_usage_bytes: AtomicU64,
}

impl SharedState {
    fn usage_of(&self, role: ChainstateRole) -> &NotedUsage {
        match role {
            ChainstateRole::Active => &self.active,
            ChainstateRole::Background => &self.background,
        }
    }
}

/// One chainstate's handle on what the two share.
#[derive(Debug, Clone)]
pub struct ChainstateShare {
    shared: Arc<SharedState>,
    role: ChainstateRole,
}

impl PartialEq for ChainstateShare {
    /// Two handles are equal when they are the same chainstate's on the same share.
    fn eq(&self, other: &ChainstateShare) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared) && self.role == other.role
    }
}

impl Eq for ChainstateShare {}

impl ChainstateShare {
    /// The two handles on one share of `total`, the coins share of `-dbcache`, starting in `phase`:
    /// the active chainstate's, then the background's.
    #[must_use]
    pub fn pair(
        total: CoinsCacheBudget,
        phase: ChainstatesPhase,
    ) -> (ChainstateShare, ChainstateShare) {
        let shared = Arc::new(SharedState {
            total_cache_bytes: total.bytes(),
            phase: Mutex::new(PhaseState {
                phase,
                change_count: 0,
                has_active_caught_up: false,
            }),
            phase_changed: Condvar::new(),
            active: NotedUsage::default(),
            background: NotedUsage::default(),
            assumed_valid_height: SharedAssumedHeight::default(),
            loan: LentBlocks::new(),
        });
        let active = ChainstateShare {
            shared: Arc::clone(&shared),
            role: ChainstateRole::Active,
        };
        let background = ChainstateShare {
            shared,
            role: ChainstateRole::Background,
        };
        (active, background)
    }

    /// Which chainstate this handle is.
    #[must_use]
    pub fn role(&self) -> ChainstateRole {
        self.role
    }

    /// The loan through which the background chainstate borrows its blocks from the active one's
    /// peers: the same for both handles.
    #[must_use]
    pub fn loan(&self) -> LentBlocks {
        self.shared.loan.clone()
    }

    /// Where the two chainstates stand.
    #[must_use]
    pub fn phase(&self) -> ChainstatesPhase {
        self.lock_phase().phase
    }

    fn lock_phase(&self) -> MutexGuard<'_, PhaseState> {
        self.shared
            .phase
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Moves to `phase`, and wakes whoever waits for a change.
    pub fn set_phase(&self, phase: ChainstatesPhase) {
        let current = self.lock_phase();
        self.move_to(phase, current);
    }

    fn move_to(&self, phase: ChainstatesPhase, mut current: MutexGuard<'_, PhaseState>) {
        if current.phase == phase {
            return;
        }
        current.phase = phase;
        current.change_count = current.change_count.wrapping_add(1);
        drop(current);
        self.shared.phase_changed.notify_all();
    }

    /// The active chainstate caught up with its peers: the background one may start, and borrow as
    /// many blocks ahead as the line and the disk leave.
    pub fn note_active_caught_up(&self) {
        self.shared.loan.note_active_caught_up();
        let mut current = self.lock_phase();
        current.has_active_caught_up = true;
        drop(current);
        self.shared.phase_changed.notify_all();
    }

    /// The active chainstate left its initial download: the split turns around. Nothing changes
    /// once the snapshot is validated.
    pub fn note_active_left_initial_download(&self) {
        let current = self.lock_phase();
        if current.phase == ChainstatesPhase::ActiveInInitialDownload {
            self.move_to(ChainstatesPhase::ActiveOutOfInitialDownload, current);
        }
    }

    /// Waits at most `timeout`, or until the phase changes.
    pub fn wait_for_phase_change(&self, timeout: Duration) {
        let current = self.lock_phase();
        let changes_before = current.change_count;
        let waited = self
            .shared
            .phase_changed
            .wait_timeout_while(current, timeout, |state| {
                state.change_count == changes_before
            })
            .unwrap_or_else(PoisonError::into_inner);
        drop(waited);
    }

    /// Waits, at most `timeout`, until the background chainstate may start or is no longer needed.
    #[must_use]
    pub fn wait_for_background_start(&self, timeout: Duration) -> BackgroundStart {
        let current = self.lock_phase();
        let (current, _timed_out) = self
            .shared
            .phase_changed
            .wait_timeout_while(current, timeout, |state| {
                !state.has_active_caught_up && state.phase != ChainstatesPhase::SingleChainstate
            })
            .unwrap_or_else(PoisonError::into_inner);
        if current.phase == ChainstatesPhase::SingleChainstate {
            return BackgroundStart::NotNeeded;
        }
        if current.has_active_caught_up {
            return BackgroundStart::Start;
        }
        BackgroundStart::Waiting
    }

    /// Takes this chainstate's engine resident memory, as measured before a check of its cache.
    pub fn note_engine_resident(&self, engine_resident_bytes: u64) {
        self.shared
            .usage_of(self.role)
            .engine_resident_bytes
            .store(engine_resident_bytes, Ordering::Relaxed);
    }

    /// A chainstate's engine resident memory, as last noted.
    #[must_use]
    pub fn engine_resident_bytes_of(&self, role: ChainstateRole) -> u64 {
        self.shared
            .usage_of(role)
            .engine_resident_bytes
            .load(Ordering::Relaxed)
    }

    /// This chainstate's bound now: its engine plus its part of the room both engines leave.
    #[must_use]
    pub fn cache_budget(&self) -> CoinsCacheBudget {
        let bound_bytes = chainstate_bound_bytes(
            self.shared.total_cache_bytes,
            self.engine_resident_bytes_of(self.role),
            self.engine_resident_bytes_of(self.role.other()),
            cache_share_percent(self.role, self.phase()),
        );
        CoinsCacheBudget::of_bytes(bound_bytes)
    }

    /// The coins share of `-dbcache` both bounds add up to.
    #[must_use]
    pub fn total_cache_bytes(&self) -> u64 {
        self.shared.total_cache_bytes
    }

    /// Takes the height below which the node skips scripts, worked out on the best header chain
    /// (`crate::assume_valid`): the background chainstate's blocks are judged against the best
    /// header.
    pub fn note_assumed_valid_height(&self, height: Option<u32>) {
        self.shared.assumed_valid_height.note(height);
    }

    /// The height below which the node skips scripts, as the active chainstate notes it: to be read
    /// at each use, since the background one may start before it is noted.
    #[must_use]
    pub fn assumed_valid_height(&self) -> SharedAssumedHeight {
        self.shared.assumed_valid_height.clone()
    }

    /// Takes the bytes of this chainstate's block and undo files.
    pub fn note_block_usage(&self, usage_bytes: u64) {
        self.shared
            .usage_of(self.role)
            .block_usage_bytes
            .store(usage_bytes, Ordering::Relaxed);
    }

    /// What this chainstate may keep of its block files under `target_bytes`, the prune target
    /// given.
    #[must_use]
    pub fn prune_target_bytes(&self, target_bytes: u64) -> u64 {
        let other_usage_bytes = self
            .shared
            .usage_of(self.role.other())
            .block_usage_bytes
            .load(Ordering::Relaxed);
        own_prune_target_bytes(target_bytes, other_usage_bytes, self.phase())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        BackgroundStart, ChainstateRole, ChainstateShare, ChainstatesPhase,
        MIN_DISK_SPACE_FOR_BLOCK_FILES_BYTES, cache_share_percent, chainstate_bound_bytes,
        own_prune_target_bytes,
    };
    use crate::coins_cache::{CoinsCacheBudget, MEBIBYTE_BYTES};

    const TOTAL_BYTES: u64 = 1014 * MEBIBYTE_BYTES;

    /// While the active chainstate catches up, it gets 95 % of the room the engines leave, plus its
    /// engine; the background chainstate 5 %, plus its own.
    #[test]
    fn passing_the_active_chainstate_takes_95_percent_while_it_catches_up() {
        let (active, background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(TOTAL_BYTES),
            ChainstatesPhase::ActiveInInitialDownload,
        );
        active.note_engine_resident(100 * MEBIBYTE_BYTES);
        background.note_engine_resident(14 * MEBIBYTE_BYTES);

        let room_bytes = TOTAL_BYTES - 114 * MEBIBYTE_BYTES;
        assert_eq!(
            active.cache_budget().bytes(),
            100 * MEBIBYTE_BYTES + room_bytes * 95 / 100
        );
        assert_eq!(
            background.cache_budget().bytes(),
            14 * MEBIBYTE_BYTES + room_bytes * 5 / 100
        );
    }

    /// Engines that take the whole share leave no room: the caches are written after each batch.
    #[test]
    fn breaking_engines_past_the_share_leave_no_room_to_either_cache() {
        let bound =
            chainstate_bound_bytes(TOTAL_BYTES, 600 * MEBIBYTE_BYTES, 500 * MEBIBYTE_BYTES, 95);

        assert_eq!(bound, 600 * MEBIBYTE_BYTES);
    }

    /// Without a background chainstate, the active one keeps the whole share and the whole prune
    /// target: nothing changes for a node that never loaded a snapshot.
    #[test]
    fn neutral_a_single_chainstate_keeps_the_whole_share_and_target() {
        let (active, _background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(TOTAL_BYTES),
            ChainstatesPhase::SingleChainstate,
        );
        active.note_engine_resident(300 * MEBIBYTE_BYTES);

        assert_eq!(active.cache_budget().bytes(), TOTAL_BYTES);
        assert_eq!(
            active.prune_target_bytes(550 * MEBIBYTE_BYTES),
            550 * MEBIBYTE_BYTES
        );
        assert_eq!(
            cache_share_percent(
                ChainstateRole::Background,
                ChainstatesPhase::SingleChainstate
            ),
            0
        );
    }

    /// Once the active chainstate leaves its initial download, the split turns around.
    #[test]
    fn inverse_leaving_the_initial_download_turns_the_split_around_once() {
        let (active, background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(TOTAL_BYTES),
            ChainstatesPhase::ActiveInInitialDownload,
        );

        active.note_active_caught_up();
        let after_catch_up = background.phase();
        active.note_active_left_initial_download();
        let after_leaving = background.phase();
        active.note_active_left_initial_download();
        let after_second_notice = background.phase();
        active.set_phase(ChainstatesPhase::SingleChainstate);
        active.note_active_left_initial_download();

        assert_eq!(after_catch_up, ChainstatesPhase::ActiveInInitialDownload);
        assert_eq!(after_leaving, ChainstatesPhase::ActiveOutOfInitialDownload);
        assert_eq!(
            after_second_notice,
            ChainstatesPhase::ActiveOutOfInitialDownload
        );
        assert_eq!(background.phase(), ChainstatesPhase::SingleChainstate);
        assert_eq!(
            cache_share_percent(
                ChainstateRole::Background,
                ChainstatesPhase::ActiveOutOfInitialDownload
            ),
            95
        );
        assert_eq!(
            cache_share_percent(
                ChainstateRole::Active,
                ChainstatesPhase::ActiveOutOfInitialDownload
            ),
            5
        );
    }

    /// The two bounds add up to the share, whatever the engines and the phase, as long as the
    /// engines leave room: `-dbcache` still bounds everything.
    #[test]
    fn derived_the_two_bounds_add_up_to_the_share() {
        for phase in [
            ChainstatesPhase::ActiveInInitialDownload,
            ChainstatesPhase::ActiveOutOfInitialDownload,
        ] {
            for (active_engine, background_engine) in [(0, 0), (480, 3), (480, 480), (10, 700)] {
                let active_engine_bytes = active_engine * MEBIBYTE_BYTES;
                let background_engine_bytes = background_engine * MEBIBYTE_BYTES;
                let active_bound = chainstate_bound_bytes(
                    TOTAL_BYTES,
                    active_engine_bytes,
                    background_engine_bytes,
                    cache_share_percent(ChainstateRole::Active, phase),
                );
                let background_bound = chainstate_bound_bytes(
                    TOTAL_BYTES,
                    background_engine_bytes,
                    active_engine_bytes,
                    cache_share_percent(ChainstateRole::Background, phase),
                );
                let sum = active_bound + background_bound;
                assert!(sum <= TOTAL_BYTES);
                assert!(TOTAL_BYTES - sum <= 1, "rounding loses at most one byte");
            }
        }
    }

    /// With two chainstates, each keeps the halved target, at least the minimum, less what the
    /// other holds; never less than nothing.
    #[test]
    fn derived_two_chainstates_share_the_prune_target() {
        let target_bytes = 2000 * MEBIBYTE_BYTES;

        assert_eq!(
            own_prune_target_bytes(
                target_bytes,
                300 * MEBIBYTE_BYTES,
                ChainstatesPhase::ActiveOutOfInitialDownload
            ),
            700 * MEBIBYTE_BYTES
        );
        assert_eq!(
            own_prune_target_bytes(
                550 * MEBIBYTE_BYTES,
                0,
                ChainstatesPhase::ActiveOutOfInitialDownload
            ),
            MIN_DISK_SPACE_FOR_BLOCK_FILES_BYTES
        );
        assert_eq!(
            own_prune_target_bytes(
                550 * MEBIBYTE_BYTES,
                900 * MEBIBYTE_BYTES,
                ChainstatesPhase::ActiveInInitialDownload
            ),
            0
        );
    }

    /// The background waits for the active chainstate's catch-up, and wakes at once when it comes;
    /// it is told it is not needed once a single chainstate remains.
    #[test]
    fn derived_the_background_wakes_when_the_active_chainstate_caught_up() {
        let (active, background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(TOTAL_BYTES),
            ChainstatesPhase::ActiveInInitialDownload,
        );
        let waiting = background.wait_for_background_start(Duration::from_millis(1));
        let waiter = std::thread::spawn(move || {
            background.wait_for_background_start(Duration::from_secs(30))
        });

        active.note_active_caught_up();

        assert_eq!(waiting, BackgroundStart::Waiting);
        assert_eq!(waiter.join().unwrap(), BackgroundStart::Start);
        active.set_phase(ChainstatesPhase::SingleChainstate);
        assert_eq!(
            active.wait_for_background_start(Duration::from_millis(1)),
            BackgroundStart::NotNeeded
        );
    }

    /// A background already waiting, and how long it waits at most.
    fn waiting_background(
        background: ChainstateShare,
        longest_wait: Duration,
    ) -> std::thread::JoinHandle<Duration> {
        let (about_to_wait, waiting) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            about_to_wait.send(()).unwrap();
            let started = crate::clock::Instant::now();
            background.wait_for_phase_change(longest_wait);
            started.elapsed()
        });
        waiting.recv().unwrap();
        // Long enough to be in the wait, on a loaded machine too.
        std::thread::sleep(Duration::from_millis(500));
        waiter
    }

    /// The phase changes and comes back before the waiting thread runs again, as on a busy machine:
    /// it changed all the same.
    #[test]
    fn breaking_a_phase_that_came_back_still_wakes_who_waited_for_its_change() {
        let longest_wait = Duration::from_secs(30);
        let (active, background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(TOTAL_BYTES),
            ChainstatesPhase::ActiveInInitialDownload,
        );
        let waiter = waiting_background(background, longest_wait);

        active.set_phase(ChainstatesPhase::SingleChainstate);
        active.set_phase(ChainstatesPhase::ActiveInInitialDownload);

        assert!(waiter.join().unwrap() < longest_wait);
    }

    /// The end of the initial download is a change of phase like any other.
    #[test]
    fn passing_the_end_of_the_initial_download_wakes_who_waits_for_a_change() {
        let longest_wait = Duration::from_secs(30);
        let (active, background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(TOTAL_BYTES),
            ChainstatesPhase::ActiveInInitialDownload,
        );
        let waiter = waiting_background(background, longest_wait);

        active.note_active_left_initial_download();

        assert!(waiter.join().unwrap() < longest_wait);
    }

    /// A background waiting for the active chainstate's headers wakes as soon as the phase changes,
    /// long before its wait is over; the two handles hold one loan.
    #[test]
    fn derived_a_phase_change_wakes_a_background_waiting_for_its_headers() {
        let (active, background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(TOTAL_BYTES),
            ChainstatesPhase::ActiveInInitialDownload,
        );
        let long_wait = Duration::from_secs(30);
        let shared_loan = background.loan();
        let waiter = std::thread::spawn(move || {
            let started = crate::clock::Instant::now();
            background.wait_for_phase_change(long_wait);
            started.elapsed()
        });

        // The waiter may not be waiting yet: the phase is set again until it wakes.
        while !waiter.is_finished() {
            active.set_phase(ChainstatesPhase::SingleChainstate);
            std::thread::sleep(Duration::from_millis(5));
            active.set_phase(ChainstatesPhase::ActiveInInitialDownload);
        }

        assert!(waiter.join().unwrap() < long_wait);
        shared_loan.close();
        assert!(!active.loan().is_open());
    }
}
