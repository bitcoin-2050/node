//! A snapshot loading into the state on its own thread while the session connects to its peers and
//! syncs its headers.

use std::any::Any;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use bitcoin2050_validation::chain::ChainTip;

/// The state a load opened and hands over, of a type only the session that takes it names
/// ([`LoadedState::downcast`]).
pub struct LoadedState(Box<dyn Any + Send>);

impl LoadedState {
    /// `state`, to hand over.
    #[must_use]
    pub fn new<State: Any + Send>(state: State) -> LoadedState {
        LoadedState(Box::new(state))
    }

    /// The state, when it is a `State`; itself otherwise.
    ///
    /// # Errors
    ///
    /// The loaded state, unchanged, when it is of another type.
    pub fn downcast<State: Any>(self) -> Result<State, LoadedState> {
        match self.0.downcast::<State>() {
            Ok(state) => Ok(*state),
            Err(other) => Err(LoadedState(other)),
        }
    }
}

impl std::fmt::Debug for LoadedState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LoadedState(..)")
    }
}

/// What the loading thread gives: the state it hands over, if any, or why the load failed, as the
/// node writes it.
pub type LoadResult = Result<Option<LoadedState>, String>;

/// Where the load stands.
#[derive(Debug)]
enum LoadStage {
    /// The thread still runs, or ended and was not joined yet.
    Running(JoinHandle<LoadResult>),
    /// The thread was joined: whether the load succeeded.
    Joined(Result<(), String>),
}

/// The load's stage and the state it handed over, until taken.
#[derive(Debug)]
struct LoadProgress {
    stage: Option<LoadStage>,
    handed_over: Option<LoadedState>,
}

/// A snapshot loading into the state on its own thread ([module](self)).
#[derive(Debug, Clone)]
pub struct PendingStateLoad {
    base: ChainTip,
    progress: Arc<Mutex<LoadProgress>>,
}

impl PendingStateLoad {
    /// Starts `load`, the load of a snapshot whose base block is `base`, on its own thread.
    ///
    /// # Errors
    ///
    /// The system's error when the thread does not start.
    pub fn start(
        base: ChainTip,
        load: impl FnOnce() -> LoadResult + Send + 'static,
    ) -> std::io::Result<PendingStateLoad> {
        let handle = thread::Builder::new()
            .name("snapshot-load".to_owned())
            .spawn(load)?;
        let progress = LoadProgress {
            stage: Some(LoadStage::Running(handle)),
            handed_over: None,
        };
        Ok(PendingStateLoad {
            base,
            progress: Arc::new(Mutex::new(progress)),
        })
    }

    /// The base block the state stands after once loaded.
    #[must_use]
    pub fn base(&self) -> ChainTip {
        self.base
    }

    /// Waits for the load to end; whether it succeeded, the same at every call.
    ///
    /// # Errors
    ///
    /// Why the load failed, or that its thread panicked.
    pub fn wait(&self) -> Result<(), String> {
        let mut progress = self.lock();
        let outcome = match progress.stage.take() {
            Some(LoadStage::Running(handle)) => {
                let (outcome, handed_over) = joined(handle);
                progress.handed_over = handed_over;
                outcome
            }
            Some(LoadStage::Joined(outcome)) => outcome,
            None => Err("the snapshot load was lost by a waiter that panicked".to_owned()),
        };
        progress.stage = Some(LoadStage::Joined(outcome.clone()));
        outcome
    }

    /// The state the load handed over, once it ended, taken by the first caller.
    #[must_use]
    pub fn take_loaded_state(&self) -> Option<LoadedState> {
        self.lock().handed_over.take()
    }

    /// Whether the load ended, without waiting for it.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        let progress = self.lock();
        match progress.stage.as_ref() {
            Some(LoadStage::Running(handle)) => handle.is_finished(),
            Some(LoadStage::Joined(_)) | None => true,
        }
    }

    // A lock poisoned by a waiter that panicked holds a whole progress all the same: each stage is
    // taken and put back whole.
    fn lock(&self) -> std::sync::MutexGuard<'_, LoadProgress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether the thread `handle` succeeded once it ended, and the state it handed over.
fn joined(handle: JoinHandle<LoadResult>) -> (Result<(), String>, Option<LoadedState>) {
    match handle.join() {
        Ok(Ok(handed_over)) => (Ok(()), handed_over),
        Ok(Err(message)) => (Err(message), None),
        Err(_) => (Err("the snapshot load's thread panicked".to_owned()), None),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use bitcoin2050_primitives::BlockHash;
    use bitcoin2050_validation::chain::ChainTip;

    use super::{LoadedState, PendingStateLoad};

    fn base() -> ChainTip {
        ChainTip {
            height: 935_000,
            block_hash: BlockHash::default(),
        }
    }

    #[test]
    fn passing_a_load_that_succeeds_is_waited_for_once_and_read_again() {
        let pending = PendingStateLoad::start(base(), || Ok(None)).unwrap();

        assert_eq!(pending.wait(), Ok(()));
        assert_eq!(pending.wait(), Ok(()));
        assert!(pending.is_finished());
        assert_eq!(pending.base(), base());
    }

    #[test]
    fn breaking_a_failed_load_gives_its_message_at_every_wait() {
        let pending = PendingStateLoad::start(base(), || Err("refused".to_owned())).unwrap();

        assert_eq!(pending.wait(), Err("refused".to_owned()));
        assert_eq!(pending.clone().wait(), Err("refused".to_owned()));
        assert!(pending.take_loaded_state().is_none());
    }

    /// The load runs meanwhile: the caller goes on, and finds it unfinished until the load is let
    /// go.
    #[test]
    fn neutral_the_caller_goes_on_while_the_load_runs() {
        let (release, released) = mpsc::channel::<()>();
        let pending = PendingStateLoad::start(base(), move || {
            released
                .recv_timeout(Duration::from_secs(30))
                .map(|()| None)
                .map_err(|error| error.to_string())
        })
        .unwrap();

        let finished_before = pending.is_finished();
        release.send(()).unwrap();

        assert!(!finished_before);
        assert_eq!(pending.wait(), Ok(()));
    }

    /// A copy waits on the same load: the thread runs once, and the state it handed over is taken
    /// once, by whichever copy asks first.
    #[test]
    fn inverse_a_copy_shares_the_load_and_its_handed_over_state() {
        let (count_sender, count_receiver) = mpsc::channel::<()>();
        let pending = PendingStateLoad::start(base(), move || {
            count_sender
                .send(())
                .map(|()| Some(LoadedState::new(7_u32)))
                .map_err(|error| error.to_string())
        })
        .unwrap();
        let copy = pending.clone();

        assert_eq!(copy.wait(), Ok(()));
        assert_eq!(pending.wait(), Ok(()));
        let taken = copy.take_loaded_state().unwrap().downcast::<u32>().unwrap();

        assert_eq!(taken, 7);
        assert!(pending.take_loaded_state().is_none());
        assert_eq!(count_receiver.try_iter().count(), 1);
    }

    /// A thread that panics is a failed load, with its own message; a state of another type than
    /// the one asked comes back whole.
    #[test]
    fn derived_a_panicking_load_fails_and_a_state_of_another_type_comes_back() {
        let pending = PendingStateLoad::start(base(), || -> super::LoadResult {
            panic!("the load panics in this test");
        })
        .unwrap();
        let other = LoadedState::new("a string state").downcast::<u32>();

        assert_eq!(
            pending.wait(),
            Err("the snapshot load's thread panicked".to_owned())
        );
        assert_eq!(
            other.unwrap_err().downcast::<&str>().unwrap(),
            "a string state"
        );
    }
}
