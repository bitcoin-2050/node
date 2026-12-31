//! A long scan that one caller starts and any other follows or ends: one at a time.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::json::Json;
use super::params::{ParamSpec, ParamType};
use super::protocol::{RpcError, RpcErrorCode};
use super::shared_params;
use super::table::CallScope;

/// What the caller asks of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanAction {
    Start,
    Abort,
    Status,
}

/// The parameter that says it.
pub(crate) const ACTION_PARAM: ParamSpec = ParamSpec::required(
    "action",
    ParamType::String,
    "\"start\" to look, \"status\" to know how far it is, \"abort\" to stop it.",
);
/// The parameter that says what is looked for.
pub(crate) const SCAN_OBJECTS_PARAM: ParamSpec = ParamSpec::optional(
    "scanobjects",
    ParamType::List(shared_params::DESCRIPTORS),
    "What to look for, with \"start\": each a descriptor, or an object with \"desc\" and \"range\"",
);

impl ScanAction {
    /// The action the first parameter of `scope` names.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::InvalidParameter`] for any other word.
    pub(crate) fn of_call(scope: &CallScope<'_>) -> Result<ScanAction, RpcError> {
        match scope.params.string(0)? {
            "start" => Ok(ScanAction::Start),
            "abort" => Ok(ScanAction::Abort),
            "status" => Ok(ScanAction::Status),
            other => Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                &format!("Invalid action '{other}'"),
            )),
        }
    }
}

/// The scan running, if any, and how far it is.
#[derive(Debug, Default)]
pub(crate) struct RunningScan {
    is_running: AtomicBool,
    is_abort_asked: AtomicBool,
    progress_percent: AtomicU32,
    current_height: AtomicU32,
}

/// The one scan running, over when this is dropped.
#[derive(Debug)]
pub(crate) struct ScanGuard<'scan> {
    scan: &'scan RunningScan,
}

impl Drop for ScanGuard<'_> {
    fn drop(&mut self) {
        self.scan.progress_percent.store(0, Ordering::Release);
        self.scan.is_running.store(false, Ordering::Release);
    }
}

impl RunningScan {
    /// Starts a scan, unless one runs.
    ///
    /// # Errors
    ///
    /// [`RpcErrorCode::InvalidParameter`] when one does.
    pub(crate) fn start(&self) -> Result<ScanGuard<'_>, RpcError> {
        let was_running = self.is_running.swap(true, Ordering::AcqRel);
        if was_running {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Scan already in progress, use action \"abort\" or \"status\"",
            ));
        }
        self.is_abort_asked.store(false, Ordering::Release);
        Ok(ScanGuard { scan: self })
    }

    /// Asks the scan running to end: whether there was one.
    pub(crate) fn abort(&self) -> Json {
        let is_running = self.is_running.load(Ordering::Acquire);
        if is_running {
            self.is_abort_asked.store(true, Ordering::Release);
        }
        Json::Bool(is_running)
    }

    /// How far the scan running is, in percent, and at which height; `None` when none runs.
    pub(crate) fn status(&self) -> Option<(u32, u32)> {
        if !self.is_running.load(Ordering::Acquire) {
            return None;
        }
        let progress_percent = self.progress_percent.load(Ordering::Acquire);
        Some((
            progress_percent,
            self.current_height.load(Ordering::Acquire),
        ))
    }
}

impl ScanGuard<'_> {
    /// Whether somebody asked this scan to end.
    pub(crate) fn is_abort_asked(&self) -> bool {
        self.scan.is_abort_asked.load(Ordering::Acquire)
    }

    pub(crate) fn note_progress(&self, progress_percent: u32) {
        self.scan
            .progress_percent
            .store(progress_percent, Ordering::Release);
    }

    pub(crate) fn note_height(&self, height: u32) {
        self.scan.current_height.store(height, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_scan_tells_how_far_it_is() {
        let scan = RunningScan::default();
        let guard = scan.start().unwrap();
        guard.note_progress(40);
        guard.note_height(7);

        assert_eq!(scan.status(), Some((40, 7)));
    }

    #[test]
    fn breaking_a_second_scan_is_refused_while_the_first_runs() {
        let scan = RunningScan::default();
        let _guard = scan.start().unwrap();

        assert_eq!(
            scan.start().unwrap_err(),
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Scan already in progress, use action \"abort\" or \"status\""
            )
        );
    }

    #[test]
    fn neutral_without_a_scan_there_is_nothing_to_tell_nor_to_end() {
        let scan = RunningScan::default();

        assert_eq!(scan.status(), None);
        assert_eq!(scan.abort(), Json::Bool(false));
    }

    #[test]
    fn inverse_a_scan_is_told_that_it_was_ended() {
        let scan = RunningScan::default();
        let guard = scan.start().unwrap();
        assert!(!guard.is_abort_asked());

        assert_eq!(scan.abort(), Json::Bool(true));

        assert!(guard.is_abort_asked());
    }

    /// The end of a scan leaves nothing to the next one, its abort included.
    #[test]
    fn derived_a_new_scan_starts_from_nothing() {
        let scan = RunningScan::default();
        let first = scan.start().unwrap();
        first.note_progress(90);
        scan.abort();
        drop(first);

        let second = scan.start().unwrap();

        assert!(!second.is_abort_asked());
        assert_eq!(scan.status().map(|(percent, _height)| percent), Some(0));
    }
}
