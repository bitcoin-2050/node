//! The waits of the mining interface on the tip: the same notification wakes `waitfornewblock`,
//! `getblocktemplate`'s long poll and these waits.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin2050_ipc::rpc::server::Cancellation;
use bitcoin2050_primitives::BlockHash;

use crate::clock::Instant;
use crate::services::chain_view::{PublishedChain, TipReference, TipWaitEnd};

/// The longest wait the node allows, to keep its clock arithmetic defined: a hundred years.
const LONGEST_WAIT: Duration = Duration::from_hours(100 * 365 * 24);
/// Milliseconds in a second, for the wait options given in milliseconds.
const MILLISECONDS_PER_SECOND: f64 = 1_000.0;

/// One of the interrupt flags, of the interface or of a template.
#[derive(Debug, Default)]
pub(super) struct WaitInterrupt {
    is_raised: AtomicBool,
}

impl WaitInterrupt {
    /// Raises the flag and wakes the waits on `chain`.
    pub(super) fn raise(&self, chain: &PublishedChain) {
        self.is_raised.store(true, Ordering::Release);
        chain.wake_tip_waiters();
    }

    /// Whether the flag is raised.
    pub(super) fn is_raised(&self) -> bool {
        self.is_raised.load(Ordering::Acquire)
    }

    /// Lowers the flag, as the wait it ended does; whether it was raised.
    pub(super) fn consume(&self) -> bool {
        self.is_raised.swap(false, Ordering::AcqRel)
    }
}

/// The deadline of a wait of `timeout_ms` milliseconds from now: a negative or undefined timeout is
/// zero, a timeout beyond a hundred years is a hundred years.
pub(super) fn deadline_after_milliseconds(timeout_ms: f64) -> Option<Instant> {
    let seconds = if timeout_ms.is_nan() || timeout_ms <= 0.0 {
        0.0
    } else {
        timeout_ms / MILLISECONDS_PER_SECOND
    };
    let wait = Duration::try_from_secs_f64(seconds)
        .unwrap_or(LONGEST_WAIT)
        .min(LONGEST_WAIT);
    Instant::now().checked_add(wait)
}

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaitOutcome {
    /// The tip then: moved, or the same at the deadline.
    Tip(TipReference),
    /// Interrupted, canceled, or the node shutting down
    Interrupted,
}

/// Wakes `chain`'s waiters when `cancellation` fires, so that a canceled call's waits end: called
/// once per call, before its first wait.
pub(super) fn watch_cancellation(chain: &PublishedChain, cancellation: &Cancellation) {
    let chain = chain.clone();
    cancellation.add_waker(Arc::new(move || chain.wake_tip_waiters()));
}

/// Waits until a tip other than `current_tip` (any tip when `None`) is published or `deadline`
/// passes.
pub(super) fn wait_for_tip(
    chain: &PublishedChain,
    current_tip: Option<&BlockHash>,
    deadline: Option<Instant>,
    interrupt: &WaitInterrupt,
    cancellation: &Cancellation,
) -> WaitOutcome {
    let should_stop = || interrupt.is_raised() || cancellation.is_canceled();
    let waited = chain.wait_for_tip_unless(current_tip, deadline, &should_stop);
    // Raised before the call, or together with the tip, an interrupt comes first.
    if should_stop() {
        interrupt.consume();
        return WaitOutcome::Interrupted;
    }
    match (waited.ended_by, waited.tip) {
        (TipWaitEnd::Moved | TipWaitEnd::DeadlinePassed, Some(tip)) => WaitOutcome::Tip(tip),
        (
            TipWaitEnd::Stopped
            | TipWaitEnd::ShuttingDown
            | TipWaitEnd::Moved
            | TipWaitEnd::DeadlinePassed,
            _,
        ) => WaitOutcome::Interrupted,
    }
}

/// A first tip waited for without limit, then a tip other than `current_tip` until `deadline`.
pub(super) fn wait_tip_changed(
    chain: &PublishedChain,
    current_tip: &BlockHash,
    deadline: Option<Instant>,
    interrupt: &WaitInterrupt,
    cancellation: &Cancellation,
) -> WaitOutcome {
    if chain.tip().is_none() {
        let first = wait_for_tip(chain, None, None, interrupt, cancellation);
        if first == WaitOutcome::Interrupted {
            return first;
        }
    }
    wait_for_tip(chain, Some(current_tip), deadline, interrupt, cancellation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_timeout_in_milliseconds_gives_a_deadline_that_far_ahead() {
        let before = Instant::now();
        let deadline = deadline_after_milliseconds(1_500.0).unwrap();
        let wait = deadline.duration_since(before);
        assert!(wait >= Duration::from_millis(1_500));
        assert!(wait < Duration::from_secs(60));
    }

    #[test]
    fn breaking_a_negative_or_undefined_timeout_waits_no_time() {
        for timeout_ms in [-5.0, f64::NAN, 0.0] {
            let deadline = deadline_after_milliseconds(timeout_ms).unwrap();
            assert!(deadline <= Instant::now());
        }
    }

    #[test]
    fn neutral_the_schema_s_default_timeout_is_bounded_to_a_hundred_years() {
        let a_hundred_years = Duration::from_hours(100 * 365 * 24);
        let before = Instant::now();
        let deadline = deadline_after_milliseconds(f64::MAX).unwrap();
        let wait = deadline.duration_since(before);
        assert!(wait >= a_hundred_years);
        assert!(wait < a_hundred_years + Duration::from_secs(60));
    }

    #[test]
    fn inverse_an_interrupt_raised_is_consumed_once() {
        let interrupt = WaitInterrupt::default();
        let chain = PublishedChain::new(crate::chain::ChainName::Regtest, None);
        interrupt.raise(&chain);
        assert!(interrupt.is_raised());
        assert!(interrupt.consume());
        assert!(!interrupt.consume());
    }

    #[test]
    fn derived_a_raised_interrupt_ends_the_next_wait_at_once() {
        let interrupt = WaitInterrupt::default();
        let chain = PublishedChain::new(crate::chain::ChainName::Regtest, None);
        interrupt.raise(&chain);
        let cancellation = Cancellation::default();
        let started = Instant::now();
        let outcome = wait_for_tip(&chain, None, None, &interrupt, &cancellation);
        assert_eq!(outcome, WaitOutcome::Interrupted);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!interrupt.is_raised());
    }
}
