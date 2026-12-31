//! The checks that the node makes of itself, for those who test it (`-checkmempool`, `-checkblockindex`, `-checkaddrman`): once in so many
//! changes, what it keeps is compared with itself. At the first thing that does not hold, the node stops: what it would write or send next
//! could not be trusted.

use std::fmt;
use std::num::NonZeroUsize;

use crate::address_book::random_below;
use crate::chain::ChainName;
use crate::log_error;
use crate::logging;

/// The rarest check that may be asked for.
const MOST_CHANGES_FOR_A_CHECK: usize = 1_000_000;

/// How often a check is made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckPace {
    /// The changes for one check, on the average; `None` for no check.
    changes: Option<NonZeroUsize>,
}

impl CheckPace {
    pub const NEVER: CheckPace = CheckPace { changes: None };
    pub const AT_EACH_CHANGE: CheckPace = CheckPace {
        changes: Some(NonZeroUsize::MIN),
    };

    /// That of a node to which nobody says it: on regtest, where nodes are tested, each change is followed by a check.
    #[must_use]
    pub fn usual_on(chain: ChainName) -> CheckPace {
        if chain.is_regtest() {
            return CheckPace::AT_EACH_CHANGE;
        }
        CheckPace::NEVER
    }

    /// One check in `changes` changes; 0, or less, for none.
    #[must_use]
    pub fn once_in(changes: i64) -> CheckPace {
        let changes = usize::try_from(changes.max(0)).unwrap_or(usize::MAX);
        CheckPace {
            changes: NonZeroUsize::new(changes.min(MOST_CHANGES_FOR_A_CHECK)),
        }
    }

    /// Whether a check follows the change just made: drawn each time, so that no regular work escapes it.
    #[must_use]
    pub fn is_due(self) -> bool {
        self.changes
            .is_some_and(|changes| random_below(changes.get()) == 0)
    }
}

/// The checks of the chain and of the addresses; the mempool has its own among its options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelfChecks {
    pub block_index: CheckPace,
    pub address_book: CheckPace,
}

/// Stops the node at once when a check of `what` found something broken: nothing more is written, and the log says what it was.
pub fn stop_if_broken<Broken: fmt::Display>(what: &str, checked: Result<(), Broken>) {
    let Err(broken) = checked else {
        return;
    };
    let line = format!("{what} CONSISTENCY CHECK FAILED!!! {broken}");
    log_error!("{line}");
    logging::flush();
    logging::print_error_line(&line);
    std::process::abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    const TO_BE_STOPPED: &str = "BITCOIN2050_TEST_OF_A_BROKEN_CHECK";

    fn checks_in_a_thousand_changes(pace: CheckPace) -> usize {
        (0..1_000).filter(|_change| pace.is_due()).count()
    }

    #[test]
    fn passing_a_check_follows_each_change_or_one_in_so_many() {
        assert_eq!(checks_in_a_thousand_changes(CheckPace::once_in(1)), 1_000);
        let one_in_four = checks_in_a_thousand_changes(CheckPace::once_in(4));
        // Twelve times the usual distance from the average, on each side.
        assert!((85..=415).contains(&one_in_four), "{one_in_four}");
    }

    /// Played by [`breaking_what_does_not_hold_stops_the_program`], in a program of its own.
    #[test]
    fn breaking_the_program_that_is_to_be_stopped() {
        if std::env::var_os(TO_BE_STOPPED).is_some() {
            stop_if_broken("TEST", Err("a thing is missing"));
        }
    }

    /// Nothing runs after it, not even what a program does as it ends: what is kept could be written over with what is broken.
    #[test]
    fn breaking_what_does_not_hold_stops_the_program() {
        let name = "self_check::tests::breaking_the_program_that_is_to_be_stopped";
        let stopped = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(TO_BE_STOPPED, "1")
            .output()
            .unwrap();
        assert!(!stopped.status.success());
        let said = String::from_utf8_lossy(&stopped.stderr);
        let expected = "TEST CONSISTENCY CHECK FAILED!!! a thing is missing";
        assert!(said.contains(expected), "{said}");
    }

    #[test]
    fn breaking_a_number_below_none_asks_for_no_check() {
        for changes in [0, -1, i64::MIN] {
            assert_eq!(CheckPace::once_in(changes), CheckPace::NEVER);
        }
    }

    #[test]
    fn neutral_what_holds_stops_nothing() {
        stop_if_broken("NOTHING", Ok::<(), String>(()));
        assert_eq!(checks_in_a_thousand_changes(CheckPace::NEVER), 0);
    }

    /// The networks that others follow pay for no check; the one where nodes are tested makes them all.
    #[test]
    fn inverse_the_network_says_the_usual_pace() {
        for chain in [ChainName::Mainnet, ChainName::Testnet4, ChainName::Signet] {
            assert_eq!(CheckPace::usual_on(chain), CheckPace::NEVER);
        }
        let on_regtest = CheckPace::usual_on(ChainName::Regtest);
        assert_eq!(on_regtest, CheckPace::AT_EACH_CHANGE);
    }

    #[test]
    fn derived_the_rarest_check_is_one_in_a_million() {
        let rarest = CheckPace::once_in(1_000_000);
        assert_eq!(CheckPace::once_in(i64::MAX), rarest);
        assert_ne!(CheckPace::once_in(999_999), rarest);
    }
}
