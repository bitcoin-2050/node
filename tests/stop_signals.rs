//! The signals that stop the node, as the system sends them: alone in this program, which they would
//! end.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use std::sync::mpsc;
use std::time::Duration;

use bitcoin2050::shutdown::{STOP_SIGNALS, StopSignals};

const PATIENCE: Duration = Duration::from_secs(30);

/// Each is answered and the program goes on; twice, as someone in a hurry does.
#[test]
fn passing_each_signal_of_the_system_is_answered() {
    let signals = StopSignals::watch().unwrap();
    let (answers_sender, answers) = mpsc::channel();
    std::thread::spawn(move || {
        signals.answer_each(|signal| answers_sender.send(signal).unwrap());
    });

    for signal in STOP_SIGNALS.into_iter().chain(STOP_SIGNALS) {
        signal_hook::low_level::raise(signal).unwrap();

        assert_eq!(answers.recv_timeout(PATIENCE), Ok(signal));
    }
}
