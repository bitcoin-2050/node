//! The daemon and the one peer its operator names.

mod support;

use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use support::TestDirectory;

/// Generous on purpose: a loaded machine is slow to start a daemon.
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);

/// Whether a connection comes; it is closed at once.
fn is_dialled(listener: &TcpListener) -> bool {
    let started = Instant::now();
    while started.elapsed() < PATIENCE {
        if listener.accept().is_ok() {
            return true;
        }
        thread::sleep(POLL);
    }
    false
}

/// Over v1 alone: a v2 connection that fails is dialled once more in v1, whatever the daemon does
/// of its named peers.
#[test]
fn breaking_a_named_peer_that_leaves_at_once_is_dialled_again() {
    let directory = TestDirectory::new("named-peer");
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .args(["-regtest", "-listen=0", "-server=0", "-v2transport=0"])
        .arg(format!("-datadir={}", directory.path.display()))
        .arg(format!("-connect={}", listener.local_addr().unwrap()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let dials = [is_dialled(&listener), is_dialled(&listener)];

    daemon.kill().unwrap();
    daemon.wait().unwrap();
    assert_eq!(dials, [true, true]);
}
