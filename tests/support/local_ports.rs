//! Ports for the nodes that a test starts on this computer.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::ops::Range;
use std::sync::Mutex;
use std::time::Duration;

/// Under the ports that macOS and Linux give to who asks for any: a port taken there, given back and
/// then used by a node could meanwhile have gone to the connection of another test.
const PORTS_NEVER_GIVEN: Range<u64> = 15_000..32_000;
const MOST_DRAWS: usize = 1_000;
/// A program that listens on this computer is reached at once. Windows takes two seconds to say that there is none, and each port is
/// asked about twice.
const LONGEST_CALL: Duration = Duration::from_millis(250);

/// The ports drawn, each held by a socket of UDP, which no node uses, until it is given back. Between
/// its draw and its use a port is free for TCP: another program of tests could draw it too.
static PORTS_HELD: Mutex<Vec<UdpSocket>> = Mutex::new(Vec::new());

/// Whether a program listens on `port` of `address`. A computer without IPv6 has nobody there.
///
/// It is asked by a call, and never by listening there: a program that another test starts at that instant may inherit the
/// listener, and keeps the port for as long as it runs. macOS closes a socket at such a start only once it was told to, right
/// after it made it.
fn is_held(address: IpAddr, port: u16) -> bool {
    TcpStream::connect_timeout(&SocketAddr::from((address, port)), LONGEST_CALL).is_ok()
}

/// Holds `port`, unless a program uses it or a test drew it.
fn hold_if_unused(port: u16) -> bool {
    let Ok(holder) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) else {
        return false;
    };
    let is_unused = !is_held(Ipv4Addr::LOCALHOST.into(), port)
        // A node listens on both addresses of this computer, and starts on neither when one of them is taken.
        && !is_held(Ipv6Addr::LOCALHOST.into(), port);
    if is_unused {
        PORTS_HELD.lock().unwrap().push(holder);
    }
    is_unused
}

/// A port that nothing uses, drawn at random, and that no other test draws while this one runs.
pub(crate) fn unused_local_port() -> u16 {
    let port_count = PORTS_NEVER_GIVEN.end - PORTS_NEVER_GIVEN.start;
    for _draw in 0..MOST_DRAWS {
        // Each `RandomState` has keys of its own.
        let drawn = RandomState::new().build_hasher().finish() % port_count;
        let port = u16::try_from(PORTS_NEVER_GIVEN.start + drawn).unwrap();
        if hold_if_unused(port) {
            return port;
        }
    }
    panic!("no port is free on this computer between {PORTS_NEVER_GIVEN:?}");
}

/// `port`, whose node is gone, may be drawn again: a test that starts thousands of nodes would run out of them.
#[allow(
    dead_code,
    reason = "shared by several test programs, each using its own part"
)]
pub(crate) fn give_back(port: u16) {
    let is_another = |holder: &UdpSocket| {
        let held = holder.local_addr();
        held.map_or(true, |held| held.port() != port)
    };
    PORTS_HELD.lock().unwrap().retain(is_another);
}

/// Two such ports that follow each other: a node that listens everywhere takes the next one for Tor.
pub(crate) fn two_unused_local_ports() -> (u16, u16) {
    for _draw in 0..MOST_DRAWS {
        let port = unused_local_port();
        if hold_if_unused(port + 1) {
            return (port, port + 1);
        }
    }
    panic!("no two ports in a row are free on this computer between {PORTS_NEVER_GIVEN:?}");
}
