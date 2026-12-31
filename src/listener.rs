//! The node's listening sockets: each accepts connections on a thread of its own and hands every
//! accepted socket to the peer pool, which decides whether to keep it.

use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::{fmt, io};

use crate::accept_failures::{ACCEPT_FAILURE_PAUSE, AcceptFailures, AcceptStep};
use crate::accept_wait::{AcceptStop, AcceptWait, AcceptWake, accept_wait};
use crate::clock::Instant;
use crate::connection_limits::DEFAULT_MAX_CONNECTIONS;

/// The listener's name in the log of its failed accepts.
const P2P_LISTENER_NAME: &str = "p2p listener";
/// The backlog asked of `listen`: every system clamps a larger value to its own `SOMAXCONN` (Linux
/// and the BSDs, macOS included), which is what the node asks.
#[cfg(unix)]
const LISTEN_BACKLOG_AT_SYSTEM_MAXIMUM: i32 = i32::MAX;

/// A connection a peer opened to the node.
#[derive(Debug)]
pub struct AcceptedSocket {
    /// The socket, in blocking mode.
    pub stream: TcpStream,
    /// The peer's address.
    pub peer_address: SocketAddr,
    /// The node's address the peer connected to.
    pub local_address: SocketAddr,
    /// Its place among the sockets waiting for the pool, given back once the pool took it (dropped
    /// with the rest of the socket's record): held for its drop alone.
    _waiting_place: WaitingPlace,
}

/// The most accepted sockets that wait for the pool to weigh them: the whole default connection
/// count ([`DEFAULT_MAX_CONNECTIONS`]).
pub const MAX_WAITING_INBOUND_SOCKETS: usize = DEFAULT_MAX_CONNECTIONS as usize;

/// A socket's place among the [`MAX_WAITING_INBOUND_SOCKETS`].
#[derive(Debug)]
struct WaitingPlace(Arc<AtomicUsize>);

impl WaitingPlace {
    /// A place, if one is left among `waiting`.
    fn take(waiting: &Arc<AtomicUsize>) -> Option<WaitingPlace> {
        let taken = waiting.try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < MAX_WAITING_INBOUND_SOCKETS).then_some(count.saturating_add(1))
        });
        taken.ok()?;
        Some(WaitingPlace(Arc::clone(waiting)))
    }
}

impl Drop for WaitingPlace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Why the node could not listen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenError {
    /// The address could not be bound: in use, not the machine's, or not permitted.
    Bind {
        address: SocketAddr,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The bound socket refused to listen.
    Listen {
        address: SocketAddr,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The bound socket could not be configured.
    Configure {
        address: SocketAddr,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
}

impl fmt::Display for ListenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ListenError::Bind { address, kind } => {
                write!(
                    formatter,
                    "unable to bind to {address} on this computer: {kind}"
                )
            }
            ListenError::Listen { address, kind } => {
                write!(
                    formatter,
                    "listening for incoming connections on {address} failed: {kind}"
                )
            }
            ListenError::Configure { address, kind } => {
                write!(
                    formatter,
                    "unable to configure the socket bound to {address}: {kind}"
                )
            }
        }
    }
}

impl std::error::Error for ListenError {}

/// The listening sockets and their threads; dropping it stops them.
#[derive(Debug)]
pub struct Listener {
    local_addresses: Vec<SocketAddr>,
    skipped: Vec<ListenError>,
    accept_failures: Arc<AcceptFailures>,
    /// What wakes each thread for its end.
    stops: Vec<AcceptStop>,
    threads: Vec<JoinHandle<()>>,
}

impl Listener {
    /// Binds every address of `addresses` and starts accepting on each; every accepted socket goes
    /// to `accepted`.
    ///
    /// # Errors
    ///
    /// [`ListenError`] for the first address that could not be bound or configured.
    pub fn bind<HandedOver>(
        addresses: &[SocketAddr],
        accepted: &Sender<HandedOver>,
    ) -> Result<Listener, ListenError>
    where
        HandedOver: From<AcceptedSocket> + Send + 'static,
    {
        let mut bound = Vec::with_capacity(addresses.len());
        let mut skipped = Vec::new();
        for address in addresses {
            match bind_one(*address) {
                Ok(socket) => bound.push(socket),
                Err(error) if is_optional_bind(*address, addresses) => skipped.push(error),
                Err(error) => return Err(error),
            }
        }
        let mut listener = Listener {
            local_addresses: Vec::with_capacity(bound.len()),
            skipped,
            accept_failures: Arc::new(AcceptFailures::new(P2P_LISTENER_NAME)),
            stops: Vec::with_capacity(bound.len()),
            threads: Vec::with_capacity(bound.len()),
        };
        let waiting = Arc::new(AtomicUsize::new(0));
        for (socket, local_address) in bound {
            let (stop, wait) = accept_wait().map_err(|error| ListenError::Configure {
                address: local_address,
                kind: error.kind(),
            })?;
            listener.local_addresses.push(local_address);
            listener.stops.push(stop);
            let context = AcceptContext {
                local_address,
                accepted: accepted.clone(),
                wait,
                accept_failures: Arc::clone(&listener.accept_failures),
                waiting: Arc::clone(&waiting),
            };
            listener.threads.push(thread::spawn(move || {
                accept_until_stopped(&socket, &context);
            }));
        }
        Ok(listener)
    }

    /// The addresses listened on, as bound: a port of 0 given becomes the one the operating system
    /// chose.
    #[must_use]
    pub fn local_addresses(&self) -> &[SocketAddr] {
        &self.local_addresses
    }

    /// The addresses whose failure to bind was tolerated.
    #[must_use]
    pub fn skipped(&self) -> &[ListenError] {
        &self.skipped
    }

    /// Accepts that failed so far, each noted and passed over.
    #[must_use]
    pub fn accept_failure_count(&self) -> u64 {
        self.accept_failures.count()
    }
}

impl Drop for Listener {
    /// Stops every accept thread and waits for it: no socket is accepted after this.
    fn drop(&mut self) {
        self.stops.clear();
        for accept_thread in self.threads.drain(..) {
            // A thread that panicked has nothing left to stop; the panic itself is a defect the
            // tests would have shown.
            accept_thread.join().ok();
        }
    }
}

/// Whether a failure to bind `address` is tolerated: the unspecified IPv6 address, asked beside the
/// unspecified IPv4 address on the same port.
fn is_optional_bind(address: SocketAddr, addresses: &[SocketAddr]) -> bool {
    let IpAddr::V6(ipv6_address) = address.ip() else {
        return false;
    };
    if !ipv6_address.is_unspecified() {
        return false;
    }
    addresses
        .iter()
        .any(|other| other.port() == address.port() && other.ip() == IpAddr::from([0, 0, 0, 0]))
}

/// Opens, binds and listens on `address`, in non-blocking mode, so that `accept` never holds the
/// thread past its stop.
fn bind_one(address: SocketAddr) -> Result<(TcpListener, SocketAddr), ListenError> {
    let configure_error = |error: io::Error| ListenError::Configure {
        address,
        kind: error.kind(),
    };
    let listener = listener_on(address)?;
    listener.set_nonblocking(true).map_err(configure_error)?;
    let local_address = listener.local_addr().map_err(configure_error)?;
    Ok((listener, local_address))
}

/// A socket that listens on `address`. On Windows, what the standard library makes is what the node
/// needs: an IPv6 socket is IPv6-only there, and an address just left can be taken again at once, while
/// asking to reuse it would let another program take it from the node.
#[cfg(windows)]
fn listener_on(address: SocketAddr) -> Result<TcpListener, ListenError> {
    TcpListener::bind(address).map_err(|error| ListenError::Bind {
        address,
        kind: error.kind(),
    })
}

/// A socket that listens on `address`: IPv6-only when it is an IPv6 one, its address reused.
#[cfg(unix)]
fn listener_on(address: SocketAddr) -> Result<TcpListener, ListenError> {
    let configure_error = |error: io::Error| ListenError::Configure {
        address,
        kind: error.kind(),
    };
    let family = match address {
        SocketAddr::V4(_) => rustix::net::AddressFamily::INET,
        SocketAddr::V6(_) => rustix::net::AddressFamily::INET6,
    };
    let socket = rustix::net::socket(
        family,
        rustix::net::SocketType::STREAM,
        Some(rustix::net::ipproto::TCP),
    )
    .map_err(|errno| configure_error(io::Error::from(errno)))?;
    // A program that the node runs, for `-blocknotify` say, would keep the port after it, and the next start would be refused.
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)
        .map_err(|errno| configure_error(io::Error::from(errno)))?;
    // The node goes on without either option when the system refuses it ("continuing anyway"): the
    // bind below says whether the socket is usable.
    rustix::net::sockopt::set_socket_reuseaddr(&socket, true).ok();
    if address.is_ipv6() {
        rustix::net::sockopt::set_ipv6_v6only(&socket, true).ok();
    }
    rustix::net::bind(&socket, &address).map_err(|errno| ListenError::Bind {
        address,
        kind: io::Error::from(errno).kind(),
    })?;
    rustix::net::listen(&socket, LISTEN_BACKLOG_AT_SYSTEM_MAXIMUM).map_err(|errno| {
        ListenError::Listen {
            address,
            kind: io::Error::from(errno).kind(),
        }
    })?;
    Ok(TcpListener::from(socket))
}

/// What an accept thread needs beside its socket.
struct AcceptContext<HandedOver> {
    local_address: SocketAddr,
    accepted: Sender<HandedOver>,
    wait: AcceptWait,
    accept_failures: Arc<AcceptFailures>,
    /// The sockets handed over and not yet taken by the pool, every address together.
    waiting: Arc<AtomicUsize>,
}

/// Accepts until the listener stops or nobody takes the sockets any more.
fn accept_until_stopped<HandedOver: From<AcceptedSocket>>(
    socket: &TcpListener,
    context: &AcceptContext<HandedOver>,
) {
    loop {
        match context.wait.until_connection_or_stop(socket) {
            Ok(AcceptWake::ConnectionWaiting) => {}
            Ok(AcceptWake::Stopped) => return,
            Err(error) => {
                context.accept_failures.take(&error, Instant::now());
                thread::sleep(ACCEPT_FAILURE_PAUSE);
                continue;
            }
        }
        match socket.accept() {
            Ok((stream, peer_address)) => {
                let Some(waiting_place) = WaitingPlace::take(&context.waiting) else {
                    // The pool has not weighed the sockets before: this one closes here.
                    crate::log_debug!(
                        crate::logging::LogCategory::Net,
                        "connection from {peer_address} dropped ({MAX_WAITING_INBOUND_SOCKETS} sockets already wait)"
                    );
                    continue;
                };
                let Some(accepted) = prepare_accepted(stream, peer_address, waiting_place, context)
                else {
                    continue;
                };
                if context.accepted.send(accepted.into()).is_err() {
                    return;
                }
            }
            Err(error) => match context.accept_failures.take(&error, Instant::now()) {
                // The peer left before it was accepted.
                AcceptStep::WaitForConnection => {}
                AcceptStep::PauseAfterFailure => thread::sleep(ACCEPT_FAILURE_PAUSE),
            },
        }
    }
}

/// The accepted socket in blocking mode, with `TCP_NODELAY` tried; `None` when it cannot be put
/// back in blocking mode, which a peer's thread needs.
fn prepare_accepted(
    stream: TcpStream,
    peer_address: SocketAddr,
    waiting_place: WaitingPlace,
    context: &AcceptContext<impl From<AcceptedSocket>>,
) -> Option<AcceptedSocket> {
    if stream.set_nonblocking(false).is_err() {
        context.accept_failures.count_failure();
        return None;
    }
    // The node goes on without `TCP_NODELAY` when it cannot be set ("continuing anyway").
    stream.set_nodelay(true).ok();
    Some(AcceptedSocket {
        stream,
        peer_address,
        local_address: context.local_address,
        _waiting_place: waiting_place,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::mpsc;
    use std::time::Duration;

    #[cfg(unix)]
    use super::bind_one;
    use super::{
        AcceptedSocket, ListenError, Listener, MAX_WAITING_INBOUND_SOCKETS, is_optional_bind,
    };

    fn loopback_any_port() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    /// The port goes with the node: the system closes it in each program that the node runs. None is run here: until it has started, it would hold the
    /// ports of the other tests too.
    #[cfg(unix)]
    #[test]
    fn neutral_a_program_that_the_node_runs_does_not_keep_its_port() {
        let (listener, _address) = bind_one(loopback_any_port()).unwrap();

        let flags = rustix::io::fcntl_getfd(&listener).unwrap();

        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
    }

    #[test]
    fn passing_a_connection_to_the_bound_address_is_handed_over_in_blocking_mode() {
        let (sender, accepted) = mpsc::channel::<AcceptedSocket>();
        let listener = Listener::bind(&[loopback_any_port()], &sender).unwrap();
        let local_address = listener.local_addresses()[0];

        let mut client = TcpStream::connect(local_address).unwrap();
        let mut socket = accepted.recv_timeout(Duration::from_secs(5)).unwrap();
        client.write_all(b"ping").unwrap();
        let mut received = [0_u8; 4];
        socket.stream.read_exact(&mut received).unwrap();

        assert_eq!(&received, b"ping");
        assert_eq!(socket.local_address, local_address);
        assert_eq!(socket.peer_address, client.local_addr().unwrap());
    }

    #[test]
    fn breaking_an_address_already_bound_is_refused_with_its_cause() {
        let (sender, _accepted) = mpsc::channel::<AcceptedSocket>();
        let first = Listener::bind(&[loopback_any_port()], &sender).unwrap();
        let taken = first.local_addresses()[0];

        let refused = Listener::bind(&[taken], &sender).unwrap_err();

        assert_eq!(
            refused,
            ListenError::Bind {
                address: taken,
                kind: std::io::ErrorKind::AddrInUse,
            }
        );
    }

    /// No address given: nothing listens, and nothing is accepted.
    #[test]
    fn neutral_no_address_means_no_listening() {
        let (sender, accepted) = mpsc::channel::<AcceptedSocket>();
        let listener = Listener::bind(&[], &sender).unwrap();

        assert_eq!(listener.local_addresses(), &[] as &[SocketAddr]);
        assert!(accepted.recv_timeout(Duration::from_millis(50)).is_err());
    }

    /// Dropping the listener stops it: the address can be bound again, and a connection to it is
    /// refused.
    #[test]
    fn inverse_dropping_the_listener_frees_its_address() {
        let (sender, _accepted) = mpsc::channel::<AcceptedSocket>();
        let listener = Listener::bind(&[loopback_any_port()], &sender).unwrap();
        let local_address = listener.local_addresses()[0];
        drop(listener);

        let refused = TcpStream::connect_timeout(&local_address, Duration::from_secs(1));
        assert!(refused.is_err());
        let again = Listener::bind(&[local_address], &sender).unwrap();
        assert_eq!(again.local_addresses(), &[local_address]);
    }

    /// Each address listened on gets its own port and hands over its own sockets.
    #[test]
    fn derived_two_addresses_listen_side_by_side() {
        let (sender, accepted) = mpsc::channel::<AcceptedSocket>();
        let listener =
            Listener::bind(&[loopback_any_port(), loopback_any_port()], &sender).unwrap();
        let addresses = listener.local_addresses().to_vec();
        assert_eq!(addresses.len(), 2);
        assert_ne!(addresses[0], addresses[1]);

        let _first = TcpStream::connect(addresses[1]).unwrap();
        let socket = accepted.recv_timeout(Duration::from_secs(5)).unwrap();

        assert_eq!(socket.local_address, addresses[1]);
        assert_eq!(listener.accept_failure_count(), 0);
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// `::` may fail beside `0.0.0.0` on the same port, and only then.
    #[test]
    fn passing_the_ipv6_wildcard_beside_the_ipv4_wildcard_is_optional() {
        let on_any = [address("0.0.0.0:8333"), address("[::]:8333")];

        assert!(is_optional_bind(address("[::]:8333"), &on_any));
        assert!(!is_optional_bind(address("0.0.0.0:8333"), &on_any));
    }

    #[test]
    fn breaking_an_ipv6_address_named_alone_or_on_another_port_must_bind() {
        let other_port = [address("0.0.0.0:8334"), address("[::]:8333")];
        let named = [address("0.0.0.0:8333"), address("[::1]:8333")];

        assert!(!is_optional_bind(address("[::]:8333"), &other_port));
        assert!(!is_optional_bind(
            address("[::]:8333"),
            &[address("[::]:8333")]
        ));
        assert!(!is_optional_bind(address("[::1]:8333"), &named));
    }

    /// An IPv6 socket is IPv6-only, so that `::` and `0.0.0.0` share a port on every system; the
    /// IPv6 loopback stands in for `::`, which the machine's rule forbids binding.
    #[cfg(unix)]
    #[test]
    fn derived_an_ipv6_socket_is_ipv6_only_and_reuses_its_address() {
        let Ok((listener, _)) = bind_one(address("[::1]:0")) else {
            // A system without IPv6: nothing to check here.
            return;
        };

        assert!(rustix::net::sockopt::ipv6_v6only(&listener).unwrap());
        assert!(rustix::net::sockopt::socket_reuseaddr(&listener).unwrap());
        let (ipv4_listener, _) = bind_one(loopback_any_port()).unwrap();
        assert!(rustix::net::sockopt::socket_reuseaddr(&ipv4_listener).unwrap());
    }

    /// How long a refused connection is given to show a byte or its end.
    const REFUSAL_WAIT: Duration = Duration::from_secs(5);

    /// Past the sockets waiting for the pool, a connection is closed at once instead of waiting
    /// with its descriptor; one taken by the pool gives its place back.
    #[test]
    fn breaking_a_connection_past_the_waiting_sockets_is_closed_at_once() {
        crate::test_open_files::make_room_for_many_files();
        let (sender, accepted) = mpsc::channel::<AcceptedSocket>();
        let listener = Listener::bind(&[loopback_any_port()], &sender).unwrap();
        let local_address = listener.local_addresses()[0];
        let mut clients = Vec::with_capacity(MAX_WAITING_INBOUND_SOCKETS);
        let mut waiting = Vec::with_capacity(MAX_WAITING_INBOUND_SOCKETS);
        for _ in 0..MAX_WAITING_INBOUND_SOCKETS {
            clients.push(TcpStream::connect(local_address).unwrap());
            waiting.push(accepted.recv_timeout(REFUSAL_WAIT).unwrap());
        }

        let mut refused = TcpStream::connect(local_address).unwrap();
        refused.set_read_timeout(Some(REFUSAL_WAIT)).unwrap();
        let mut byte = [0_u8; 1];
        let refused_read = refused.read(&mut byte);
        drop(waiting.pop());
        let _admitted = TcpStream::connect(local_address).unwrap();
        let handed_over = accepted.recv_timeout(REFUSAL_WAIT);

        assert_eq!(refused_read.map_err(|error| error.kind()), Ok(0));
        assert!(handed_over.is_ok());
        drop(clients);
    }
}
