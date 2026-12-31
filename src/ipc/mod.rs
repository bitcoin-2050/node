//! The interface mining software connects to over a Unix socket (`-ipcbind`).

pub mod address;
#[cfg(target_os = "linux")]
mod inherited_socket_linux;
mod init;
mod mining;
mod rpc_interface;
pub mod spawned;
mod template;
mod verdicts;
mod waits;

use std::collections::HashMap;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use bitcoin2050_ipc::rpc::server::{
    ConnectionEnd, ConnectionHandle, ServerSettings, serve_connection,
};

use crate::accept_failures::{ACCEPT_FAILURE_PAUSE, AcceptFailures};
use crate::clock::Instant;
use crate::connection_places::{ConnectionPlaces, HeldConnection};
use crate::connection_threads::{ConnectionThread, start_thread};
use crate::logging::LogCategory;
use crate::mempool::service::SharedMempool;
use crate::mining::MiningService;
use crate::rpc::context::RpcContext;
use crate::services::chain_view::PublishedChain;
use crate::services::requests::LocalRequests;
use address::IpcAddress;

/// The name the server threads take after (libmultiprocess names them `<executable>-<pid>/…`).
pub const SERVER_EXECUTABLE_NAME: &str = "bitcoin2050d";
/// The permissions of a Unix socket of the node: its owner alone.
pub(crate) const SOCKET_PERMISSIONS: u32 = 0o700;
/// The connections served at once, each by a thread of its own and by those its client asks for. The reference has no
/// bound; a template provider and a pool open a few.
const MOST_CONNECTIONS: usize = 64;

/// What the IPC objects read and ask: the published chain, the follower, the mining service, the
/// mempool, and the RPC methods for `Rpc.executeRpc`.
#[derive(Debug, Clone)]
pub struct IpcServices {
    /// The chain the follower publishes, and its tip notification.
    pub chain: PublishedChain,
    /// The way to the follower.
    pub requests: LocalRequests,
    /// The template path.
    pub mining: Arc<MiningService>,
    /// The mempool, read for the transactions a client asks.
    pub mempool: Option<SharedMempool>,
    /// The RPC context, for `executeRpc`; none when the node serves no RPC methods.
    pub rpc: Option<Arc<RpcContext>>,
}

/// Why the IPC server did not start.
#[derive(Debug)]
pub struct IpcBindError {
    pub address: String,
    /// What failed.
    pub error: io::Error,
}

impl std::fmt::Display for IpcBindError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Unable to bind to IPC address '{}'. {}",
            self.address, self.error
        )
    }
}

impl std::error::Error for IpcBindError {}

/// The connections being served, to close them at shutdown; each leaves the list when it ends.
#[derive(Debug, Default)]
struct OpenConnections {
    state: Mutex<ConnectionList>,
}

#[derive(Debug, Default)]
struct ConnectionList {
    next_number: u64,
    handles: HashMap<u64, ConnectionHandle>,
}

impl OpenConnections {
    fn lock(&self) -> MutexGuard<'_, ConnectionList> {
        // A poisoned list still holds valid handles.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `handle`; its number, to forget it when the connection ends.
    fn add(&self, handle: ConnectionHandle) -> u64 {
        let mut list = self.lock();
        let number = list.next_number;
        list.next_number = number.wrapping_add(1);
        list.handles.insert(number, handle);
        number
    }

    fn forget(&self, number: u64) {
        self.lock().handles.remove(&number);
    }

    /// Every handle, the list emptied.
    fn take_all(&self) -> Vec<ConnectionHandle> {
        self.lock()
            .handles
            .drain()
            .map(|(_, handle)| handle)
            .collect()
    }
}

/// A connection in its place: until its client calls the node, it is closed for whoever comes when every place is taken.
#[derive(Debug)]
struct ClientInPlace {
    handle: ConnectionHandle,
    has_called: Arc<AtomicBool>,
}

impl HeldConnection for ClientInPlace {
    fn is_silent(&self) -> bool {
        !self.has_called.load(Ordering::Acquire)
    }

    fn close(&self) {
        // A connection that its client closed already leaves its place all the same.
        self.handle.close().ok();
    }
}

/// The places of the connections of every socket.
type ClientPlaces = Arc<ConnectionPlaces<ClientInPlace>>;

/// One socket listened on.
#[derive(Debug)]
struct Listening {
    path: PathBuf,
    accepting: JoinHandle<()>,
}

/// The IPC server: its sockets and their connections.
#[derive(Debug)]
pub struct IpcServer {
    listening: Vec<Listening>,
    is_stopping: Arc<AtomicBool>,
    connections: Arc<OpenConnections>,
    places: ClientPlaces,
}

/// Prepares `path`: its parent directories made, and a socket left there by an earlier run removed
/// (any other file is kept, and the bind then fails).
fn prepare_socket_path(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(path),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn bind_one(address: &IpcAddress) -> io::Result<UnixListener> {
    let path = address.path();
    prepare_socket_path(path)?;
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCKET_PERMISSIONS))?;
    Ok(listener)
}

impl IpcServer {
    /// Listens on every address of `addresses`, serving `services`.
    ///
    /// # Errors
    ///
    /// [`IpcBindError`] for the first address that cannot be listened on; the sockets already bound
    /// are closed.
    pub fn bind(
        addresses: &[IpcAddress],
        services: &Arc<IpcServices>,
    ) -> Result<IpcServer, IpcBindError> {
        let mut server = IpcServer {
            listening: Vec::new(),
            is_stopping: Arc::new(AtomicBool::new(false)),
            connections: Arc::new(OpenConnections::default()),
            places: ConnectionPlaces::new(MOST_CONNECTIONS),
        };
        for address in addresses {
            let bound = bind_one(address)
                .and_then(|listener| server.start_accepting(listener, address, services));
            if let Err(error) = bound {
                server.stop();
                return Err(IpcBindError {
                    address: address.to_string(),
                    error,
                });
            }
        }
        Ok(server)
    }

    fn start_accepting(
        &mut self,
        listener: UnixListener,
        address: &IpcAddress,
        services: &Arc<IpcServices>,
    ) -> io::Result<()> {
        let is_stopping = Arc::clone(&self.is_stopping);
        let served = Served {
            connections: Arc::clone(&self.connections),
            places: Arc::clone(&self.places),
            services: Arc::clone(services),
        };
        let accepting = std::thread::Builder::new()
            .name("ipc-accept".to_owned())
            .spawn(move || accept_connections(&listener, &is_stopping, &served))?;
        crate::log_info!("The programs of this machine reach the node at {address}");
        self.listening.push(Listening {
            path: address.path().to_path_buf(),
            accepting,
        });
        Ok(())
    }

    /// The sockets listened on.
    #[must_use]
    pub fn socket_paths(&self) -> Vec<PathBuf> {
        self.listening
            .iter()
            .map(|listening| listening.path.clone())
            .collect()
    }

    /// Stops listening, and closes every connection (their calls are canceled and their threads end). The files of the sockets
    /// stay, as with other nodes: whoever calls is told that the connection is refused, and the next start takes the place of each.
    pub fn stop(self) {
        self.is_stopping.store(true, Ordering::Release);
        for listening in &self.listening {
            // A connection to itself wakes the accept loop, which then sees the flag; a socket
            // already gone needs no waking.
            UnixStream::connect(&listening.path).ok();
        }
        for handle in self.connections.take_all() {
            // A connection the client already closed needs no closing.
            handle.close().ok();
        }
        for listening in self.listening {
            if listening.accepting.join().is_err() {
                crate::log_warning!("ipc: an accept thread ended by a panic");
            }
        }
    }
}

/// What an accept loop gives each connection: where it is counted, where it is kept to be closed, and what it reads.
struct Served {
    connections: Arc<OpenConnections>,
    places: ClientPlaces,
    services: Arc<IpcServices>,
}

fn accept_connections(listener: &UnixListener, is_stopping: &AtomicBool, served: &Served) {
    let failures = AcceptFailures::new("ipc");
    for stream in listener.incoming() {
        if is_stopping.load(Ordering::Acquire) {
            return;
        }
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                failures.take(&error, Instant::now());
                std::thread::sleep(ACCEPT_FAILURE_PAUSE);
                continue;
            }
        };
        if let Err(error) = start_connection(stream, served) {
            crate::log_warning!("ipc: a connection could not start: {error}");
        }
    }
}

fn start_connection(stream: UnixStream, served: &Served) -> io::Result<()> {
    let Some(place) = served.places.enter() else {
        crate::log_debug!(
            LogCategory::Ipc,
            "ipc: a connection refused, the {MOST_CONNECTIONS} served at once all have a client that called the node"
        );
        return Ok(());
    };
    let has_called = Arc::new(AtomicBool::new(false));
    place.hold(ClientInPlace {
        handle: ConnectionHandle::for_stream(&stream)?,
        has_called: Arc::clone(&has_called),
    });
    let connections = &served.connections;
    let number = connections.add(ConnectionHandle::for_stream(&stream)?);
    let services = Arc::clone(&served.services);
    let bootstrap = Arc::new(init::NodeInit::new(services, has_called));
    let ending = Arc::clone(connections);
    let started = start_thread(ConnectionThread::IpcClient, move || {
        let settings = ServerSettings::new(SERVER_EXECUTABLE_NAME);
        match serve_connection(stream, bootstrap, settings) {
            Ok(ConnectionEnd::ClosedByClient) => {}
            Ok(ConnectionEnd::Fault(reason)) => {
                crate::log_debug!(LogCategory::Ipc, "ipc: connection closed: {reason}");
            }
            Err(error) => crate::log_warning!("ipc: connection failed: {error}"),
        }
        ending.forget(number);
        drop(place);
    });
    if let Err(error) = started {
        connections.forget(number);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;

    use bitcoin2050_ipc::node_client::{ConnectStyle, NodeConnection};

    use super::*;
    use crate::chain::ChainName;

    fn services() -> Arc<IpcServices> {
        Arc::new(IpcServices {
            chain: PublishedChain::new(ChainName::Regtest, None),
            requests: LocalRequests::new(),
            mining: Arc::new(MiningService::new(ChainName::Regtest, None)),
            mempool: None,
            rpc: None,
        })
    }

    /// A short directory: a socket path must fit in 104 bytes.
    struct ShortDirectory {
        path: PathBuf,
    }

    impl ShortDirectory {
        fn new(name: &str) -> ShortDirectory {
            let path =
                crate::test_folders::own_folder().join(format!("ipcu{}{name}", std::process::id()));
            let _stale = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            ShortDirectory { path }
        }
    }

    impl Drop for ShortDirectory {
        fn drop(&mut self) {
            let _left_behind = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn passing_a_socket_is_listened_on_with_the_permissions_then_refuses() {
        let directory = ShortDirectory::new("pass");
        let path = directory.path.join("node.sock");
        let server = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.mode() & 0o777, SOCKET_PERMISSIONS);
        assert_eq!(server.socket_paths(), vec![path.clone()]);
        UnixStream::connect(&path).unwrap();
        server.stop();
        let refused = UnixStream::connect(&path).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn breaking_a_regular_file_at_the_path_is_kept_and_the_bind_refused_with_the_message() {
        let directory = ShortDirectory::new("file");
        let path = directory.path.join("node.sock");
        std::fs::write(&path, b"not a socket").unwrap();
        let refused = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap_err();
        let expected = format!("Unable to bind to IPC address 'unix:{}'. ", path.display());
        assert!(refused.to_string().starts_with(&expected), "{refused}");
        assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
    }

    #[test]
    fn neutral_a_stale_socket_left_by_an_earlier_run_is_replaced() {
        let directory = ShortDirectory::new("stale");
        let path = directory.path.join("node.sock");
        let stale = UnixListener::bind(&path).unwrap();
        drop(stale);
        assert!(path.exists());
        let server = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap();
        UnixStream::connect(&path).unwrap();
        server.stop();
    }

    #[test]
    fn inverse_stop_closes_the_connections_being_served() {
        let directory = ShortDirectory::new("close");
        let path = directory.path.join("node.sock");
        let server = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        // Let the accept loop register the connection before the stop.
        let started = Instant::now();
        while server.connections.lock().handles.is_empty() {
            assert!(started.elapsed() < std::time::Duration::from_secs(30));
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        server.stop();
        let mut received = Vec::new();
        assert_eq!(client.read_to_end(&mut received).unwrap(), 0);
    }

    /// How long a test waits for the server to close a connection.
    const CLOSING_PATIENCE: std::time::Duration = std::time::Duration::from_secs(30);

    /// A connection that says nothing, and waits for what the server sends no longer than [`CLOSING_PATIENCE`].
    fn silent_connection(path: &Path) -> UnixStream {
        let client = UnixStream::connect(path).unwrap();
        // Before the server closes it: macOS refuses to set anything on a socket whose other end is closed.
        client.set_read_timeout(Some(CLOSING_PATIENCE)).unwrap();
        client
    }

    /// Whether the server closed `client`, which then reads its end.
    fn is_closed_by_the_server(client: &mut UnixStream) -> bool {
        let mut received = Vec::new();
        matches!(client.read_to_end(&mut received), Ok(0))
    }

    /// More connections that say nothing than the server holds: each newcomer takes the place of the oldest, whose
    /// thread ends. They do not pile up, one thread each, for as long as they like.
    #[test]
    fn breaking_silent_connections_past_the_bound_leave_their_place_to_the_newcomers() {
        const PAST_THE_BOUND: usize = 5;
        crate::test_open_files::make_room_for_many_files();
        let directory = ShortDirectory::new("silent");
        let path = directory.path.join("node.sock");
        let server = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap();
        let mut silent = Vec::new();
        for _ in 0..MOST_CONNECTIONS + PAST_THE_BOUND {
            silent.push(silent_connection(&path));
        }

        for oldest in silent.iter_mut().take(PAST_THE_BOUND) {
            assert!(is_closed_by_the_server(oldest));
        }
        // The last newcomer takes its place a moment after the one it sent away has read its end.
        let since = Instant::now();
        while server.places.taken_count() < MOST_CONNECTIONS {
            assert!(since.elapsed() < CLOSING_PATIENCE, "a place stays empty");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        assert_eq!(server.places.taken_count(), MOST_CONNECTIONS);
        server.stop();
    }

    /// A client that called the node keeps its place, however many silent connections come after it.
    #[test]
    fn neutral_a_client_that_called_keeps_its_place_among_silent_connections() {
        crate::test_open_files::make_room_for_many_files();
        let directory = ShortDirectory::new("called");
        let path = directory.path.join("node.sock");
        let server = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap();
        let caller = NodeConnection::connect(&path, "test").unwrap();
        let mut silent = Vec::new();
        for _ in 0..MOST_CONNECTIONS {
            silent.push(silent_connection(&path));
        }

        // The caller came first, and it is the first silent connection that leaves.
        assert!(is_closed_by_the_server(&mut silent[0]));

        let echo = caller.make_echo().unwrap();
        assert_eq!(echo.echo("still served").unwrap(), "still served");
        server.stop();
    }

    /// The pause between two bytes of a client that sends them one by one: the server reads each of them alone.
    const BYTE_PAUSE: std::time::Duration = std::time::Duration::from_micros(100);
    /// The start of a call, which announces four words and stops in the middle of the first.
    const BEGUN_CALL: [u8; 12] = [0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0];

    /// Writes what `source` says to `destination`, one byte at a time, until one of them ends.
    fn carry_byte_by_byte(mut source: impl Read, mut destination: impl Write) {
        let mut byte = [0];
        while matches!(source.read(&mut byte), Ok(1)) {
            if destination.write_all(&byte).is_err() {
                return;
            }
            std::thread::sleep(BYTE_PAUSE);
        }
    }

    /// Calls that come one byte at a time are whole once their last byte is there: they are answered as any other.
    #[test]
    fn passing_calls_that_come_byte_by_byte_are_answered() {
        let directory = ShortDirectory::new("bytes");
        let path = directory.path.join("node.sock");
        let server = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap();
        let (client_end, slow_end) = UnixStream::pair().unwrap();
        let server_end = UnixStream::connect(&path).unwrap();
        let calls = (
            slow_end.try_clone().unwrap(),
            server_end.try_clone().unwrap(),
        );
        let carrying_calls = std::thread::spawn(move || carry_byte_by_byte(calls.0, calls.1));
        let carrying_answers = std::thread::spawn(move || {
            let (mut answers, mut to_client) = (server_end, slow_end);
            io::copy(&mut answers, &mut to_client)
        });

        let caller =
            NodeConnection::over(client_end, "slow", ConnectStyle::Libmultiprocess).unwrap();
        let echo = caller.make_echo().unwrap();
        let answer = echo.echo("one byte at a time").unwrap();

        assert_eq!(answer, "one byte at a time");
        drop((echo, caller));
        server.stop();
        carrying_calls.join().unwrap();
        carrying_answers.join().unwrap().ok();
    }

    /// Bytes are not a call: connections that never end the first one leave their places as silent ones do, and a client
    /// that calls is served.
    #[test]
    fn breaking_calls_never_ended_keep_no_place_from_a_client_that_calls() {
        const PAST_THE_BOUND: usize = 5;
        crate::test_open_files::make_room_for_many_files();
        let directory = ShortDirectory::new("begun");
        let path = directory.path.join("node.sock");
        let server = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap();
        let mut begun = Vec::new();
        for _ in 0..MOST_CONNECTIONS + PAST_THE_BOUND {
            let client = silent_connection(&path);
            carry_byte_by_byte(BEGUN_CALL.as_slice(), &client);
            begun.push(client);
        }

        let caller = NodeConnection::connect(&path, "test").unwrap();

        let echo = caller.make_echo().unwrap();
        assert_eq!(echo.echo("served").unwrap(), "served");
        for oldest in begun.iter_mut().take(PAST_THE_BOUND) {
            assert!(is_closed_by_the_server(oldest));
        }
        assert_eq!(server.places.taken_count(), MOST_CONNECTIONS);
        server.stop();
    }

    #[test]
    fn derived_missing_parent_directories_are_made() {
        let directory = ShortDirectory::new("parents");
        let path = directory.path.join("a").join("b").join("n.sock");
        let server = IpcServer::bind(&[IpcAddress::Unix(path.clone())], &services()).unwrap();
        assert!(path.exists());
        server.stop();
    }
}
