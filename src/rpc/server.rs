//! The HTTP server of the RPC and REST interfaces.

use std::collections::{HashSet, VecDeque};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use bitcoin2050_p2p::connection::{close_both_sides, close_once_read};
use bitcoin2050_timed_stream::TimedReader;
use serde_json::Value;
use zeroize::Zeroize;

use super::allow_list::AllowList;
use super::allowed_methods::CallRefusal;
use super::auth::{AuthVerdict, RpcCredentials};
use super::call_log::log_call;
use super::context::RpcContext;
use super::guesses::Guesses;
use super::http::{
    ConnectionAfterReply, HttpMethod, HttpParseError, HttpReply, HttpRequest, HttpStatus,
    RequestConnection, RequestParser, serialize_reply,
};
use super::json::Json;
use super::params::wipe_texts;
use super::places::{ConnectionPlace, ConnectionPlaces};
use super::protocol::{
    JsonRpcVersion, RpcCall, RpcError, RpcErrorCode, legacy_error_status, parse_call, reply_object,
};
use super::raw_transaction::repeated_output_text;
use super::table::MethodTable;
use super::waiting_room::{
    Asking, Attendant, Heard, MAX_BODY_BYTES_BEFORE_A_PASSWORD, MOST_OPEN_FOR_THE_ROOM, Visitor,
    WaitingRoom, most_waiting_within,
};
use crate::accept_failures::{ACCEPT_FAILURE_PAUSE, AcceptFailures};
use crate::clock::Instant;
use crate::connection_threads::{ConnectionThread, start_thread};
use crate::file_descriptors::current_file_descriptor_limit;
use crate::logging::LogCategory;
use crate::rest;
use crate::tools::univalue::JsonValue;

/// The threads that answer calls.
pub const DEFAULT_WORKER_THREADS: usize = 16;
/// The calls that may wait for a thread; one more is refused.
pub const DEFAULT_WORK_QUEUE_DEPTH: usize = 64;
/// How long a client may say nothing.
pub const DEFAULT_SILENCE_LIMIT: SilenceLimit = SilenceLimit::After(Duration::from_secs(30));
/// Connections served at once ([`super::places`]), unless the operator says otherwise. The single I/O thread has no such bound; the
/// node's thread per connection does, so that a flood of connections cannot exhaust threads.
pub const DEFAULT_CONNECTION_COUNT: usize = 16;
/// The threads of those who did not finish asking yet, or who wait with a password. The callers without one, and those who leave, have threads of their own
/// below: however many they are, they take none of these.
const THREADS_OF_THE_NEWCOMERS: usize = 128;
/// The callers without a password who wait while others read their answers. One more is told to come back: they would take every thread otherwise.
const MOST_WAITING_FOR_AN_ANSWER: usize = 64;
/// The threads that wait at once until a client has read its last answer. One more closes its connection at once: whoever never closes his would take them all.
const THREADS_OF_THE_LAST_ANSWERS: usize = 32;
/// The threads of connections beside those of the places for a password, where the strangers have as many places as by default.
const THREADS_WITHOUT_A_PLACE: usize = THREADS_OF_THE_NEWCOMERS
    + MOST_WAITING_FOR_AN_ANSWER
    + THREADS_OF_THE_LAST_ANSWERS
    + DEFAULT_CONNECTION_COUNT;
/// The threads more for those who asked for something whole from the waiting room: a flood of newcomers does not take theirs.
const THREADS_OF_THE_HEARD: usize = 32;
/// The files open at most for the connections beside those served with a password, where the strangers have as many places as by default: one for each, and
/// the second handle of each stranger who has a place.
pub const MOST_CONNECTIONS_WITHOUT_A_PLACE: usize = THREADS_WITHOUT_A_PLACE
    + THREADS_OF_THE_HEARD
    + MOST_OPEN_FOR_THE_ROOM
    + DEFAULT_CONNECTION_COUNT;
/// The files of one stranger who has a place: his connection, and the second handle that closes it from another thread.
const FILES_OF_A_STRANGER_IN_PLACE: usize = 2;
/// How long one who is told that no place was free may leave it unread: nobody would take his thread back.
const TIME_TO_TAKE_A_REFUSAL: Duration = Duration::from_secs(1);
/// The callers that the system keeps until the server takes them, or as many as it allows: its own bound on Linux, 128 on macOS, and on Windows what the
/// standard library asked for, since a second call changes nothing there.
const CALLERS_AT_THE_DOOR: i32 = 4_096;
/// How often a new client, when there is no more thread, looks whether the server stops: one ends before long otherwise, and he waits for it.
const WAIT_FOR_A_THREAD: Duration = Duration::from_secs(2);
/// How long a client has a thread to finish asking while others are many. Most ask right behind their connection, and their answer waits for nobody.
const TIME_TO_ASK: Duration = Duration::from_millis(100);
/// How often a client that has a thread longer, since others are few, looks whether they are still few.
const LOOK_AT_THE_CROWD: Duration = Duration::from_millis(250);
/// How long a client waits without a word in a crowd where clients may be silent for ever.
const LONGEST_SILENCE_IN_A_CROWD: Duration = Duration::from_secs(30);
/// The pause before answering a wrong password.
const WRONG_PASSWORD_PAUSE: Duration = Duration::from_millis(250);
const AUTHENTICATE_CHALLENGE: &str = "Basic realm=\"jsonrpc\"";
/// Bytes read from a socket at once.
const READ_CHUNK_BYTES: usize = 64 * 1024;
/// How often an idle worker looks at the stop flag, besides being woken by a job.
const IDLE_WORKER_STOP_CHECK: Duration = Duration::from_millis(50);
/// The RPC server's name in the log of its failed accepts and of the threads it could not start.
const RPC_LISTENER_NAME: &str = "rpc server";
/// How long the stop's own connection, which wakes the accept loop, may take.
const STOP_WAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether the REST interface is served (`-rest`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestInterface {
    /// `/rest/` answers.
    Enabled,
    /// `/rest/` is not found, as without `-rest`.
    Disabled,
}

/// How long a client may say nothing, or leave its answer unread, before its connection is closed (`-rpcservertimeout`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SilenceLimit {
    After(Duration),
    /// For ever.
    Never,
}

impl SilenceLimit {
    /// The limit written as a number of seconds: 0 or less is none.
    #[must_use]
    pub fn of_seconds(seconds: i64) -> SilenceLimit {
        match u64::try_from(seconds) {
            Ok(0) | Err(_) => SilenceLimit::Never,
            Ok(seconds) => SilenceLimit::After(Duration::from_secs(seconds)),
        }
    }

    /// What a socket is told: a duration of zero is refused there.
    const fn of_a_socket(self) -> Option<Duration> {
        match self {
            SilenceLimit::After(duration) => Some(duration),
            SilenceLimit::Never => None,
        }
    }

    /// The same where clients wait for the places of others.
    fn in_a_crowd(self) -> Duration {
        self.of_a_socket().unwrap_or(LONGEST_SILENCE_IN_A_CROWD)
    }
}

/// How the server runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerSettings {
    /// The port on 127.0.0.1 (`-rpcport`); 0 lets the system choose (tests).
    pub port: u16,
    /// Worker threads (`-rpcthreads`).
    pub worker_threads: usize,
    /// Requests waiting for a worker at most (`-rpcworkqueue`).
    pub work_queue_depth: usize,
    /// Connections served at once (`-rpcmaxconnections`).
    pub connection_count: usize,
    pub silence_limit: SilenceLimit,
    /// Whether `/rest/` is served.
    pub rest: RestInterface,
}

impl ServerSettings {
    /// The defaults on `port`.
    #[must_use]
    pub fn with_port(port: u16, rest: RestInterface) -> ServerSettings {
        ServerSettings {
            port,
            worker_threads: DEFAULT_WORKER_THREADS,
            work_queue_depth: DEFAULT_WORK_QUEUE_DEPTH,
            connection_count: DEFAULT_CONNECTION_COUNT,
            silence_limit: DEFAULT_SILENCE_LIMIT,
            rest,
        }
    }

    /// The connections served at once with a password, and as many without one.
    fn place_count(&self) -> usize {
        self.connection_count.max(1)
    }

    fn places_without_a_password(&self) -> ConnectionPlaces {
        ConnectionPlaces::where_answers_are_read(self.place_count(), MOST_WAITING_FOR_AN_ANSWER)
    }
}

/// The files that the strangers open at most past [`MOST_CONNECTIONS_WITHOUT_A_PLACE`], where they have `place_count` places.
#[must_use]
pub const fn more_files_of_the_strangers(place_count: usize) -> usize {
    places_past_the_default(place_count).saturating_mul(FILES_OF_A_STRANGER_IN_PLACE)
}

/// The places of the strangers that [`THREADS_WITHOUT_A_PLACE`] does not count.
const fn places_past_the_default(place_count: usize) -> usize {
    place_count.saturating_sub(DEFAULT_CONNECTION_COUNT)
}

/// What every worker reads.
struct Shared {
    context: Arc<RpcContext>,
    credentials: RpcCredentials,
    table: MethodTable,
    settings: ServerSettings,
    queue: WorkQueue,
    is_stopping: AtomicBool,
    /// The threads of the connections, those that end included.
    connection_threads: AtomicUsize,
    /// Told when one of them ends.
    thread_ended: (Mutex<()>, Condvar),
    places: ConnectionPlaces,
    /// Those of the callers who give no password: they keep nobody else waiting, and nobody cuts their answers.
    places_without_a_password: ConnectionPlaces,
    /// The threads that wait until a client has read its last answer.
    closing_threads: AtomicUsize,
    /// Where those wait who have not finished asking, when they are many.
    waiting_room: WaitingRoom,
    guesses: Guesses,
    /// The failed accepts, counted and logged ([`crate::accept_failures`]).
    accept_failures: AcceptFailures,
    /// The clients let in (`-rpcallowip`).
    allow_list: AllowList,
}

impl Shared {
    /// Whether the connections have more threads than places: those who have not finished asking then give theirs back.
    fn is_crowded(&self) -> bool {
        self.connection_threads.load(Ordering::Acquire) > self.settings.place_count()
    }

    /// The threads at most of the connections that do not come from the waiting room.
    fn most_threads(&self) -> usize {
        let place_count = self.settings.place_count();
        place_count
            .saturating_add(THREADS_WITHOUT_A_PLACE)
            .saturating_add(places_past_the_default(place_count))
    }
}

/// A request waiting for a worker, and where its reply goes.
struct Job {
    request: HttpRequest,
    reply: Sender<HttpReply>,
}

/// The bounded queue between the connections and the workers.
struct WorkQueue {
    work: Mutex<Work>,
    /// Told when a job waits, when a place is free, and at the stop.
    changed: Condvar,
    depth: usize,
    /// How many requests are answered at once (`-rpcthreads`).
    places: usize,
}

#[derive(Default)]
struct Work {
    /// The requests that wait for a place.
    jobs: VecDeque<Job>,
    /// The requests being answered, by the workers or by the threads of their connections.
    busy_places: usize,
}

/// A place among the requests answered at once, given back when it is dropped, whatever ends the answer.
struct Place<'queue>(&'queue WorkQueue);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut work = self.0.lock();
        work.busy_places = work.busy_places.saturating_sub(1);
        let is_awaited = !work.jobs.is_empty() || work.busy_places == 0;
        drop(work);
        if is_awaited {
            self.0.changed.notify_all();
        }
    }
}

impl WorkQueue {
    fn lock(&self) -> MutexGuard<'_, Work> {
        self.work.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for the thread of a connection to answer its request itself: handing it to a worker would wake two threads,
    /// tens of microseconds that a miner waits. `None` when requests wait already, or every place is taken.
    fn take_place(&self, is_stopping: &AtomicBool) -> Option<Place<'_>> {
        let mut work = self.lock();
        let is_free = work.jobs.is_empty() && work.busy_places < self.places;
        if !is_free || is_stopping.load(Ordering::Acquire) {
            return None;
        }
        work.busy_places += 1;
        Some(Place(self))
    }

    /// Queues `job`, or gives it back when the queue is full.
    fn submit(&self, job: Job) -> Result<(), Job> {
        let mut work = self.lock();
        if work.jobs.len() >= self.depth {
            return Err(job);
        }
        work.jobs.push_back(job);
        drop(work);
        self.changed.notify_one();
        Ok(())
    }

    /// The next job, with its place, or `None` once stopping and empty.
    fn take(&self, is_stopping: &AtomicBool) -> Option<(Job, Place<'_>)> {
        let mut work = self.lock();
        loop {
            if work.busy_places < self.places
                && let Some(job) = work.jobs.pop_front()
            {
                work.busy_places += 1;
                return Some((job, Place(self)));
            }
            // At the stop, the last request answered by a connection's own thread is waited for too.
            let is_over = work.jobs.is_empty() && work.busy_places == 0;
            if is_over && is_stopping.load(Ordering::Acquire) {
                return None;
            }
            let (next, _timed_out) = self
                .changed
                .wait_timeout(work, IDLE_WORKER_STOP_CHECK)
                .unwrap_or_else(PoisonError::into_inner);
            work = next;
        }
    }
}

/// The running server.
pub struct RpcServer {
    local_address: SocketAddr,
    /// Every address listened on, each woken at the stop.
    listen_addresses: Vec<SocketAddr>,
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    /// One accept loop per address listened on.
    accept_threads: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for RpcServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RpcServer")
            .field("local_address", &self.local_address)
            .finish_non_exhaustive()
    }
}

/// The RPC's listener, bound before its credentials exist
#[derive(Debug)]
pub struct BoundRpc {
    listeners: Vec<TcpListener>,
    local_address: SocketAddr,
    settings: ServerSettings,
    allow_list: AllowList,
}

/// Where the server listens and whom it lets in (`-rpcbind`, `-rpcallowip`,
/// [`crate::rpc::allow_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenRules {
    /// The addresses listened on: those that cannot be bound are left out.
    pub addresses: Vec<SocketAddr>,
    /// What becomes of one that another program holds.
    pub taken: TakenAddress,
    /// The clients let in.
    pub allow_list: AllowList,
}

/// What becomes of an address of the server that another program holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakenAddress {
    /// The server does not start: the programs of this computer call one of its two addresses or the other, and whoever holds one of them would be given
    /// the password.
    Refused,
    /// It is left out, as any that cannot be bound: the operator named the addresses.
    LeftOut,
}

/// Why the server listens nowhere.
#[derive(Debug)]
pub enum RpcBindError {
    /// Another program holds this address, which the commands of this computer go to.
    HeldByAnother(SocketAddr),
    /// No address could be bound: the last refusal.
    Refused(std::io::Error),
}

impl std::fmt::Display for RpcBindError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcBindError::HeldByAnother(address) => write!(
                formatter,
                "another program already listens on {address}, a second node maybe: the commands meant for this node would go to it, with the password that opens its wallets. Stop that program, or give this node a port of its own with -rpcport, or its addresses with -rpcbind and -rpcallowip"
            ),
            RpcBindError::Refused(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for RpcBindError {}

impl ListenRules {
    /// 127.0.0.1 at `port`, the loopback clients only: the server's rule before the options.
    #[must_use]
    pub fn loopback(port: u16) -> ListenRules {
        ListenRules {
            addresses: vec![SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))],
            taken: TakenAddress::LeftOut,
            allow_list: AllowList::loopback_only(),
        }
    }
}

impl BoundRpc {
    /// Where it listens.
    #[must_use]
    pub fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    /// Starts serving `context` to the users of `credentials`.
    #[must_use]
    pub fn start(self, credentials: RpcCredentials, context: Arc<RpcContext>) -> RpcServer {
        let BoundRpc {
            listeners,
            local_address,
            settings,
            allow_list,
        } = self;
        let (waiting_room, attendant) = WaitingRoom::open(
            most_waiting_within(current_file_descriptor_limit()),
            settings.silence_limit.in_a_crowd(),
        );
        let shared = Arc::new(Shared {
            context,
            credentials,
            table: MethodTable::standard(),
            settings,
            queue: WorkQueue {
                work: Mutex::new(Work::default()),
                changed: Condvar::new(),
                depth: settings.work_queue_depth.max(1),
                places: settings.worker_threads.max(1),
            },
            is_stopping: AtomicBool::new(false),
            connection_threads: AtomicUsize::new(0),
            thread_ended: (Mutex::new(()), Condvar::new()),
            places: ConnectionPlaces::new(settings.place_count()),
            places_without_a_password: settings.places_without_a_password(),
            closing_threads: AtomicUsize::new(0),
            waiting_room,
            guesses: Guesses::slowed_by(WRONG_PASSWORD_PAUSE),
            accept_failures: AcceptFailures::new(RPC_LISTENER_NAME),
            allow_list,
        });
        let mut threads = Vec::with_capacity(settings.worker_threads.saturating_add(1));
        let room_shared = Arc::clone(&shared);
        threads.push(thread::spawn(move || {
            listen_to_those_who_wait(attendant, &room_shared);
        }));
        for _ in 0..settings.worker_threads.max(1) {
            let worker_shared = Arc::clone(&shared);
            threads.push(thread::spawn(move || run_worker(&worker_shared)));
        }
        let mut listen_addresses = Vec::with_capacity(listeners.len());
        let mut accept_threads = Vec::with_capacity(listeners.len());
        for listener in listeners {
            if let Ok(address) = listener.local_addr() {
                listen_addresses.push(address);
            }
            let accept_shared = Arc::clone(&shared);
            accept_threads.push(thread::spawn(move || {
                accept_connections(&listener, &accept_shared);
            }));
        }
        RpcServer {
            local_address,
            listen_addresses,
            shared,
            threads,
            accept_threads,
        }
    }
}

/// Has the system keep more callers waiting at the door than the standard library asks for. One who finds no room there calls again a second later, then
/// three: a burst of strangers would make the owner wait for that long.
fn lengthen_the_queue_of(listener: &TcpListener) {
    if let Err(refusal) = rustix::net::listen(listener, CALLERS_AT_THE_DOOR) {
        crate::log_debug!(
            LogCategory::Http,
            "the queue of {RPC_LISTENER_NAME} keeps its usual length: {refusal}"
        );
    }
}

impl RpcServer {
    /// Binds 127.0.0.1 at `settings.port`, not serving yet.
    ///
    /// # Errors
    ///
    /// The bind's error (a port in use).
    pub fn bind(settings: ServerSettings) -> std::io::Result<BoundRpc> {
        let bound = RpcServer::bind_with(settings, ListenRules::loopback(settings.port));
        bound.map_err(|refusal| match refusal {
            RpcBindError::HeldByAnother(_) => std::io::ErrorKind::AddrInUse.into(),
            RpcBindError::Refused(error) => error,
        })
    }

    /// Binds each address of `rules`, not serving yet: an address that cannot be bound is left out
    /// with the warning, as long as one is bound (`HTTPBindAddresses`), unless `rules` refuse one that another program holds.
    ///
    /// # Errors
    ///
    /// [`RpcBindError`].
    pub fn bind_with(
        settings: ServerSettings,
        rules: ListenRules,
    ) -> Result<BoundRpc, RpcBindError> {
        let mut listeners = Vec::with_capacity(rules.addresses.len());
        let mut last_failure = None;
        for address in &rules.addresses {
            match TcpListener::bind(address) {
                Ok(listener) => {
                    lengthen_the_queue_of(&listener);
                    listeners.push(listener);
                }
                Err(failure) => {
                    crate::log_warning!(
                        "Binding RPC on address {} port {} failed.",
                        address.ip(),
                        address.port()
                    );
                    let is_held = failure.kind() == std::io::ErrorKind::AddrInUse;
                    if is_held && rules.taken == TakenAddress::Refused {
                        return Err(RpcBindError::HeldByAnother(*address));
                    }
                    last_failure = Some(failure);
                }
            }
        }
        let Some(first) = listeners.first() else {
            return Err(RpcBindError::Refused(last_failure.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "no RPC address to bind")
            })));
        };
        let local_address = first.local_addr().map_err(RpcBindError::Refused)?;
        Ok(BoundRpc {
            listeners,
            local_address,
            settings,
            allow_list: rules.allow_list,
        })
    }

    /// Binds 127.0.0.1 at `settings.port` and starts serving `context` to the users of
    /// `credentials`.
    ///
    /// # Errors
    ///
    /// The bind's error (a port in use).
    pub fn start(
        settings: ServerSettings,
        credentials: RpcCredentials,
        context: Arc<RpcContext>,
    ) -> std::io::Result<RpcServer> {
        Ok(RpcServer::bind(settings)?.start(credentials, context))
    }

    /// Where it listens.
    #[must_use]
    pub fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    /// Stops accepting, lets the workers finish the queue, and waits for them. The accept loop
    /// waits on its listener: a connection of the stop's own wakes it to see the stop.
    pub fn stop(self) {
        self.shared.is_stopping.store(true, Ordering::Release);
        self.shared.context.chain.announce_shutdown();
        self.shared.queue.changed.notify_all();
        self.shared.waiting_room.close();
        for handle in self.threads {
            // A worker that panicked has nothing left to finish.
            handle.join().ok();
        }
        for (address, accept_loop) in self.listen_addresses.iter().zip(self.accept_threads) {
            // An accept loop never woken (its address refused the stop's connection) is left to end
            // with the process rather than waited for forever.
            let is_woken = TcpStream::connect_timeout(address, STOP_WAKE_TIMEOUT).is_ok();
            if is_woken {
                // A loop that panicked has nothing left to finish.
                accept_loop.join().ok();
            }
        }
    }
}

/// A thread counted among those of the connections until it ends, even on a panic: it answers requests itself.
struct RunningConnection {
    shared: Arc<Shared>,
    is_counted: bool,
}

impl RunningConnection {
    /// Counts one more. When there are as many as may be, waits for one to end: a client who is closed unread may be the owner, and those who come after
    /// him wait in the queue of the system meanwhile. `None` when none ended in time.
    fn counted(shared: &Arc<Shared>) -> Option<RunningConnection> {
        RunningConnection::counted_within(shared, shared.most_threads(), WAIT_FOR_A_THREAD)
    }

    /// Counts one more for a client that has asked for something whole, if there is one at once.
    fn counted_for_the_heard(shared: &Arc<Shared>) -> Option<RunningConnection> {
        let most_threads = shared.most_threads().saturating_add(THREADS_OF_THE_HEARD);
        RunningConnection::counted_within(shared, most_threads, Duration::ZERO)
    }

    fn counted_within(
        shared: &Arc<Shared>,
        most_threads: usize,
        patience: Duration,
    ) -> Option<RunningConnection> {
        let (lock, thread_ended) = &shared.thread_ended;
        let is_full =
            |(): &mut ()| shared.connection_threads.load(Ordering::Acquire) >= most_threads;
        let alone = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (_alone, waited) = thread_ended
            .wait_timeout_while(alone, patience, is_full)
            .unwrap_or_else(PoisonError::into_inner);
        if waited.timed_out() {
            return None;
        }
        shared.connection_threads.fetch_add(1, Ordering::AcqRel);
        Some(RunningConnection {
            shared: Arc::clone(shared),
            is_counted: true,
        })
    }

    /// Has `visitor` wait elsewhere and counts his thread out, while there are more threads than places: one at a time, so that as many stay as there are
    /// places. Both are given back otherwise, or when too many are on their way to the waiting room.
    fn end_in_a_crowd(mut self, visitor: Visitor) -> Result<(), (RunningConnection, Box<Visitor>)> {
        let shared = Arc::clone(&self.shared);
        let (lock, thread_ended) = &shared.thread_ended;
        let alone = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if !shared.is_crowded() {
            return Err((self, Box::new(visitor)));
        }
        if let Err(visitor) = shared.waiting_room.let_in_at_once(visitor) {
            return Err((self, visitor));
        }
        shared.connection_threads.fetch_sub(1, Ordering::AcqRel);
        self.is_counted = false;
        drop(alone);
        thread_ended.notify_one();
        Ok(())
    }
}

impl Drop for RunningConnection {
    fn drop(&mut self) {
        if !self.is_counted {
            return;
        }
        let (lock, thread_ended) = &self.shared.thread_ended;
        let _alone = lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.shared
            .connection_threads
            .fetch_sub(1, Ordering::AcqRel);
        thread_ended.notify_one();
    }
}

/// Accepts each connection as it comes, waiting on the listener.
fn accept_connections(listener: &TcpListener, shared: &Arc<Shared>) {
    loop {
        let accepted = listener.accept();
        if shared.is_stopping.load(Ordering::Acquire) {
            return;
        }
        let stream = match accepted {
            Ok((stream, peer)) => {
                if !shared.allow_list.allows(peer.ip()) {
                    // The node closes a client outside the allow list at once, with this line.
                    crate::log_debug!(
                        LogCategory::Http,
                        "HTTP request from {} rejected: Client network is not allowed RPC access",
                        peer.ip()
                    );
                    drop(stream);
                    continue;
                }
                stream
            }
            Err(failure) => {
                // The listener blocks: every error is a failure, and the loop pauses.
                let _step = shared.accept_failures.take(&failure, Instant::now());
                thread::sleep(ACCEPT_FAILURE_PAUSE);
                continue;
            }
        };
        let Some(running) = thread_for_a_newcomer(shared) else {
            return;
        };
        serve_on_a_thread(Box::new(Visitor::just_came(stream)), running);
    }
}

/// A thread for who just came, once there is one; `None` at the stop.
fn thread_for_a_newcomer(shared: &Arc<Shared>) -> Option<RunningConnection> {
    while !shared.is_stopping.load(Ordering::Acquire) {
        let running = RunningConnection::counted(shared);
        if running.is_some() {
            return running;
        }
    }
    None
}

fn serve_on_a_thread(visitor: Box<Visitor>, running: RunningConnection) {
    let spawned = start_thread(ConnectionThread::RpcClient, move || {
        serve_connection(*visitor, running);
    });
    if let Err(spawn_error) = spawned {
        // The system gave no thread: the connection is closed with its closure, and its place
        // given back, rather than the thread of the others dying on a panic.
        crate::log_warning!("{RPC_LISTENER_NAME}: no thread for a connection: {spawn_error}");
    }
}

/// Gives a thread again to whoever, in the waiting room, has asked for something whole.
fn listen_to_those_who_wait(attendant: Attendant, shared: &Arc<Shared>) {
    attendant.listen(|visitor| {
        let Some(running) = RunningConnection::counted_for_the_heard(shared) else {
            return Err(visitor);
        };
        serve_on_a_thread(visitor, running);
        Ok(())
    });
}

fn run_worker(shared: &Shared) {
    while let Some((job, place)) = shared.queue.take(&shared.is_stopping) {
        let reply = answer(shared, &job.request);
        drop(place);
        // A connection gone meanwhile no longer needs its reply.
        job.reply.send(reply).ok();
    }
}

fn answer(shared: &Shared, request: &HttpRequest) -> HttpReply {
    answer_request(
        &shared.context,
        &shared.credentials,
        &shared.table,
        shared.settings.rest,
        request,
    )
}

/// Answers `request` on this very thread when a place is free, or by a worker, in its turn.
fn answer_in_a_place(shared: &Shared, request: HttpRequest) -> HttpReply {
    if let Some(_place) = shared.queue.take_place(&shared.is_stopping) {
        return answer(shared, &request);
    }
    let (reply_sender, reply_receiver): (Sender<HttpReply>, Receiver<HttpReply>) = mpsc::channel();
    let job = Job {
        request,
        reply: reply_sender,
    };
    match shared.queue.submit(job) {
        Ok(()) => reply_receiver.recv().unwrap_or_else(|_worker_gone| {
            HttpReply::no_store_error(
                HttpStatus::ServiceUnavailable,
                "Request rejected during server shutdown",
            )
        }),
        Err(_full) => {
            HttpReply::no_store_error(HttpStatus::ServiceUnavailable, "Work queue depth exceeded")
        }
    }
}

/// What becomes of a connection once its client was listened to, or answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextStep {
    /// The client asked for something.
    Answer,
    /// The client may ask for more, and has no place.
    Listen,
    /// Others need the thread of a client that has not finished asking.
    LeaveTheThread,
    Close,
}

/// Answers one client, then leaves it the time to read its last answer: a request is refused before
/// its end is read, and closed at once, the connection would be cut under a client still sending.
///
/// It takes a place only once it asked for something: one that says nothing yet keeps nobody waiting.
fn serve_connection(mut visitor: Visitor, mut running: RunningConnection) {
    let silence_limit = running.shared.settings.silence_limit;
    if let Err(refusal) = write_within(&visitor.stream, silence_limit) {
        crate::log_debug!(
            LogCategory::Http,
            "the connection of an RPC client is closed, its socket cannot be set: {refusal}"
        );
        return;
    }
    let mut chunk = vec![0_u8; READ_CHUNK_BYTES];
    let mut next_step = NextStep::Listen;
    loop {
        next_step = match next_step {
            NextStep::Listen => listen_to(&mut visitor, &running.shared, &mut chunk),
            NextStep::Answer => answer_in_turn(&mut visitor, &running.shared, &mut chunk),
            NextStep::LeaveTheThread => match running.end_in_a_crowd(visitor) {
                Ok(()) => return,
                Err((still_running, still_here)) => {
                    running = still_running;
                    visitor = *still_here;
                    NextStep::Listen
                }
            },
            NextStep::Close => break,
        };
    }
    close_after_the_last_answer(&visitor.stream, &running.shared);
}

fn close_after_the_last_answer(stream: &TcpStream, shared: &Shared) {
    let closing_before = shared.closing_threads.fetch_add(1, Ordering::AcqRel);
    let closed = if closing_before < THREADS_OF_THE_LAST_ANSWERS {
        close_once_read(stream)
    } else {
        close_both_sides(stream)
    };
    // The client may have closed first.
    closed.ok();
    shared.closing_threads.fetch_sub(1, Ordering::AcqRel);
}

/// Listens to a client without a place until it has asked for something, or others need its thread.
fn listen_to(visitor: &mut Visitor, shared: &Shared, chunk: &mut [u8]) -> NextStep {
    let began_at = Instant::now();
    let longest_silence = shared.settings.silence_limit.of_a_socket();
    let mut reader = TimedReader::new(&visitor.stream);
    while visitor.asking.is_unfinished() {
        let time_to_ask = TIME_TO_ASK.saturating_sub(began_at.elapsed());
        if time_to_ask.is_zero() && shared.is_crowded() {
            return NextStep::LeaveTheThread;
        }
        let next_look = if time_to_ask.is_zero() {
            LOOK_AT_THE_CROWD
        } else {
            time_to_ask
        };
        match reader.read_within(chunk, next_look) {
            Ok(0) => return NextStep::Close,
            Ok(read_bytes) => visitor.asking.take_in(chunk, read_bytes),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_gone) => return NextStep::Close,
        }
        if longest_silence.is_some_and(|longest| visitor.asking.silence() >= longest) {
            return NextStep::Close;
        }
    }
    NextStep::Answer
}

/// Answers what the client asked, once it has a place.
fn answer_in_turn(visitor: &mut Visitor, shared: &Shared, chunk: &mut [u8]) -> NextStep {
    let (places, patience) = if visitor.asking.gives_a_password() {
        let patience = shared.settings.silence_limit.of_a_socket();
        (&shared.places, patience)
    } else {
        (&shared.places_without_a_password, None)
    };
    let place = match places.enter_in_turn(&visitor.stream, patience) {
        Ok(Some(place)) => place,
        Ok(None) => {
            tell_that_no_place_was_free(visitor);
            return NextStep::Close;
        }
        Err(refusal) => {
            crate::log_debug!(
                LogCategory::Http,
                "the connection of an RPC client is closed, its socket has no second handle: {refusal}"
            );
            return NextStep::Close;
        }
    };
    answer_requests(&visitor.stream, &mut visitor.asking, shared, &place, chunk)
}

/// The call was not begun: whoever made it may make it again.
fn tell_that_no_place_was_free(visitor: &Visitor) {
    let mut stream = &visitor.stream;
    let reply =
        HttpReply::no_store_error(HttpStatus::ServiceUnavailable, "Work queue depth exceeded");
    let connection = RequestConnection::closing(visitor.asking.version());
    let (bytes, _after) = serialize_reply(&reply, connection, SystemTime::now());
    log_reply(stream, reply.status, bytes.len());
    // Whoever left, or reads nothing, misses nothing.
    stream
        .set_write_timeout(Some(TIME_TO_TAKE_A_REFUSAL))
        .and_then(|()| stream.write_all(&bytes))
        .ok();
}

/// Writes the replies to the requests of one connection, and reads the next ones of a known user, until the client closes, a reply
/// closes, a request is malformed, or the connection idles. Whoever gave no password leaves its place after its answers.
fn answer_requests(
    stream: &TcpStream,
    asking: &mut Asking,
    shared: &Shared,
    place: &ConnectionPlace<'_>,
    chunk: &mut [u8],
) -> NextStep {
    let mut client = ClientInPlace {
        reader: TimedReader::new(stream),
        silence_limit: shared.settings.silence_limit,
        place,
    };
    loop {
        match asking.take_heard() {
            Heard::Whole(request) => {
                if !place.wake() || !answer_one(stream, shared, place, request) {
                    return NextStep::Close;
                }
                place.rest();
            }
            Heard::LongBody => {
                if !place.wake() || refuses_the_body_to_come(stream, &asking.parser, shared, place)
                {
                    return NextStep::Close;
                }
            }
            Heard::Malformed(error) => {
                write_parse_failure(stream, &asking.parser, &error);
                return NextStep::Close;
            }
            Heard::Unfinished if place.is_of_a_stranger() => return NextStep::Listen,
            Heard::Unfinished => {
                let Ok(read_bytes) = client.read_more(chunk) else {
                    return NextStep::Close;
                };
                asking.take_in(chunk, read_bytes);
                if asking.is_unfinished() && !place.wake() {
                    return NextStep::Close;
                }
            }
        }
    }
}

/// Has the writes of `stream` wait no longer than `limit`: a client that never reads its replies would keep
/// its place as a silent one would.
fn write_within(stream: &TcpStream, limit: SilenceLimit) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(limit.of_a_socket())
}

/// The connection of a client, read as long as its place is its own.
struct ClientInPlace<'connection> {
    reader: TimedReader<&'connection TcpStream>,
    silence_limit: SilenceLimit,
    place: &'connection ConnectionPlace<'connection>,
}

impl ClientInPlace<'_> {
    /// Waits for what comes next, and tells how many bytes of `chunk` it is.
    ///
    /// Whoever takes the place closes the connection from another thread, and Windows does not tell the one that reads: it looks by itself. Left there until
    /// the client had been silent for too long, the threads of strangers would be all that the server has, and the owner would wait.
    ///
    /// # Errors
    ///
    /// The client left, lost its place, or was silent for too long.
    fn read_more(&mut self, chunk: &mut [u8]) -> std::io::Result<usize> {
        let longest_silence = self.silence_limit.of_a_socket().unwrap_or(Duration::MAX);
        let is_left = || !self.place.is_held();
        let read_bytes = self
            .reader
            .read_unless_left(chunk, longest_silence, is_left)?;
        if read_bytes == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(read_bytes)
    }
}

/// Has `request` answered, writes the reply; whether the connection stays open.
fn answer_one(
    mut stream: &TcpStream,
    shared: &Shared,
    place: &ConnectionPlace<'_>,
    request: HttpRequest,
) -> bool {
    let connection = RequestConnection::of_request(&request);
    let password = request.header("authorization");
    let gives_a_password = password.is_some();
    if gives_a_password
        && place.is_of_a_stranger()
        && check_the_password_of(stream, shared, place, password).is_none()
    {
        return false;
    }
    let mut reply = answer_in_a_place(shared, request);
    if gives_a_password && reply.status == HttpStatus::Unauthorized {
        pause_after_a_wrong_password(stream, place);
    }
    let (mut bytes, after) = serialize_reply(&reply, connection, SystemTime::now());
    log_reply(stream, reply.status, bytes.len());
    let sent = stream.write_all(&bytes).and_then(|()| stream.flush());
    // They may show a private key, or repeat one that was given.
    bytes.zeroize();
    reply.body.zeroize();
    if sent.is_err() {
        return false;
    }
    after == ConnectionAfterReply::KeepAlive
}

/// Whether `password` is the right one: the connection then keeps its place, whoever comes. After too many wrong ones from there, it waits for its turn;
/// `None` when it lost its place meanwhile, or when its client has gone.
fn check_the_password_of(
    stream: &TcpStream,
    shared: &Shared,
    place: &ConnectionPlace<'_>,
    password: Option<&str>,
) -> Option<AuthVerdict> {
    let from = stream.peer_addr().ok()?.ip();
    check_the_password(from, shared, place, password)
}

fn check_the_password(
    from: IpAddr,
    shared: &Shared,
    place: &ConnectionPlace<'_>,
    password: Option<&str>,
) -> Option<AuthVerdict> {
    while !shared.is_stopping.load(Ordering::Acquire) {
        let look = || shared.credentials.check(password);
        match shared.guesses.look_at_one(from, look) {
            Ok(verdict) => {
                match verdict {
                    AuthVerdict::Authorized { .. } => place.keep(),
                    // What asks for no password is answered all the same: a crowd that gives wrong ones there would hold every place for a while each.
                    AuthVerdict::Refused | AuthVerdict::Missing => place.refuse(),
                }
                return Some(verdict);
            }
            Err(wait) => place.pause(wait),
        }
        if !place.wake() {
            return None;
        }
    }
    None
}

/// Refuses a request whose large body is still to come when its headers do not carry the right
/// password: thirty-two mebibytes a connection would be held for nobody. Whether it did: the
/// connection is then to be closed.
fn refuses_the_body_to_come(
    mut stream: &TcpStream,
    parser: &RequestParser,
    shared: &Shared,
    place: &ConnectionPlace<'_>,
) -> bool {
    let Some(awaited) = parser.awaited_body() else {
        return false;
    };
    if awaited.received_bytes() <= MAX_BODY_BYTES_BEFORE_A_PASSWORD {
        return false;
    }
    let password = awaited.header("authorization");
    let Some(verdict) = check_the_password_of(stream, shared, place, password) else {
        return true;
    };
    if let AuthVerdict::Authorized { .. } = verdict {
        return false;
    }
    if verdict == AuthVerdict::Refused {
        pause_after_a_wrong_password(stream, place);
    }
    let connection = RequestConnection::closing(awaited.version());
    let refusal = unauthorized();
    let (bytes, _after) = serialize_reply(&refusal, connection, SystemTime::now());
    log_reply(stream, refusal.status, bytes.len());
    // Whoever left without waiting for the refusal misses nothing.
    stream.write_all(&bytes).ok();
    true
}

/// The line of a reply about to leave for the client of `stream`. Whoever watches the log finds all that was said of the call in
/// it once the reply is there.
fn log_reply(stream: &TcpStream, status: HttpStatus, size_bytes: usize) {
    let client = stream
        .peer_addr()
        .map_or_else(|_gone| "nobody".to_owned(), |address| address.to_string());
    crate::log_debug!(
        LogCategory::Http,
        "HTTPResponse (status code: {} size: {size_bytes}) goes to {client}",
        status.code()
    );
    crate::logging::catch_up_with_whoever_watches();
}

/// The reply to a call without the right password.
fn unauthorized() -> HttpReply {
    HttpReply::new(HttpStatus::Unauthorized, Vec::new())
        .with_header("WWW-Authenticate", AUTHENTICATE_CHALLENGE)
}

/// A password that is not the right one: its line in the log, so that an operator whose port is open
/// to others sees that someone tries, then the pause that slows guesses down, on the connection's
/// own thread: the calls of the others do not wait for it.
fn pause_after_a_wrong_password(stream: &TcpStream, place: &ConnectionPlace<'_>) {
    let from = match stream.peer_addr() {
        Ok(address) => address.to_string(),
        Err(gone) => format!("a client already gone ({gone})"),
    };
    crate::log_warning!("ThreadRPCServer incorrect password attempt from {from}");
    place.pause(WRONG_PASSWORD_PAUSE);
}

/// The answer to a request it could not read: 413 for a body too large, 400 otherwise,
/// `Cache-Control: no-store`, then the connection is closed.
fn write_parse_failure(mut stream: &TcpStream, parser: &RequestParser, error: &HttpParseError) {
    let status = match error {
        HttpParseError::BodyTooLarge => HttpStatus::ContentTooLarge,
        HttpParseError::LineTooLong
        | HttpParseError::RequestLineTooShort
        | HttpParseError::RequestLineHasNul
        | HttpParseError::MalformedRequestLine
        | HttpParseError::BadVersion
        | HttpParseError::HeadersTooLarge
        | HttpParseError::HeaderInvalidCharacter
        | HttpParseError::HeaderMissingColon
        | HttpParseError::HeaderNameHasWhitespace
        | HttpParseError::EmptyHeaderName
        | HttpParseError::DifferingContentLengths
        | HttpParseError::BadContentLength
        | HttpParseError::BadChunkSize
        | HttpParseError::ImproperChunkTerminator => HttpStatus::BadRequest,
    };
    let reply = HttpReply::no_store_error(status, "");
    let version = parser.version_so_far();
    let (bytes, _after) = serialize_reply(
        &reply,
        RequestConnection::unread(version),
        SystemTime::now(),
    );
    log_reply(stream, reply.status, bytes.len());
    // The connection closes either way: a failed write changes nothing.
    stream.write_all(&bytes).ok();
}

/// The path prefix of a wallet's endpoint.
const WALLET_ENDPOINT_BASE: &str = "/wallet/";

/// Where a request goes: `/` exactly and `/wallet/<name>` for JSON-RPC, `/rest/` when served;
/// anything else is not found.
#[must_use]
pub fn answer_request(
    context: &RpcContext,
    credentials: &RpcCredentials,
    table: &MethodTable,
    rest_interface: RestInterface,
    request: &HttpRequest,
) -> HttpReply {
    if request.method == HttpMethod::Unknown {
        return HttpReply::no_store_error(HttpStatus::BadMethod, "");
    }
    if request.target == "/" {
        return answer_json_rpc(context, credentials, table, request, None);
    }
    if let Some(encoded_name) = request.target.strip_prefix(WALLET_ENDPOINT_BASE) {
        let wallet_name = crate::rpc::http::url_decode(encoded_name);
        return answer_json_rpc(context, credentials, table, request, Some(&wallet_name));
    }
    if rest_interface == RestInterface::Enabled && request.target.starts_with("/rest/") {
        return rest::answer(context, request);
    }
    HttpReply::no_store_error(HttpStatus::NotFound, "")
}

/// `HTTPReq_JSONRPC`: POST only, authorized, then the call or the batch.
fn answer_json_rpc(
    context: &RpcContext,
    credentials: &RpcCredentials,
    table: &MethodTable,
    request: &HttpRequest,
    wallet_endpoint: Option<&str>,
) -> HttpReply {
    if request.method != HttpMethod::Post {
        return HttpReply::new(
            HttpStatus::BadMethod,
            b"JSONRPC server handles only POST requests".to_vec(),
        );
    }
    let user = match credentials.check(request.header("authorization")) {
        AuthVerdict::Authorized { user } => user,
        AuthVerdict::Missing | AuthVerdict::Refused => return unauthorized(),
    };
    let caller = Caller {
        user: &user,
        wallet_endpoint,
    };
    let (status, reply) = match read_request(&request.body) {
        Some(parsed) => execute_http_rpc(context, table, &parsed, &caller),
        None => legacy_failure(
            &RpcError::new(RpcErrorCode::ParseError, "Parse error"),
            Some(&Value::Null),
        ),
    };
    let Some(reply) = reply else {
        return HttpReply::new(status, Vec::new());
    };
    HttpReply::new(status, reply.to_answer("\n").into_bytes())
        .with_header("Content-Type", "application/json")
}

/// Who sent a request, and where to.
struct Caller<'request> {
    user: &'request str,
    /// The wallet its path names.
    wallet_endpoint: Option<&'request str>,
}

/// A request that came another way than HTTP: from the IPC interface, whose `uri` names a wallet as
/// an HTTP path does, and which says itself who its `user` is.
#[must_use]
pub fn execute_request_value(
    context: &RpcContext,
    table: &MethodTable,
    request: &ReadRequest,
    uri: &str,
    user: &str,
) -> Option<Json> {
    let wallet_name = uri
        .strip_prefix(WALLET_ENDPOINT_BASE)
        .map(crate::rpc::http::url_decode);
    let caller = Caller {
        user,
        wallet_endpoint: wallet_name.as_deref(),
    };
    execute_http_rpc(context, table, request, &caller).1
}

/// A request read: its value, and what a value cannot tell.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadRequest {
    /// The request.
    pub value: Value,
    /// For each call, in the order of the batch or alone, the first key written twice in its
    /// parameters.
    repeated_keys: Vec<Option<RepeatedKey>>,
}

/// What a call was given may be a passphrase or a private key: its texts are wiped once it is answered.
impl Drop for ReadRequest {
    fn drop(&mut self) {
        wipe_texts(&mut self.value);
    }
}

/// A key written twice in one object of a call.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RepeatedKey {
    /// The name of a parameter.
    Parameter(String),
    /// A key of an object that a parameter holds: it may name what a transaction pays.
    Held(String),
}

impl RepeatedKey {
    fn refusal_text(&self) -> String {
        let (RepeatedKey::Parameter(key) | RepeatedKey::Held(key)) = self;
        let of_an_output = match self {
            RepeatedKey::Parameter(_) => None,
            RepeatedKey::Held(_) => repeated_output_text(key),
        };
        of_an_output.unwrap_or_else(|| format!("Parameter {key} specified multiple times"))
    }
}

impl ReadRequest {
    /// Refuses the call at `call_index` when a key is written twice in its parameters.
    fn refuse_a_repeated_key(&self, call_index: usize) -> Result<(), RpcError> {
        let Some(Some(repeated_key)) = self.repeated_keys.get(call_index) else {
            return Ok(());
        };
        Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            &repeated_key.refusal_text(),
        ))
    }
}

/// The request `body` as the handlers read it, read by the reader, the programs' own
/// ([`crate::tools::univalue::parse`]).
pub(crate) fn read_request(body: &[u8]) -> Option<ReadRequest> {
    let read = crate::tools::univalue::parse(body)?;
    let repeated_keys = match &read {
        JsonValue::Array(calls) => calls.iter().map(repeated_key_of_call).collect(),
        call => vec![repeated_key_of_call(call)],
    };
    Some(ReadRequest {
        value: handler_value_of(read)?,
        repeated_keys,
    })
}

/// The first key written twice in the parameters of `call`.
fn repeated_key_of_call(call: &JsonValue) -> Option<RepeatedKey> {
    let JsonValue::Object(entries) = call else {
        return None;
    };
    let (_, params) = entries.iter().find(|(key, _)| key == b"params")?;
    if let JsonValue::Object(named) = params
        && let Some(name) = own_repeated_key(named)
    {
        return Some(RepeatedKey::Parameter(name));
    }
    repeated_key_in(params).map(RepeatedKey::Held)
}

/// The first key written twice in one object of `value`, its own keys before those of what it
/// holds.
fn repeated_key_in(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::Text(_) => None,
        JsonValue::Array(items) => items.iter().find_map(repeated_key_in),
        JsonValue::Object(entries) => own_repeated_key(entries)
            .or_else(|| entries.iter().find_map(|(_, held)| repeated_key_in(held))),
    }
}

/// The first key written twice among `entries`.
fn own_repeated_key(entries: &[(Vec<u8>, JsonValue)]) -> Option<String> {
    let mut seen = HashSet::with_capacity(entries.len());
    let (key, _) = entries.iter().find(|(key, _)| !seen.insert(key))?;
    Some(String::from_utf8_lossy(key).into_owned())
}

/// `bytes` as text, where they stand: a copy would leave a passphrase behind. Those that are no text are replaced.
fn text_of(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|refusal| {
        let mut not_a_text = refusal.into_bytes();
        let replaced = String::from_utf8_lossy(&not_a_text).into_owned();
        not_a_text.zeroize();
        replaced
    })
}

/// A value of the reader as the handlers take it: numbers from their text, strings as text, keys in
/// order, the first of two that are the same, as the node finds it.
fn handler_value_of(value: JsonValue) -> Option<Value> {
    let converted = match value {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(flag) => Value::Bool(flag),
        JsonValue::Number(text) => Value::Number(text.parse::<serde_json::Number>().ok()?),
        JsonValue::Text(bytes) => Value::String(text_of(bytes)),
        JsonValue::Array(items) => {
            let mut converted_items = Vec::with_capacity(items.len());
            for item in items {
                converted_items.push(handler_value_of(item)?);
            }
            Value::Array(converted_items)
        }
        JsonValue::Object(entries) => {
            let mut object = serde_json::Map::with_capacity(entries.len());
            for (key, entry) in entries {
                let key_text = String::from_utf8_lossy(&key).into_owned();
                let converted_entry = handler_value_of(entry)?;
                object.entry(key_text).or_insert(converted_entry);
            }
            Value::Object(object)
        }
    };
    Some(converted)
}

/// The place of the call of a request that is no batch.
const ONLY_CALL: usize = 0;

/// A version 1.0 error reply and its status (`JSONErrorReply`).
fn legacy_failure(error: &RpcError, call_id: Option<&Value>) -> (HttpStatus, Option<Json>) {
    let reply = reply_object(Err(error), call_id, JsonRpcVersion::Legacy);
    (legacy_error_status(error.code), Some(reply))
}

/// One call, a batch, or a parse error; no reply for notifications.
fn execute_http_rpc(
    context: &RpcContext,
    table: &MethodTable,
    request: &ReadRequest,
    caller: &Caller<'_>,
) -> (HttpStatus, Option<Json>) {
    match context.allowed_methods.check(caller.user, &request.value) {
        Ok(()) => {}
        Err(CallRefusal::Forbidden) => return (HttpStatus::Forbidden, None),
        Err(CallRefusal::Unreadable(error)) => return legacy_failure(&error, Some(&Value::Null)),
    }
    match &request.value {
        Value::Object(_) => execute_single(context, table, request, caller),
        Value::Array(calls) => execute_batch(context, table, request, calls, caller),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => legacy_failure(
            &RpcError::new(RpcErrorCode::ParseError, "Top-level object parse error"),
            Some(&Value::Null),
        ),
    }
}

fn execute_single(
    context: &RpcContext,
    table: &MethodTable,
    request: &ReadRequest,
    caller: &Caller<'_>,
) -> (HttpStatus, Option<Json>) {
    let call = match parse_call(&request.value) {
        Ok(call) => call,
        Err((error, envelope)) => {
            let reply = reply_object(Err(&error), envelope.call_id.as_ref(), envelope.version);
            return (legacy_error_status(error.code), Some(reply));
        }
    };
    log_call(&call, caller.user);
    let outcome = request
        .refuse_a_repeated_key(ONLY_CALL)
        .and_then(|()| table.execute_at(context, &call, caller.wallet_endpoint));
    if call.is_notification() {
        return (HttpStatus::NoContent, None);
    }
    let status = match (&outcome, call.version) {
        (Ok(_), _) | (Err(_), JsonRpcVersion::Version2) => HttpStatus::Success,
        (Err(error), JsonRpcVersion::Legacy) => legacy_error_status(error.code),
    };
    (status, Some(reply_to(&call, outcome)))
}

/// The reply to `call`, whose `outcome` is let go of. The message of an error is wiped: it may repeat a private key that was given.
fn reply_to(call: &RpcCall, outcome: Result<Json, RpcError>) -> Json {
    let call_id = call.call_id.as_ref();
    match outcome {
        Ok(result) => reply_object(Ok(result), call_id, call.version),
        Err(mut error) => {
            let reply = reply_object(Err(&error), call_id, call.version);
            error.message.zeroize();
            reply
        }
    }
}

/// A batch: each call answered in order, errors in their reply, notifications left out; nothing
/// left to answer is 204.
fn execute_batch(
    context: &RpcContext,
    table: &MethodTable,
    request: &ReadRequest,
    calls: &[Value],
    caller: &Caller<'_>,
) -> (HttpStatus, Option<Json>) {
    let mut replies = Vec::with_capacity(calls.len());
    for (call_index, value) in calls.iter().enumerate() {
        let reply = match parse_call(value) {
            Ok(call) => {
                log_call(&call, caller.user);
                let outcome = request
                    .refuse_a_repeated_key(call_index)
                    .and_then(|()| table.execute_at(context, &call, caller.wallet_endpoint));
                if call.is_notification() {
                    continue;
                }
                reply_to(&call, outcome)
            }
            Err((_, envelope)) if envelope.is_notification() => continue,
            Err((error, envelope)) => {
                reply_object(Err(&error), envelope.call_id.as_ref(), envelope.version)
            }
        };
        replies.push(reply);
    }
    if replies.is_empty() && !calls.is_empty() {
        return (HttpStatus::NoContent, None);
    }
    (HttpStatus::Success, Some(Json::Array(replies)))
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use crate::clock::Instant;

    use crate::rpc::test_client::{RpcClient, RpcCookie, encode_base64};
    use serde_json::json;

    use super::*;
    use crate::rpc::http::{HttpMethod, HttpVersion};

    fn credentials() -> RpcCredentials {
        let mut credentials = RpcCredentials::none();
        credentials.add_user_password("user", "pass").unwrap();
        credentials
    }

    /// What the caller gave is wiped where it stands, wherever it is in the call; what he did not write as a text is not.
    #[test]
    fn derived_every_text_of_a_call_is_wiped_and_nothing_else() {
        let mut call = json!({"method": "signrawtransactionwithkey", "params": ["00", ["key"], {"a": "b"}, 7]});

        wipe_texts(&mut call);

        assert_eq!(
            call,
            json!({"method": "", "params": ["", [""], {"a": ""}, 7]})
        );
    }

    /// The text is the bytes that were read, moved and not copied: nobody would wipe the first ones. Bytes that are no text are shown as such.
    #[test]
    fn passing_a_text_is_taken_where_it_stands() {
        let read = b"a passphrase".to_vec();
        let place = read.as_ptr();

        let text = text_of(read);

        assert_eq!((text.as_str(), text.as_ptr()), ("a passphrase", place));
        assert_eq!(text_of(b"no \xfftext".to_vec()), "no \u{fffd}text");
    }

    fn post(body: &str) -> HttpRequest {
        let authorization = format!("Basic {}", encode_base64(b"user:pass"));
        HttpRequest {
            method: HttpMethod::Post,
            target: "/".to_owned(),
            version: HttpVersion::ONE_ONE,
            headers: vec![("Authorization".to_owned(), authorization)],
            body: body.as_bytes().to_vec(),
        }
    }

    fn answer(request: &HttpRequest) -> HttpReply {
        let context = RpcContext::for_tests();
        answer_request(
            &context,
            &credentials(),
            &MethodTable::standard(),
            RestInterface::Disabled,
            request,
        )
    }

    /// The two addresses of this computer at `port`, as when nobody names any.
    fn both_addresses(port: u16) -> ListenRules {
        ListenRules {
            addresses: vec![
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
                SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), port),
            ],
            taken: TakenAddress::Refused,
            ..ListenRules::loopback(port)
        }
    }

    fn bound_with(rules: ListenRules) -> Result<BoundRpc, RpcBindError> {
        RpcServer::bind_with(ServerSettings::with_port(0, RestInterface::Disabled), rules)
    }

    /// Whoever listens on one of the two addresses would be given the password by the commands that call it.
    #[test]
    fn breaking_an_address_that_another_program_holds_stops_the_server() {
        for address in both_addresses(0).addresses {
            // A computer may have no IPv6.
            let Ok(other_program) = TcpListener::bind(address) else {
                continue;
            };
            let held = other_program.local_addr().unwrap();

            let refusal = bound_with(both_addresses(held.port())).unwrap_err();

            assert!(matches!(refusal, RpcBindError::HeldByAnother(named) if named == held));
            let told = refusal.to_string();
            assert!(told.contains(&held.to_string()), "{told}");
            assert!(
                told.contains("-rpcport") && told.contains("-rpcbind"),
                "{told}"
            );
        }
    }

    /// An address that this computer does not have is nobody's: a node without IPv6 starts. So does one whose operator named the addresses.
    #[test]
    fn neutral_an_address_that_nobody_holds_is_left_out() {
        let mut absent = both_addresses(0);
        absent.addresses[1] = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 7).into(), 0);
        assert_eq!(bound_with(absent).unwrap().listeners.len(), 1);

        let other_program = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut named = both_addresses(0);
        named.addresses[1] = other_program.local_addr().unwrap();
        named.taken = TakenAddress::LeftOut;
        assert_eq!(bound_with(named).unwrap().listeners.len(), 1);
    }

    /// The listener accepts connections once bound, before any credentials exist: the node writes
    /// its cookie after it, so a client that finds the cookie finds the server listening.
    #[test]
    fn derived_the_server_listens_before_its_credentials_exist() {
        let bound = RpcServer::bind(ServerSettings::with_port(0, RestInterface::Disabled)).unwrap();

        let connected = TcpStream::connect(bound.local_address());

        assert!(connected.is_ok(), "{connected:?}");
        bound
            .start(credentials(), Arc::new(RpcContext::for_tests()))
            .stop();
    }

    /// A client that asks and never reads gives its place back after the time allowed, as a silent
    /// one does.
    #[test]
    fn breaking_a_client_that_never_reads_its_answers_loses_its_place() {
        let mut settings = ServerSettings::with_port(0, RestInterface::Disabled);
        settings.silence_limit = SilenceLimit::After(Duration::from_secs(1));
        let context = Arc::new(RpcContext::for_tests());
        let server = RpcServer::start(settings, credentials(), context).unwrap();
        let mut client = TcpStream::connect(server.local_address()).unwrap();
        client
            .set_write_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        // Until nothing more goes through: the answers then fill every buffer on the way.
        while client.write_all(b"GET /none HTTP/1.1\r\n\r\n").is_ok() {}

        let deadline = Instant::now() + STOP_WAIT;
        let open_connections = || server.shared.connection_threads.load(Ordering::Acquire);
        while open_connections() > 0 && Instant::now() < deadline {
            thread::sleep(IDLE_WORKER_STOP_CHECK);
        }

        assert_eq!(open_connections(), 0);
        server.stop();
    }

    /// The bytes of a call of `password`, its body of `body_bytes` announced.
    fn call_head(password: &str, body_bytes: usize) -> String {
        let authorization = encode_base64(format!("user:{password}").as_bytes());
        format!(
            "POST / HTTP/1.1\r\nAuthorization: Basic {authorization}\r\nContent-Length: {body_bytes}\r\n\r\n"
        )
    }

    /// Who guesses waits; who knows the password does not wait for them, even with one thread to
    /// answer everyone.
    #[test]
    fn breaking_wrong_passwords_do_not_delay_the_right_one() {
        const GUESSES: usize = 8;
        let mut settings = ServerSettings::with_port(0, RestInterface::Disabled);
        settings.worker_threads = 1;
        let context = Arc::new(RpcContext::for_tests());
        let server = RpcServer::start(settings, credentials(), context).unwrap();
        let address = server.local_address();
        let body = r#"{"method":"uptime"}"#;
        let answer_to = |password: &str| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.set_read_timeout(Some(STOP_WAIT)).unwrap();
            let call = format!("{}{body}", call_head(password, body.len()));
            stream.write_all(call.as_bytes()).unwrap();
            let mut answer = [0_u8; 12];
            stream.read_exact(&mut answer).unwrap();
            String::from_utf8(answer.to_vec()).unwrap()
        };

        let (right_answer, answered_after) = thread::scope(|scope| {
            for _ in 0..GUESSES {
                scope.spawn(|| assert_eq!(answer_to("guess"), "HTTP/1.1 401"));
            }
            thread::sleep(WRONG_PASSWORD_PAUSE / 5);
            let asked_at = Instant::now();
            (answer_to("pass"), asked_at.elapsed())
        });

        assert_eq!(right_answer, "HTTP/1.1 200");
        assert!(
            answered_after < WRONG_PASSWORD_PAUSE * 3,
            "{answered_after:?}"
        );
        server.stop();
    }

    /// Whoever guesses has no need to wait for a refusal: the right password is answered at once. He leaves, calls again, and has no more guesses for it.
    #[test]
    fn breaking_who_leaves_before_the_answer_has_no_more_guesses() {
        let server = started_server();
        let elsewhere = IpAddr::from([192, 0, 2, 7]);
        let first_guess_at = Instant::now();
        for _ in 0..DEFAULT_WORKER_THREADS {
            let wrong = || AuthVerdict::Refused;
            server.shared.guesses.look_at_one(elsewhere, wrong).unwrap();
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _address) = listener.accept().unwrap();
        let place = server.shared.places.enter(&stream).unwrap().unwrap();
        let right = format!("Basic {}", encode_base64(b"user:pass"));

        let verdict = check_the_password(elsewhere, &server.shared, &place, Some(&right));

        let user = "user".to_owned();
        assert_eq!(verdict, Some(AuthVerdict::Authorized { user }));
        assert!(first_guess_at.elapsed() >= WRONG_PASSWORD_PAUSE);
        drop(place);
        server.stop();
    }

    /// Whoever guesses opens connections faster than theirs close. A client who comes then waits for one of them to end, and is not closed unread.
    #[test]
    fn breaking_a_client_past_the_threads_waits_for_one_to_end() {
        let server = started_server();
        let running: Vec<_> = (0..DEFAULT_CONNECTION_COUNT + THREADS_WITHOUT_A_PLACE)
            .map(|_| RunningConnection::counted(&server.shared).unwrap())
            .collect();
        let body = r#"{"method":"uptime"}"#;
        let call = format!("{}{body}", call_head("pass", body.len()));
        let mut client = TcpStream::connect(server.local_address()).unwrap();
        client.write_all(call.as_bytes()).unwrap();
        let mut answer = [0_u8; 12];

        client
            .set_read_timeout(Some(WAIT_FOR_A_THREAD / 4))
            .unwrap();
        let nothing_yet = client.read(&mut answer).unwrap_err().kind();
        drop(running);
        client.set_read_timeout(Some(STOP_WAIT)).unwrap();
        client.read_exact(&mut answer).unwrap();

        let said_by_the_system = [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut];
        assert!(said_by_the_system.contains(&nothing_yet), "{nothing_yet:?}");
        assert_eq!(&answer, b"HTTP/1.1 200");
        server.stop();
    }

    /// Strangers who say nothing give their threads back with their places, well before the end of the silence that a client is allowed.
    #[test]
    fn breaking_strangers_who_lost_their_places_hold_no_thread() {
        let server = started_server();
        let strangers: Vec<_> = (0..2 * DEFAULT_CONNECTION_COUNT)
            .map(|_| TcpStream::connect(server.local_address()).unwrap())
            .collect();
        let body = r#"{"method":"uptime"}"#;
        let call = format!("{}{body}", call_head("pass", body.len()));
        // Taken after all of them: once it is answered, each has had a thread.
        let mut owner = TcpStream::connect(server.local_address()).unwrap();
        owner.set_read_timeout(Some(STOP_WAIT)).unwrap();
        owner.write_all(call.as_bytes()).unwrap();
        owner.read_exact(&mut [0_u8; 12]).unwrap();

        let deadline = Instant::now() + STOP_WAIT;
        let threads = || server.shared.connection_threads.load(Ordering::Acquire);
        while threads() > DEFAULT_CONNECTION_COUNT && Instant::now() < deadline {
            thread::sleep(IDLE_WORKER_STOP_CHECK);
        }

        assert_eq!(threads(), DEFAULT_CONNECTION_COUNT);
        drop(strangers);
        server.stop();
    }

    /// A flood of strangers who say nothing: no more connections than the server may hold, and no more threads than places once they had the time to ask.
    #[test]
    fn derived_a_silent_crowd_holds_a_bounded_number_of_connections() {
        const ONE_LOOK: Duration = Duration::from_millis(1);
        crate::test_open_files::make_room_for_many_files();
        let server = started_server();
        let most_waiting = most_waiting_within(current_file_descriptor_limit());
        let most_silent = DEFAULT_CONNECTION_COUNT + most_waiting;
        let mut strangers: Vec<_> = (0..most_silent + THREADS_WITHOUT_A_PLACE)
            .map(|_| TcpStream::connect(server.local_address()).unwrap())
            .collect();
        for stranger in &strangers {
            stranger.set_read_timeout(Some(ONE_LOOK)).unwrap();
        }

        let deadline = Instant::now() + STOP_WAIT;
        let threads = || server.shared.connection_threads.load(Ordering::Acquire);
        let mut are_open = strangers.len();
        while (threads() > DEFAULT_CONNECTION_COUNT || are_open > most_silent)
            && Instant::now() < deadline
        {
            strangers.retain_mut(|stranger| !matches!(stranger.read(&mut [0]), Ok(0)));
            are_open = strangers.len();
        }

        assert_eq!(
            (threads(), are_open),
            (DEFAULT_CONNECTION_COUNT, most_silent)
        );
        server.stop();
    }

    /// Strangers who are answered, then never close: a second is left to each to read, and not to all of them one after the other.
    #[test]
    fn breaking_strangers_who_never_close_keep_nobody_out() {
        const STRANGERS: usize = 1_000;
        const SOON: Duration = Duration::from_secs(3);
        for last_request in ["no request\r\n\r\n", "GET /none HTTP/1.0\r\n\r\n"] {
            crate::test_open_files::make_room_for_many_files();
            let server = started_server();
            let strangers: Vec<_> = (0..STRANGERS)
                .map(|_| {
                    let mut stranger = TcpStream::connect(server.local_address()).unwrap();
                    stranger.write_all(last_request.as_bytes()).unwrap();
                    stranger
                })
                .collect();
            let body = r#"{"method":"uptime"}"#;
            let call = format!("{}{body}", call_head("pass", body.len()));
            let asked_at = Instant::now();
            let mut owner = TcpStream::connect(server.local_address()).unwrap();
            owner.set_read_timeout(Some(STOP_WAIT)).unwrap();
            owner.write_all(call.as_bytes()).unwrap();

            let mut answer = [0_u8; 12];
            owner.read_exact(&mut answer).unwrap();

            assert_eq!(&answer, b"HTTP/1.1 200");
            assert!(asked_at.elapsed() < SOON, "{:?}", asked_at.elapsed());
            drop(strangers);
            server.stop();
        }
    }

    /// A client has a second to read its last answer; past the threads that wait for that, one more has none, and its thread goes to somebody else.
    #[test]
    fn breaking_past_the_threads_of_the_last_answers_nobody_is_waited_for() {
        let server = started_server();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let time_to_close_beside = |closing_threads: usize| {
            let counted = &server.shared.closing_threads;
            counted.store(closing_threads, Ordering::Release);
            let _never_closes = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (stream, _address) = listener.accept().unwrap();
            let began_at = Instant::now();
            close_after_the_last_answer(&stream, &server.shared);
            let elapsed = began_at.elapsed();
            // Its thread is counted out again: after so many clients, nobody would have the time to read otherwise.
            assert_eq!(counted.load(Ordering::Acquire), closing_threads);
            elapsed
        };

        let in_the_last_thread = time_to_close_beside(THREADS_OF_THE_LAST_ANSWERS - 1);
        let past_it = time_to_close_beside(THREADS_OF_THE_LAST_ANSWERS);

        assert!(in_the_last_thread >= TIME_WITHOUT_AN_ANSWER);
        assert!(past_it < TIME_WITHOUT_AN_ANSWER, "{past_it:?}");
        server.stop();
    }

    /// A wrong password where none is asked for: he is answered, and is the first to leave his place, as the owner may wait for it.
    #[test]
    fn breaking_a_wrong_password_where_none_is_needed_keeps_no_place() {
        let server = started_server();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _address) = listener.accept().unwrap();
        let place = server.shared.places.enter(&stream).unwrap().unwrap();
        let mut request = post("");
        request.target = "/none".to_owned();
        let wrong = format!("Basic {}", encode_base64(b"user:guess"));
        request.headers = vec![("Authorization".to_owned(), wrong)];

        assert!(answer_one(&stream, &server.shared, &place, request));

        let mut answer = [0_u8; 12];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"HTTP/1.1 404");
        assert!(place.is_refused());
        drop(place);
        server.stop();
    }

    /// Strangers as many as may be, each where it costs the most: a newcomer still finds a thread, the owner as any other, however many places there are.
    #[test]
    fn breaking_strangers_at_their_most_leave_their_threads_to_the_newcomers() {
        const NO_WAIT: Duration = Duration::ZERO;
        for place_count in [1, DEFAULT_CONNECTION_COUNT, 64] {
            let mut settings = ServerSettings::with_port(0, RestInterface::Disabled);
            settings.connection_count = place_count;
            let context = Arc::new(RpcContext::for_tests());
            let server = RpcServer::start(settings, credentials(), context).unwrap();
            let places_of_the_strangers = &server.shared.places_without_a_password;
            assert_eq!(places_of_the_strangers.place_count(), place_count);
            let most_threads = server.shared.most_threads();
            let known_users = place_count;
            let strangers = place_count + MOST_WAITING_FOR_AN_ANSWER + THREADS_OF_THE_LAST_ANSWERS;

            let running: Vec<_> = (0..known_users + strangers + THREADS_OF_THE_NEWCOMERS)
                .map_while(|_| {
                    RunningConnection::counted_within(&server.shared, most_threads, NO_WAIT)
                })
                .collect();

            let left_to_the_newcomers = running.len().saturating_sub(known_users + strangers);
            assert_eq!(
                left_to_the_newcomers, THREADS_OF_THE_NEWCOMERS,
                "{place_count} places"
            );
            drop(running);
            server.stop();
        }
    }

    /// One place, and who was answered without a password stays connected: it is free all the same, and the next one is answered.
    #[test]
    fn breaking_a_stranger_who_was_answered_leaves_his_place() {
        /// Less than a stranger is given to read his answer.
        const SOON: Duration = Duration::from_secs(5);
        let mut settings = ServerSettings::with_port(0, RestInterface::Disabled);
        settings.connection_count = 1;
        let context = Arc::new(RpcContext::for_tests());
        let server = RpcServer::start(settings, credentials(), context).unwrap();
        let ask = || {
            let mut stranger = TcpStream::connect(server.local_address()).unwrap();
            stranger.set_read_timeout(Some(SOON)).unwrap();
            stranger.write_all(b"GET /none HTTP/1.1\r\n\r\n").unwrap();
            let mut answer = [0_u8; 12];
            stranger.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, b"HTTP/1.1 404");
            stranger
        };

        let first = ask();
        let deadline = Instant::now() + SOON;
        let places = &server.shared.places_without_a_password;
        while places.holder_count() > 0 && Instant::now() < deadline {
            thread::sleep(IDLE_WORKER_STOP_CHECK);
        }

        assert_eq!(places.holder_count(), 0);
        let second = ask();
        drop((first, second));
        server.stop();
    }

    /// The only place of the strangers is taken, and nobody leaves it: another stranger waits, and the owner does not.
    #[test]
    fn neutral_strangers_who_read_keep_no_known_user_waiting() {
        let mut settings = ServerSettings::with_port(0, RestInterface::Disabled);
        settings.connection_count = 1;
        let context = Arc::new(RpcContext::for_tests());
        let server = RpcServer::start(settings, credentials(), context).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _reader = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _address) = listener.accept().unwrap();
        let strangers = &server.shared.places_without_a_password;
        let place = strangers.enter(&stream).unwrap().unwrap();
        let mut answer = [0_u8; 12];

        let mut stranger = TcpStream::connect(server.local_address()).unwrap();
        stranger.write_all(b"GET /none HTTP/1.1\r\n\r\n").unwrap();
        stranger
            .set_read_timeout(Some(TIME_WITHOUT_AN_ANSWER))
            .unwrap();
        let nothing_yet = stranger.read(&mut answer).unwrap_err().kind();
        let body = r#"{"method":"uptime"}"#;
        let call = format!("{}{body}", call_head("pass", body.len()));
        let mut owner = TcpStream::connect(server.local_address()).unwrap();
        owner.set_read_timeout(Some(STOP_WAIT)).unwrap();
        owner.write_all(call.as_bytes()).unwrap();
        owner.read_exact(&mut answer).unwrap();

        let said_by_the_system = [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut];
        assert!(said_by_the_system.contains(&nothing_yet), "{nothing_yet:?}");
        assert_eq!(&answer, b"HTTP/1.1 200");
        drop(place);
        server.stop();
    }

    /// Whoever never reads is told that no place was free, and holds his thread no longer, even where clients may be silent for ever.
    #[test]
    fn breaking_a_refusal_that_nobody_reads_ends() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _deaf = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _address) = listener.accept().unwrap();
        // Until nothing more goes through: every buffer on the way is then full.
        stream.set_nonblocking(true).unwrap();
        for piece in [vec![0_u8; READ_CHUNK_BYTES], vec![0_u8; 1]] {
            let mut last_taken_at = Instant::now();
            while last_taken_at.elapsed() < TIME_WITHOUT_AN_ANSWER {
                if stream.write(&piece).is_ok() {
                    last_taken_at = Instant::now();
                }
            }
        }
        write_within(&stream, SilenceLimit::Never).unwrap();
        let (told, is_over) = mpsc::channel();

        thread::spawn(move || {
            tell_that_no_place_was_free(&Visitor::just_came(stream));
            told.send(()).unwrap();
        });

        // macOS ends by taking a few bytes more, after some seconds.
        let soon = TIME_TO_TAKE_A_REFUSAL * 3;
        assert_eq!(is_over.recv_timeout(soon), Ok(()));
    }

    /// Every place is held by a program at work: one more is told that his call was not begun.
    #[test]
    fn breaking_who_waited_too_long_for_a_place_is_told_so() {
        let mut settings = ServerSettings::with_port(0, RestInterface::Disabled);
        settings.connection_count = 1;
        settings.silence_limit = SilenceLimit::After(Duration::from_secs(1));
        let context = Arc::new(RpcContext::for_tests());
        let server = RpcServer::start(settings, credentials(), context).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _program = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _address) = listener.accept().unwrap();
        let place = server.shared.places.enter(&stream).unwrap().unwrap();
        place.keep();
        let body = r#"{"method":"uptime"}"#;
        let call = format!("{}{body}", call_head("pass", body.len()));
        let mut client = TcpStream::connect(server.local_address()).unwrap();
        client.set_read_timeout(Some(STOP_WAIT)).unwrap();
        client.write_all(call.as_bytes()).unwrap();
        let mut answer = [0_u8; 12];
        client.read_exact(&mut answer).unwrap();

        assert_eq!(&answer, b"HTTP/1.1 503");
        drop(place);
        server.stop();
    }

    /// More callers at once than the standard library has the system keep: each is at the door at once, before the server takes any, and answered then.
    #[cfg(target_os = "linux")]
    #[test]
    fn derived_a_burst_of_callers_finds_room_at_the_door() {
        const CALLERS: usize = 300;
        /// Less than the second after which one who found no room calls again.
        const AT_ONCE: Duration = Duration::from_millis(500);
        crate::test_open_files::make_room_for_many_files();
        let settings = ServerSettings::with_port(0, RestInterface::Disabled);
        let bound = RpcServer::bind(settings).unwrap();
        let address = bound.local_address();

        let callers: Vec<_> = (0..CALLERS)
            .map(|_| TcpStream::connect_timeout(&address, AT_ONCE).unwrap())
            .collect();

        let server = bound.start(credentials(), Arc::new(RpcContext::for_tests()));
        let body = r#"{"method":"uptime"}"#;
        let call = format!("{}{body}", call_head("pass", body.len()));
        let mut last = callers.last().unwrap();
        last.set_read_timeout(Some(STOP_WAIT)).unwrap();
        last.write_all(call.as_bytes()).unwrap();
        let mut answer = [0_u8; 12];
        last.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"HTTP/1.1 200");
        server.stop();
    }

    /// Past the last place, a client is taken and waits without an answer, as with other nodes; those who came before him are still answered, and he is as soon
    /// as one of them leaves.
    #[test]
    fn breaking_a_client_past_the_places_waits_until_another_leaves() {
        let server = started_server();
        let body = r#"{"method":"uptime"}"#;
        let call = format!("{}{body}", call_head("pass", body.len()));
        let answered_client = || {
            let mut client = TcpStream::connect(server.local_address()).unwrap();
            client.set_read_timeout(Some(STOP_WAIT)).unwrap();
            client.write_all(call.as_bytes()).unwrap();
            let mut answer = [0_u8; 12];
            client.read_exact(&mut answer).unwrap();
            assert_eq!(&answer, b"HTTP/1.1 200");
            client
        };

        let mut clients: Vec<_> = (0..DEFAULT_CONNECTION_COUNT)
            .map(|_| answered_client())
            .collect();
        let mut one_more = TcpStream::connect(server.local_address()).unwrap();
        one_more.write_all(call.as_bytes()).unwrap();
        one_more
            .set_read_timeout(Some(TIME_WITHOUT_AN_ANSWER))
            .unwrap();
        let mut answer = [0_u8; 12];
        let nothing_yet = one_more.read(&mut answer).unwrap_err().kind();

        let said_by_the_system = [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut];
        assert!(said_by_the_system.contains(&nothing_yet), "{nothing_yet:?}");
        drop(clients.pop());
        one_more.set_read_timeout(Some(STOP_WAIT)).unwrap();
        one_more.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"HTTP/1.1 200");
        server.stop();
    }

    /// The body of a call without the password is not waited for, nor held.
    #[test]
    fn breaking_a_large_body_without_the_password_is_refused_before_its_end() {
        let server = started_server();
        let mut client = TcpStream::connect(server.local_address()).unwrap();
        client.set_read_timeout(Some(STOP_WAIT)).unwrap();
        let announced = call_head("guess", 32 * 1024 * 1024);
        client.write_all(announced.as_bytes()).unwrap();
        let start_of_the_body = vec![b' '; MAX_BODY_BYTES_BEFORE_A_PASSWORD + 1];
        client.write_all(&start_of_the_body).unwrap();

        let mut answer = [0_u8; 12];
        client.read_exact(&mut answer).unwrap();

        assert_eq!(&answer, b"HTTP/1.1 401");
        server.stop();
    }

    /// Most clients send their whole body before they read anything.
    #[test]
    fn passing_a_client_refused_while_it_sends_still_reads_why() {
        let server = started_server();
        let whole_body = vec![b' '; 4 * 1024 * 1024];
        let too_large = "POST / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n".to_owned();
        let refusals = [
            (call_head("guess", whole_body.len()), b"HTTP/1.1 401"),
            (too_large, b"HTTP/1.1 413"),
        ];
        for (head, expected) in refusals {
            let mut client = TcpStream::connect(server.local_address()).unwrap();
            client.set_read_timeout(Some(STOP_WAIT)).unwrap();
            client.write_all(head.as_bytes()).unwrap();
            client.write_all(&whole_body).unwrap();

            let mut answer = [0_u8; 12];
            client.read_exact(&mut answer).unwrap();

            assert_eq!(&answer, expected);
        }
        server.stop();
    }

    /// Calls in a row timed, each on a connection of its own.
    const TIMED_CALLS: usize = 10;
    /// What "at once" allows for a call on a fresh connection, above what the machine takes at that moment for a question
    /// and an answer: well below the 50 ms the accept loop slept between two looks at its listener.
    const ACCEPTED_AT_ONCE: Duration = Duration::from_millis(25);
    /// Long enough to see that a client is left without an answer.
    const TIME_WITHOUT_AN_ANSWER: Duration = Duration::from_millis(500);
    /// Far more than a stop needs.
    const STOP_WAIT: Duration = Duration::from_secs(10);

    fn started_server() -> RpcServer {
        RpcServer::start(
            ServerSettings::with_port(0, RestInterface::Disabled),
            credentials(),
            Arc::new(RpcContext::for_tests()),
        )
        .unwrap()
    }

    fn median_of(mut durations: Vec<Duration>) -> Duration {
        durations.sort_unstable();
        durations[durations.len() / 2]
    }

    /// Answers one byte to each connection, as soon as it comes. On Windows, by a thread made for it, as the server does:
    /// a new thread waits there for its first turn, 33 ms on a machine with one busy thread for each processor.
    fn plain_listener() -> SocketAddr {
        let answer = |mut stream: TcpStream| {
            stream.read_exact(&mut [0]).unwrap();
            stream.write_all(&[0]).unwrap();
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().take(TIMED_CALLS).flatten() {
                if cfg!(windows) {
                    thread::spawn(move || answer(stream));
                } else {
                    answer(stream);
                }
            }
        });
        address
    }

    /// Each call on a new connection is accepted at once. The machine may be busy with all the other tests: a plain
    /// question, asked beside each call, says how long it takes to hear one.
    #[test]
    fn passing_new_connections_are_accepted_without_waiting_for_a_poll() {
        let server = started_server();
        let cookie = RpcCookie::from_cookie_text("user:pass").unwrap();
        let mut client = RpcClient::new(server.local_address(), cookie);
        let plain = plain_listener();
        let (mut calls, mut plain_questions) = (Vec::new(), Vec::new());
        for _ in 0..TIMED_CALLS {
            let started = Instant::now();
            let answer = client.call("getblockcount", &json!([]), STOP_WAIT);
            calls.push(started.elapsed());
            assert_eq!(answer.unwrap(), json!(0));

            let plain_started = Instant::now();
            let mut stream = TcpStream::connect(plain).unwrap();
            stream.write_all(&[0]).unwrap();
            stream.read_exact(&mut [0]).unwrap();
            plain_questions.push(plain_started.elapsed());
        }
        server.stop();

        let (call, plain_question) = (median_of(calls), median_of(plain_questions));
        // The work of a call goes through three threads, that of a plain question through one.
        let allowed = ACCEPTED_AT_ONCE + 3 * plain_question;
        assert!(
            call < allowed,
            "{call:?} for a call, {plain_question:?} for a plain question"
        );
    }

    /// A stop with no client in sight still ends: the accept loop, blocked on its listener, is
    /// woken.
    #[test]
    fn inverse_a_stop_wakes_the_accept_loop_waiting_for_a_client() {
        let server = started_server();
        let (stopped_sender, stopped) = mpsc::channel();
        thread::spawn(move || {
            server.stop();
            stopped_sender.send(()).unwrap();
        });

        assert_eq!(stopped.recv_timeout(STOP_WAIT), Ok(()));
    }

    #[test]
    fn passing_a_call_is_answered_with_json_and_a_newline() {
        let reply = answer(&post("{\"method\":\"getblockcount\",\"id\":1}"));
        assert_eq!(reply.status, HttpStatus::Success);
        assert_eq!(reply.body, b"{\"result\":0,\"error\":null,\"id\":1}\n");
    }

    #[test]
    fn breaking_bad_json_an_unknown_method_and_no_password_get_the_statuses() {
        let parse = answer(&post("{"));
        assert_eq!(parse.status, HttpStatus::InternalServerError);
        assert_eq!(parse.body, b"{\"result\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"},\"id\":null}\n");
        let unknown = answer(&post("{\"method\":\"nosuch\",\"id\":1}"));
        assert_eq!(unknown.status, HttpStatus::NotFound);
        let mut anonymous = post("{}");
        anonymous.headers.clear();
        let refused = answer(&anonymous);
        assert_eq!(refused.status, HttpStatus::Unauthorized);
        assert_eq!(
            refused.headers,
            vec![(
                "WWW-Authenticate".to_owned(),
                "Basic realm=\"jsonrpc\"".to_owned()
            )]
        );
    }

    #[test]
    fn neutral_a_version_2_error_is_still_http_200() {
        let reply = answer(&post(
            "{\"jsonrpc\":\"2.0\",\"method\":\"nosuch\",\"id\":7}",
        ));
        assert_eq!(reply.status, HttpStatus::Success);
        assert_eq!(
            reply.body,
            b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":7}\n"
        );
        let notification = answer(&post("{\"jsonrpc\":\"2.0\",\"method\":\"getblockcount\"}"));
        assert_eq!(notification.status, HttpStatus::NoContent);
        assert_eq!(notification.body, b"");
    }

    #[test]
    fn neutral_a_batch_of_notifications_has_no_answer_even_for_one_without_a_method() {
        let reply = answer(&post(
            r#"[{"jsonrpc":"2.0","method":"getblockcount"},{"jsonrpc":"2.0","pizza":"sausage"}]"#,
        ));
        assert_eq!(reply.status, HttpStatus::NoContent);
        assert_eq!(reply.body, b"");
    }

    #[test]
    fn inverse_a_batch_answers_each_call_in_order() {
        let reply = answer(&post(
            "[{\"method\":\"getblockcount\",\"id\":1},{\"method\":\"nosuch\",\"id\":2},5]",
        ));
        assert_eq!(reply.status, HttpStatus::Success);
        let text = String::from_utf8(reply.body).unwrap();
        assert!(text.starts_with(
            "[{\"result\":0,\"error\":null,\"id\":1},{\"result\":null,\"error\":{\"code\":-32601"
        ));
        assert!(text.contains("\"message\":\"Invalid Request object\"},\"id\":null}]"));
    }

    #[test]
    fn derived_other_paths_and_methods_are_refused_before_any_handler() {
        let mut get = post("");
        get.method = HttpMethod::Get;
        assert_eq!(
            answer(&get).body,
            b"JSONRPC server handles only POST requests"
        );
        let mut elsewhere = post("");
        elsewhere.target = "/rest/chaininfo.json".to_owned();
        assert_eq!(answer(&elsewhere).status, HttpStatus::NotFound);
        let mut unknown = post("");
        unknown.method = HttpMethod::Unknown;
        assert_eq!(answer(&unknown).status, HttpStatus::BadMethod);
    }

    /// A request whose parameters nest `depth` arrays, the whole request one level more.
    fn nested_request(depth: usize) -> Vec<u8> {
        let mut text = String::from("{\"method\":\"getblockcount\",\"params\":");
        text.push_str(&"[".repeat(depth));
        text.push_str(&"]".repeat(depth));
        text.push('}');
        text.into_bytes()
    }

    /// A request nested deeper than `serde_json`'s 128 levels and within the 512 is read.
    #[test]
    fn passing_a_request_nested_within_512_levels_is_read() {
        assert!(read_request(&nested_request(300)).is_some());
        assert!(read_request(&nested_request(511)).is_some());
    }

    /// Past the 512 levels, the request is the parse error.
    #[test]
    fn breaking_a_request_nested_past_512_levels_is_a_parse_error() {
        assert_eq!(read_request(&nested_request(512)), None);
    }

    /// An ordinary request reads as `serde_json` read it, so that no handler sees a change.
    #[test]
    fn neutral_an_ordinary_request_reads_as_before() {
        let body = br#"{"jsonrpc":"2.0","id":7,"method":"getblock","params":["00ab",2,true,null,1.5e3,{"a":"b"}]}"#;

        let read = read_request(body).unwrap();

        assert_eq!(read.value, serde_json::from_slice::<Value>(body).unwrap());
        assert_eq!(read.refuse_a_repeated_key(ONLY_CALL), Ok(()));
    }

    /// An amount is the number that the caller wrote, digit for digit: one that does not fit is refused, never rounded, and one that fits is
    /// taken however long it is written. A number past those of the processor spoils its own call alone.
    #[test]
    fn breaking_an_amount_is_read_as_it_was_written() {
        let amount_of = |text: &str| {
            let body = format!(r#"{{"method":"a","params":[{text}]}}"#);
            let read = read_request(body.as_bytes()).unwrap();
            crate::rpc::amount::amount_from_value(&read.value["params"][0])
                .map_err(|error| error.message)
        };

        for refused in [
            "21000000.000000001",
            "7232074.61379938000000001",
            "0.00004487e-400",
            "5969000e-811",
            "1e400",
        ] {
            assert_eq!(
                amount_of(refused),
                Err("Invalid amount".to_owned()),
                "{refused}"
            );
        }
        for (written, sats) in [
            ("5104849.7227138800000000000", 510_484_972_271_388),
            ("210000.0000000000000e-11", 210),
            ("556065434782449000000000e-17", 556_065_434_782_449),
            ("20999999.99999999", 2_099_999_999_999_999),
            ("1", 100_000_000),
        ] {
            assert_eq!(amount_of(written), Ok(sats), "{written}");
        }
    }

    /// Of a key written twice, the first is read: a filter in front of the node that reads the
    /// first sees the call the node runs.
    #[test]
    fn derived_a_key_given_twice_keeps_its_first_value() {
        let body = br#"{"method":"a","id":1,"method":"b","id":2,"params":[1],"params":[2]}"#;

        let read = read_request(body).unwrap();

        assert_eq!(read.value, json!({"method": "a", "id": 1, "params": [1]}));
        assert_eq!(read.refuse_a_repeated_key(ONLY_CALL), Ok(()));
    }

    /// A parameter written twice is refused with the error, named or held in another, alone or in a
    /// batch; the other calls of the batch are answered.
    #[test]
    fn breaking_a_parameter_given_twice_is_refused_wherever_it_is() {
        let refused = |name: &str| {
            Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                &format!("Parameter {name} specified multiple times"),
            ))
        };
        let named = br#"{"method":"getblockhash","params":{"height":0,"height":1}}"#;
        let paid_twice = br#"{"method":"sendmany","params":["",{"addr":1,"other":2,"addr":3}]}"#;
        let batch = br#"[{"method":"uptime"},{"method":"a","params":{"b":[{"c":1,"c":1}]}}]"#;

        let read = |body: &[u8]| read_request(body).unwrap();

        assert_eq!(
            read(named).refuse_a_repeated_key(ONLY_CALL),
            refused("height")
        );
        assert_eq!(
            read(paid_twice).refuse_a_repeated_key(ONLY_CALL),
            refused("addr")
        );
        assert_eq!(read(batch).refuse_a_repeated_key(0), Ok(()));
        assert_eq!(read(batch).refuse_a_repeated_key(1), refused("c"));
    }

    #[test]
    fn breaking_an_output_given_twice_is_named_as_one() {
        let refusal_of = |outputs: &str| {
            let body = format!(r#"{{"method":"createrawtransaction","params":[[],{outputs}]}}"#);
            let read = read_request(body.as_bytes()).unwrap();
            read.refuse_a_repeated_key(ONLY_CALL).unwrap_err().message
        };
        let address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        assert_eq!(
            refusal_of(&format!(r#"{{"{address}":1,"{address}":2}}"#)),
            format!("Invalid parameter, duplicated address: {address}")
        );
        assert_eq!(
            refusal_of(r#"{"data":"aa","data":"bb"}"#),
            "Invalid parameter, duplicate key: data"
        );
    }

    fn queue_of(places: usize) -> WorkQueue {
        WorkQueue {
            work: Mutex::new(Work::default()),
            changed: Condvar::new(),
            depth: 4,
            places,
        }
    }

    /// A request that waits, and the end its reply comes to.
    fn waiting_job() -> (Job, Receiver<HttpReply>) {
        let mut parser = RequestParser::new();
        let request = parser.push_bytes(b"GET /none HTTP/1.1\r\n\r\n");
        let request = request.unwrap().unwrap();
        let (reply, answer) = mpsc::channel();
        (Job { request, reply }, answer)
    }

    #[test]
    fn passing_a_free_place_is_for_the_thread_of_the_connection() {
        let queue = queue_of(1);
        let is_stopping = AtomicBool::new(false);
        let place = queue.take_place(&is_stopping);
        assert!(place.is_some());
        assert_eq!(queue.lock().busy_places, 1);
    }

    /// Every place taken, or the node stopping: the request waits its turn, or is refused, as it always was.
    #[test]
    fn breaking_no_place_is_given_past_the_last_or_at_the_stop() {
        let queue = queue_of(2);
        let is_stopping = AtomicBool::new(false);
        let _first = queue.take_place(&is_stopping).unwrap();
        let _second = queue.take_place(&is_stopping).unwrap();
        assert!(queue.take_place(&is_stopping).is_none());

        let at_the_stop = queue_of(2);
        is_stopping.store(true, Ordering::Release);
        assert!(at_the_stop.take_place(&is_stopping).is_none());
    }

    /// A request that came later does not pass before one that waits.
    #[test]
    fn neutral_a_request_that_waits_keeps_its_turn() {
        let queue = queue_of(1);
        let is_stopping = AtomicBool::new(false);
        let (job, _answer) = waiting_job();
        assert!(queue.submit(job).is_ok());
        assert!(queue.take_place(&is_stopping).is_none());
        let (_job, place) = queue.take(&is_stopping).unwrap();
        drop(place);
        assert!(queue.take_place(&is_stopping).is_some());
    }

    #[test]
    fn inverse_a_place_given_back_goes_to_the_request_that_waits() {
        let queue = queue_of(1);
        let is_stopping = AtomicBool::new(false);
        let place = queue.take_place(&is_stopping).unwrap();
        let (job, answer) = waiting_job();
        assert!(queue.submit(job).is_ok());
        thread::scope(|scope| {
            scope.spawn(|| {
                let (taken, _place) = queue.take(&is_stopping).unwrap();
                taken.reply.send(unauthorized()).unwrap();
            });
            let too_soon = answer.recv_timeout(Duration::from_millis(50));
            assert!(too_soon.is_err());
            drop(place);
            assert!(answer.recv_timeout(STOP_WAIT).is_ok());
        });
        assert_eq!(queue.lock().busy_places, 0);
    }

    /// However many connections there are, `-rpcthreads` calls are answered at once, no more, and the stop waits for them.
    #[test]
    fn derived_the_places_are_never_more_than_said() {
        const PLACES: usize = 3;
        let queue = queue_of(PLACES);
        let is_stopping = AtomicBool::new(false);
        let most_seen = AtomicUsize::new(0);
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        if let Some(_place) = queue.take_place(&is_stopping) {
                            most_seen.fetch_max(queue.lock().busy_places, Ordering::AcqRel);
                        }
                    }
                });
            }
        });
        assert!(most_seen.load(Ordering::Acquire) <= PLACES);
        let last = queue.take_place(&is_stopping).unwrap();
        is_stopping.store(true, Ordering::Release);
        thread::scope(|scope| {
            let worker = scope.spawn(|| queue.take(&is_stopping).is_none());
            thread::sleep(IDLE_WORKER_STOP_CHECK);
            assert!(!worker.is_finished());
            drop(last);
            assert!(worker.join().unwrap());
        });
    }
}
