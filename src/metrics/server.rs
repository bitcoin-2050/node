//! The thread that gives the measures: one request at a time, `GET /metrics` and nothing else.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use bitcoin2050_p2p::connection::close_once_read;

use super::readings::measures_of;
use crate::accept_failures::{ACCEPT_FAILURE_PAUSE, AcceptFailures, AcceptStep};
use crate::accept_wait::{AcceptStop, AcceptWait, AcceptWake, accept_wait};
use crate::clock::Instant;
use crate::rpc::context::RpcContext;
use crate::rpc::http::{
    HttpMethod, HttpReply, HttpRequest, HttpStatus, HttpVersion, RequestConnection, RequestParser,
    serialize_reply,
};

/// The one path.
const METRICS_PATH: &str = "/metrics";
/// The text format of Prometheus.
const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
/// How long a client may take in all, to ask and then to read, before the second it has to close: the
/// next one waits for it.
const CLIENT_TIME_LIMIT: Duration = Duration::from_secs(5);
/// The listener's name in the log.
const LISTENER_NAME: &str = "metrics";
const READ_CHUNK_BYTES: usize = 1_024;

/// The thread, running.
#[derive(Debug)]
pub struct MetricsServer {
    address: SocketAddr,
    stop: AcceptStop,
    thread: JoinHandle<()>,
}

impl MetricsServer {
    /// Listens on `address`, and answers with the measures of `context`.
    ///
    /// # Errors
    ///
    /// The system's: the address is taken, or is not this computer's.
    pub fn start(address: SocketAddr, context: Arc<RpcContext>) -> io::Result<MetricsServer> {
        let listener = TcpListener::bind(address)?;
        // Port 0 asks the system for one.
        let bound_address = listener.local_addr()?;
        let (stop, wait) = accept_wait()?;
        let thread = thread::Builder::new()
            .name(LISTENER_NAME.to_owned())
            .spawn(move || serve(&listener, &wait, &context))?;
        Ok(MetricsServer {
            address: bound_address,
            stop,
            thread,
        })
    }

    /// Where it listens.
    #[must_use]
    pub fn local_address(&self) -> SocketAddr {
        self.address
    }

    /// Ends the thread, once the client it serves is done.
    pub fn stop(self) {
        drop(self.stop);
        // A thread that panicked has nothing left to finish.
        self.thread.join().ok();
    }
}

fn serve(listener: &TcpListener, wait: &AcceptWait, context: &RpcContext) {
    let accept_failures = AcceptFailures::new(LISTENER_NAME);
    while let Ok(AcceptWake::ConnectionWaiting) = wait.until_connection_or_stop(listener) {
        match listener.accept() {
            // A client gone before its answer needs none.
            Ok((stream, _client)) => serve_client(stream, context).unwrap_or_default(),
            Err(refused) => match accept_failures.take(&refused, Instant::now()) {
                AcceptStep::WaitForConnection => {}
                AcceptStep::PauseAfterFailure => thread::sleep(ACCEPT_FAILURE_PAUSE),
            },
        }
    }
}

/// Reads one request, answers it and closes the connection.
fn serve_client(mut stream: TcpStream, context: &RpcContext) -> io::Result<()> {
    let deadline = Instant::now() + CLIENT_TIME_LIMIT;
    stream.set_nonblocking(false)?;
    let (reply, version) = match read_request(&mut stream, deadline)? {
        Some(request) => (answer(&request, context), request.version),
        None => (bad_request(), HttpVersion::ONE_ONE),
    };
    let connection = RequestConnection::closing(version);
    let (bytes, _closed) = serialize_reply(&reply, connection, SystemTime::now());
    stream.set_write_timeout(Some(time_left(deadline)?))?;
    stream.write_all(&bytes)?;
    // A request refused before its end was read: closed at once, its client would lose the answer.
    close_once_read(&stream)
}

/// The request, or `None` when what comes is none, or brings a body: no answer here needs one.
fn read_request(stream: &mut TcpStream, deadline: Instant) -> io::Result<Option<HttpRequest>> {
    let mut parser = RequestParser::new();
    let mut chunk = [0_u8; READ_CHUNK_BYTES];
    loop {
        stream.set_read_timeout(Some(time_left(deadline)?))?;
        let received = stream.read(&mut chunk)?;
        if received == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        match parser.push_bytes(chunk.get(..received).unwrap_or_default()) {
            Ok(Some(request)) => return Ok(Some(request)),
            Ok(None) if parser.awaited_body().is_none() => {}
            Ok(None) | Err(_) => return Ok(None),
        }
    }
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn answer(request: &HttpRequest, context: &RpcContext) -> HttpReply {
    let path = request.target.split('?').next().unwrap_or_default();
    if path != METRICS_PATH {
        return HttpReply::no_store_error(HttpStatus::NotFound, "Only /metrics is here\n");
    }
    if request.method != HttpMethod::Get {
        return HttpReply::no_store_error(HttpStatus::BadMethod, "Only GET is answered\n");
    }
    HttpReply::new(HttpStatus::Success, measures_of(context).into_bytes())
        .with_header("Cache-Control", "no-store")
        .with_header("Content-Type", METRICS_CONTENT_TYPE)
}

fn bad_request() -> HttpReply {
    HttpReply::no_store_error(HttpStatus::BadRequest, "The request does not read\n")
}
