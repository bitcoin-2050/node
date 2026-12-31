//! A SOCKS5 proxy for the tests: it reads each request byte by byte, keeps what it was asked for,
//! and leads to the addresses the test gave it.
#![allow(
    dead_code,
    reason = "shared by several test programs, each using its own part"
)]

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const SOCKS_VERSION: u8 = 5;
const NO_AUTHENTICATION: u8 = 0;
const USER_AND_PASSWORD: u8 = 2;
const HOST_BY_NAME: u8 = 3;
const HOST_UNREACHABLE: u8 = 4;

/// What the node asked the proxy for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyRequest {
    /// The host, as the node wrote it, and the port.
    pub(crate) host: String,
    pub(crate) port: u16,
    /// The user name and the password, when the node offered some.
    pub(crate) credentials: Option<(String, String)>,
}

/// The proxy, listening until the test ends.
pub(crate) struct FakeProxy {
    pub(crate) address: SocketAddr,
    requests: Arc<Mutex<Vec<ProxyRequest>>>,
}

impl FakeProxy {
    /// A proxy that leads each `host:port` of `routes` to its address, and says of any other host
    /// that it cannot be reached.
    pub(crate) fn leading_to(routes: &[(&str, SocketAddr)]) -> FakeProxy {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let mut route_table = HashMap::new();
        for (host, target) in routes {
            route_table.insert((*host).to_owned(), *target);
        }
        let route_table = Arc::new(route_table);
        let seen = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let route_table = Arc::clone(&route_table);
                let seen = Arc::clone(&seen);
                thread::spawn(move || serve(stream, &route_table, &seen));
            }
        });
        FakeProxy { address, requests }
    }

    /// A proxy that leads nowhere.
    pub(crate) fn leading_nowhere() -> FakeProxy {
        FakeProxy::leading_to(&[])
    }

    /// Every request so far, in the order they were read.
    pub(crate) fn requests(&self) -> Vec<ProxyRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// The hosts asked for so far, as `host:port`.
    pub(crate) fn hosts(&self) -> Vec<String> {
        let requests = self.requests();
        requests
            .iter()
            .map(|request| format!("{}:{}", request.host, request.port))
            .collect()
    }

    /// Waits until `is_enough` holds of the hosts asked for; whether it did within `patience`.
    pub(crate) fn wait_for(
        &self,
        patience: Duration,
        is_enough: impl Fn(&[String]) -> bool,
    ) -> bool {
        let started = Instant::now();
        while started.elapsed() < patience {
            if is_enough(&self.hosts()) {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        is_enough(&self.hosts())
    }
}

/// One connection of the node: a request that does not read is a failure of the node, written on
/// the standard error, and closes the connection.
fn serve(
    mut node: TcpStream,
    routes: &HashMap<String, SocketAddr>,
    seen: &Mutex<Vec<ProxyRequest>>,
) {
    let request = match read_request(&mut node) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("the fake proxy could not read a request: {error}");
            return;
        }
    };
    let route = routes.get(&format!("{}:{}", request.host, request.port));
    seen.lock().unwrap().push(request);
    let target = route.and_then(|target| TcpStream::connect(target).ok());
    let Some(target) = target else {
        node.write_all(&[SOCKS_VERSION, HOST_UNREACHABLE, 0, 1, 0, 0, 0, 0, 0, 0])
            .ok();
        return;
    };
    let is_answered = node.write_all(&[SOCKS_VERSION, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    if is_answered.is_ok() {
        carry_both_ways(&node, &target);
    }
}

fn read_request(node: &mut TcpStream) -> io::Result<ProxyRequest> {
    let [version, method_count] = read_bytes::<2>(node)?;
    check(version == SOCKS_VERSION, "the greeting is of version 5")?;
    let methods = read_vector(node, usize::from(method_count))?;
    let credentials = if methods.contains(&USER_AND_PASSWORD) {
        node.write_all(&[SOCKS_VERSION, USER_AND_PASSWORD])?;
        Some(read_credentials(node)?)
    } else {
        check(methods == [NO_AUTHENTICATION], "no other method is offered")?;
        node.write_all(&[SOCKS_VERSION, NO_AUTHENTICATION])?;
        None
    };
    let request = read_bytes::<4>(node)?;
    let expected = [SOCKS_VERSION, 1, 0, HOST_BY_NAME];
    check(request == expected, "the request is to connect to a name")?;
    let host = read_text(node)?;
    let port = u16::from_be_bytes(read_bytes::<2>(node)?);
    Ok(ProxyRequest {
        host,
        port,
        credentials,
    })
}

fn read_credentials(node: &mut TcpStream) -> io::Result<(String, String)> {
    let [version] = read_bytes::<1>(node)?;
    check(version == 1, "the authentication is of version 1")?;
    let user = read_text(node)?;
    let password = read_text(node)?;
    node.write_all(&[1, 0])?;
    Ok((user, password))
}

fn check(is_as_expected: bool, expectation: &str) -> io::Result<()> {
    if is_as_expected {
        return Ok(());
    }
    Err(io::Error::other(expectation.to_owned()))
}

fn read_bytes<const SIZE: usize>(node: &mut TcpStream) -> io::Result<[u8; SIZE]> {
    let mut bytes = [0_u8; SIZE];
    node.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_vector(node: &mut TcpStream, size: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0_u8; size];
    node.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_text(node: &mut TcpStream) -> io::Result<String> {
    let [length] = read_bytes::<1>(node)?;
    let bytes = read_vector(node, usize::from(length))?;
    String::from_utf8(bytes).map_err(io::Error::other)
}

/// Carries the bytes both ways until either side closes.
fn carry_both_ways(node: &TcpStream, target: &TcpStream) {
    thread::scope(|scope| {
        scope.spawn(|| carry(node, target));
        carry(target, node);
    });
}

fn carry(mut source: &TcpStream, mut sink: &TcpStream) {
    // Either side may go first: its end is the end of the other's.
    io::copy(&mut source, &mut sink).ok();
    sink.shutdown(Shutdown::Write).ok();
}

/// Carries a connection to a socket of the file system on to `address`, on a thread of its own.
#[cfg(unix)]
pub(crate) fn lead_on(stream: std::os::unix::net::UnixStream, address: SocketAddr) {
    let node = TcpStream::from(std::os::fd::OwnedFd::from(stream));
    let proxy = TcpStream::connect(address).unwrap();
    thread::spawn(move || carry_both_ways(&node, &proxy));
}
