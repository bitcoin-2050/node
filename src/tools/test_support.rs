//! Helpers of the programs' tests: scratch directories, a played terminal, and a fake JSON-RPC
//! server that records what it is sent.

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread::JoinHandle;

use super::terminal::{Echo, Terminal};

/// A fresh, empty directory for one test, under the system's temporary directory.
pub(crate) fn scratch_directory(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder().join(name);
    if directory.exists() {
        std::fs::remove_dir_all(&directory).unwrap();
    }
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// A terminal whose answers the test chooses, and which records each echo change.
#[derive(Debug, Default)]
pub(crate) struct PlayedTerminal {
    pub(crate) is_stdin_terminal: bool,
    pub(crate) is_stdout_terminal: bool,
    pub(crate) is_stdin_ready: bool,
    pub(crate) echo_changes: RefCell<Vec<Echo>>,
}

impl Terminal for PlayedTerminal {
    fn is_stdin_terminal(&self) -> bool {
        self.is_stdin_terminal
    }

    fn is_stdout_terminal(&self) -> bool {
        self.is_stdout_terminal
    }

    fn is_stdin_ready(&self) -> bool {
        self.is_stdin_ready
    }

    fn set_stdin_echo(&self, echo: Echo) {
        self.echo_changes.borrow_mut().push(echo);
    }
}

/// One request the fake server received.
#[derive(Debug, Clone)]
pub(crate) struct ReceivedRequest {
    /// `POST /wallet/x HTTP/1.1`.
    pub(crate) request_line: String,
    /// The headers' lines.
    pub(crate) headers: Vec<String>,
    /// The body.
    pub(crate) body: String,
}

impl ReceivedRequest {
    /// The value of the header `name`.
    pub(crate) fn header(&self, name: &str) -> Option<String> {
        let prefix = format!("{name}: ");
        self.headers
            .iter()
            .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
    }
}

/// A server on the loopback answering each connection with the next of `replies` (status, body),
/// then closing it; joined, it gives what it received.
pub(crate) fn fake_server(replies: Vec<(u16, String)>) -> (u16, JoinHandle<Vec<ReceivedRequest>>) {
    fake_server_that_first(replies, || {})
}

/// The same, which calls `before_replying` once a request is read, before each reply.
pub(crate) fn fake_server_that_first(
    replies: Vec<(u16, String)>,
    before_replying: impl Fn() + Send + 'static,
) -> (u16, JoinHandle<Vec<ReceivedRequest>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut received = Vec::new();
        for (status, body) in replies {
            let (mut stream, _) = listener.accept().unwrap();
            received.push(read_request(&mut stream));
            before_replying();
            let reply = format!(
                "HTTP/1.1 {status} Reason\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
        received
    });
    (port, handle)
}

fn read_request(stream: &mut std::net::TcpStream) -> ReceivedRequest {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    let headers_end = loop {
        let count = stream.read(&mut buffer).unwrap();
        assert!(count > 0, "the client closed before its headers");
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let head = String::from_utf8(bytes[..headers_end - 4].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap().to_owned();
    let headers: Vec<String> = lines.map(str::to_owned).collect();
    let length: usize = headers
        .iter()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
    while bytes.len() < headers_end + length {
        let count = stream.read(&mut buffer).unwrap();
        bytes.extend_from_slice(&buffer[..count]);
    }
    let body = String::from_utf8(bytes[headers_end..headers_end + length].to_vec()).unwrap();
    ReceivedRequest {
        request_line,
        headers,
        body,
    }
}
