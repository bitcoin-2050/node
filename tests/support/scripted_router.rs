//! A router of this machine alone, which answers the questions about ports as a test says, and keeps them all.

#![allow(
    dead_code,
    clippy::unwrap_used,
    reason = "each test takes what it needs, and a failure here is its failure"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const LOOK_INTERVAL: Duration = Duration::from_millis(20);
/// The size of a question of the newer protocol, and of its answer.
const PCP_BYTES: usize = 60;

/// The router, until it is dropped.
pub(crate) struct ScriptedRouter {
    pub(crate) address: SocketAddr,
    questions: Arc<Mutex<Vec<Vec<u8>>>>,
    is_stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ScriptedRouter {
    /// A router of IPv4 that sends every datagram of `answers_to` a question.
    pub(crate) fn start(
        answers_to: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> ScriptedRouter {
        ScriptedRouter::start_at(Ipv4Addr::LOCALHOST.into(), answers_to)
    }

    /// The same, of IPv6.
    pub(crate) fn start_v6(
        answers_to: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> ScriptedRouter {
        ScriptedRouter::start_at(Ipv6Addr::LOCALHOST.into(), answers_to)
    }

    fn start_at(
        host: IpAddr,
        mut answers_to: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> ScriptedRouter {
        let socket = UdpSocket::bind((host, 0)).unwrap();
        socket.set_read_timeout(Some(LOOK_INTERVAL)).unwrap();
        let address = socket.local_addr().unwrap();
        let questions = Arc::new(Mutex::new(Vec::new()));
        let is_stopping = Arc::new(AtomicBool::new(false));
        let (kept, stop) = (Arc::clone(&questions), Arc::clone(&is_stopping));
        let thread = thread::spawn(move || {
            let mut datagram = [0; 2_048];
            while !stop.load(Ordering::Acquire) {
                let Ok((length, sender)) = socket.recv_from(&mut datagram) else {
                    continue;
                };
                let question = datagram[..length].to_vec();
                let answers = answers_to(&question);
                kept.lock().unwrap().push(question);
                for answer in answers {
                    // The node may have left: its port is then closed.
                    socket.send_to(&answer, sender).ok();
                }
            }
        });
        ScriptedRouter {
            address,
            questions,
            is_stopping,
            thread: Some(thread),
        }
    }

    /// Every question so far, in order.
    pub(crate) fn questions(&self) -> Vec<Vec<u8>> {
        self.questions.lock().unwrap().clone()
    }
}

impl Drop for ScriptedRouter {
    fn drop(&mut self) {
        self.is_stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
    }
}

/// The answer of the newer protocol to `question`: the port is opened at `external` for `lifetime_seconds`.
pub(crate) fn opened_by_pcp(
    question: &[u8],
    external: SocketAddr,
    lifetime_seconds: u32,
) -> Vec<u8> {
    assert_eq!(question.len(), PCP_BYTES);
    let mut answer = question.to_vec();
    answer[1] = 0x81;
    answer[4..8].copy_from_slice(&lifetime_seconds.to_be_bytes());
    answer[8..24].fill(0);
    answer[42..44].copy_from_slice(&external.port().to_be_bytes());
    let address = match external.ip() {
        IpAddr::V4(address) => address.to_ipv6_mapped(),
        IpAddr::V6(address) => address,
    };
    answer[44..60].copy_from_slice(&address.octets());
    answer
}
