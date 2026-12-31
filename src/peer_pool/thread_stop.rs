//! How the pool ends a peer's reading thread: it closes the reading side of the socket the thread
//! sleeps on, and the buffers it may wait for.

use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::clock::Instant;
use crate::flow_control::ByteGauge;
use crate::peer::PeerLink;

/// What the pool and the thread share: whether the thread is asked to end, and what it may be
/// asleep on.
#[derive(Debug)]
pub(super) struct ThreadStop {
    /// Set before the socket is closed, and with it held: the thread looks there when the system tells it nothing.
    is_asked: Arc<AtomicBool>,
    /// The socket, once the thread has one.
    socket: Mutex<Option<Arc<TcpStream>>>,
    /// The send buffer the thread waits on when its peer no longer reads, and the receive buffer it
    /// waits on when the coordinator is late.
    buffers: [Arc<ByteGauge>; 2],
}

/// The pool's end: dropped with the peer's record, whatever drops it, it asks the thread to end.
#[derive(Debug)]
pub(super) struct ThreadStopHandle(Arc<ThreadStop>);

impl ThreadStop {
    /// The two ends, for a thread whose buffers are `sending` and `received`.
    pub(super) fn new(
        sending: Arc<ByteGauge>,
        received: Arc<ByteGauge>,
    ) -> (ThreadStopHandle, Arc<ThreadStop>) {
        let stop = Arc::new(ThreadStop {
            is_asked: Arc::default(),
            socket: Mutex::default(),
            buffers: [sending, received],
        });
        (ThreadStopHandle(Arc::clone(&stop)), stop)
    }

    /// The thread reads `link` from now on: its reads end when it is asked to.
    pub(super) fn watch_link(&self, link: &mut PeerLink) {
        link.end_the_reads_once(Arc::clone(&self.is_asked));
        self.watch(link.socket());
    }

    /// The thread reads `socket` from now on; one asked to end already finds it closed.
    pub(super) fn watch(&self, socket: Arc<TcpStream>) {
        let mut watched = self.lock();
        if self.is_asked() {
            end_reading(&socket);
        }
        *watched = Some(socket);
    }

    /// Whether the pool asked the thread to end: what the thread then meets, a socket or a buffer
    /// closed, is no fault of the peer.
    pub(super) fn is_asked(&self) -> bool {
        self.is_asked.load(Ordering::Acquire)
    }

    fn ask(&self) {
        let watched = self.lock();
        self.is_asked.store(true, Ordering::Release);
        if let Some(socket) = &*watched {
            end_reading(socket);
        }
        drop(watched);
        for buffer in &self.buffers {
            buffer.close();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Arc<TcpStream>>> {
        // Each change is whole: a thread that panicked leaves nothing half done.
        self.socket.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// How often [`ThreadStopHandle::wait_for_the_thread`] looks.
const END_POLL_INTERVAL: Duration = Duration::from_millis(1);

impl ThreadStopHandle {
    /// Tells the peer nothing more comes: it reads what it was sent, then closes, which ends the
    /// thread by itself.
    pub(super) fn end_sending(&self) {
        if let Some(socket) = &*self.0.lock() {
            // Refused when the connection is over already.
            socket.shutdown(Shutdown::Write).ok();
        }
    }

    /// Waits until the thread ended, or `deadline`.
    pub(super) fn wait_for_the_thread(&self, deadline: Instant) {
        // The thread holds the other end until it is over.
        while Arc::strong_count(&self.0) > 1 && Instant::now() < deadline {
            std::thread::sleep(END_POLL_INTERVAL);
        }
    }
}

impl Drop for ThreadStopHandle {
    fn drop(&mut self) {
        self.0.ask();
    }
}

/// Ends the reads of `socket`, the one under way included; on Windows, the next ones only.
fn end_reading(socket: &TcpStream) {
    // Refused when the connection is over already: its reads end by themselves.
    socket.shutdown(Shutdown::Read).ok();
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    use super::{ThreadStop, ThreadStopHandle};
    use crate::clock::Instant;
    use crate::flow_control::{ByteGauge, GaugeWait};

    const PATIENCE: Duration = Duration::from_secs(10);

    fn stop_and_buffers() -> (ThreadStopHandle, Arc<ThreadStop>, [Arc<ByteGauge>; 2]) {
        let sending = Arc::new(ByteGauge::new());
        let received = Arc::new(ByteGauge::new());
        let (handle, stop) = ThreadStop::new(Arc::clone(&sending), Arc::clone(&received));
        (handle, stop, [sending, received])
    }

    fn connected_pair() -> (Arc<TcpStream>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (theirs, _address) = listener.accept().unwrap();
        (Arc::new(ours), theirs)
    }

    /// Windows lets a read under way wait: there, the link looks by itself (`crate::peer`).
    #[cfg(unix)]
    #[test]
    fn passing_a_thread_asleep_on_its_socket_wakes_when_the_pool_leaves_the_peer() {
        use std::sync::mpsc::{self, RecvTimeoutError};
        use std::thread;

        /// Long enough to see that a thread sleeps.
        const A_WHILE: Duration = Duration::from_millis(200);
        let (handle, stop, _buffers) = stop_and_buffers();
        let (ours, _theirs) = connected_pair();
        stop.watch(Arc::clone(&ours));
        let (sender, read) = mpsc::channel();
        let reading = thread::spawn(move || {
            let size = (&*ours).read(&mut [0_u8; 1]).unwrap();
            sender.send(size).unwrap();
        });
        assert_eq!(read.recv_timeout(A_WHILE), Err(RecvTimeoutError::Timeout));

        drop(handle);

        assert_eq!(read.recv_timeout(PATIENCE), Ok(0));
        assert!(stop.is_asked());
        reading.join().unwrap();
    }

    #[test]
    fn inverse_a_thread_asked_to_end_before_it_has_its_socket_finds_it_closed() {
        let (handle, stop, _buffers) = stop_and_buffers();
        let (ours, _theirs) = connected_pair();
        drop(handle);

        stop.watch(Arc::clone(&ours));

        assert_eq!((&*ours).read(&mut [0_u8; 1]).unwrap(), 0);
    }

    #[test]
    fn derived_a_thread_waiting_for_a_buffer_is_woken_too() {
        let (handle, _stop, buffers) = stop_and_buffers();
        for buffer in &buffers {
            buffer.add(2);
        }

        drop(handle);

        for buffer in &buffers {
            let waited = buffer.wait_until_at_most(1, Instant::now() + PATIENCE);
            assert_eq!(waited, GaugeWait::Closed);
        }
    }

    #[test]
    fn neutral_a_thread_nobody_asks_to_end_keeps_its_socket_and_its_buffers() {
        let (_handle, stop, buffers) = stop_and_buffers();
        let (ours, mut theirs) = connected_pair();
        stop.watch(Arc::clone(&ours));

        std::io::Write::write_all(&mut theirs, b"x").unwrap();

        assert_eq!((&*ours).read(&mut [0_u8; 1]).unwrap(), 1);
        assert!(!stop.is_asked());
        assert!(buffers.iter().all(|buffer| !buffer.is_closed()));
    }
}
