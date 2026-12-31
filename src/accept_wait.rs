//! How an accept thread waits: asleep until a connection comes or its owner stops it, one rule for
//! the P2P listener and the ZMQ sockets.

use std::io;
#[cfg(windows)]
use std::net::UdpSocket as WakingEnd;
#[cfg(unix)]
use std::os::unix::net::UnixStream as WakingEnd;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fd::AsFd;
use rustix::io::Errno;

/// What ended a wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptWake {
    /// A connection waits on the listener, or the listener has an error to tell: `accept` says
    /// which.
    ConnectionWaiting,
    /// The owner stopped the thread.
    Stopped,
}

/// The owner's end: dropping it wakes the thread, for good.
#[derive(Debug)]
pub struct AcceptStop {
    /// Held for its drop: the other end then reads the end of the stream, or what [`AcceptStop::drop`] says.
    #[cfg_attr(unix, expect(dead_code, reason = "held for its drop"))]
    end: WakingEnd,
}

#[cfg(windows)]
impl Drop for AcceptStop {
    fn drop(&mut self) {
        // Refused, the thread is gone already.
        self.end.send(b"stop").ok();
    }
}

/// The accept thread's end.
#[derive(Debug)]
pub struct AcceptWait {
    stopped: WakingEnd,
}

/// A wait and what stops it.
///
/// # Errors
///
/// The system's, when no descriptor is left for the pair.
pub fn accept_wait() -> io::Result<(AcceptStop, AcceptWait)> {
    let (owner_end, thread_end) = waking_pair()?;
    Ok((
        AcceptStop { end: owner_end },
        AcceptWait {
            stopped: thread_end,
        },
    ))
}

#[cfg(unix)]
fn waking_pair() -> io::Result<(WakingEnd, WakingEnd)> {
    WakingEnd::pair()
}

/// Two sockets of this machine that hear each other alone: Windows waits on nothing else beside a
/// listener. The owner's end speaks when it is dropped, and what it says is never read: the thread's end
/// has something to tell from then on.
#[cfg(windows)]
fn waking_pair() -> io::Result<(WakingEnd, WakingEnd)> {
    let any_port = (std::net::Ipv4Addr::LOCALHOST, 0);
    let (owner_end, thread_end) = (WakingEnd::bind(any_port)?, WakingEnd::bind(any_port)?);
    owner_end.connect(thread_end.local_addr()?)?;
    thread_end.connect(owner_end.local_addr()?)?;
    Ok((owner_end, thread_end))
}

impl AcceptWait {
    /// Sleeps until a connection waits on `listener` or the owner stops the thread; a stop comes
    /// first when both did.
    ///
    /// # Errors
    ///
    /// The system's refusal to wait.
    pub fn until_connection_or_stop(&self, listener: &impl AsFd) -> io::Result<AcceptWake> {
        loop {
            let mut watched = [
                PollFd::new(&self.stopped, PollFlags::IN),
                PollFd::new(listener, PollFlags::IN),
            ];
            match poll(&mut watched, None) {
                Ok(_ready_count) => {}
                Err(Errno::INTR) => continue,
                Err(errno) => return Err(errno.into()),
            }
            let [stopped, waiting] = watched;
            if !stopped.revents().is_empty() {
                return Ok(AcceptWake::Stopped);
            }
            if !waiting.revents().is_empty() {
                return Ok(AcceptWake::ConnectionWaiting);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::Duration;

    use super::{AcceptWake, accept_wait};

    /// Long enough to see that a thread sleeps.
    const A_WHILE: Duration = Duration::from_millis(200);
    const PATIENCE: Duration = Duration::from_secs(10);

    fn listener() -> TcpListener {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        listener
    }

    #[test]
    fn passing_a_connection_wakes_the_thread() {
        let listener = listener();
        let (_stop, wait) = accept_wait().unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();

        let woken = wait.until_connection_or_stop(&listener).unwrap();

        assert_eq!(woken, AcceptWake::ConnectionWaiting);
        assert!(listener.accept().is_ok());
    }

    #[test]
    fn neutral_without_a_connection_nor_a_stop_the_thread_sleeps_on() {
        let listener = listener();
        let (stop, wait) = accept_wait().unwrap();
        let (sender, woken) = mpsc::channel();
        let waiting = thread::spawn(move || {
            sender
                .send(wait.until_connection_or_stop(&listener).unwrap())
                .unwrap();
        });

        assert_eq!(woken.recv_timeout(A_WHILE), Err(RecvTimeoutError::Timeout));

        drop(stop);
        assert_eq!(woken.recv_timeout(PATIENCE), Ok(AcceptWake::Stopped));
        waiting.join().unwrap();
    }

    #[test]
    fn inverse_a_stop_comes_before_a_connection_that_waits() {
        let listener = listener();
        let (stop, wait) = accept_wait().unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        drop(stop);

        for _look in 0..2 {
            let woken = wait.until_connection_or_stop(&listener).unwrap();
            assert_eq!(woken, AcceptWake::Stopped);
        }
    }
}
