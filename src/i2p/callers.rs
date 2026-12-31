//! The peers that call the node on I2P: a thread waits for them, one after the other, and hands each to the peer pool.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use std::{fmt, io};

use super::address::I2pAddress;
use super::bridge::I2pError;
use super::session::{I2pConnection, I2pWay};
use crate::clock::Instant;
use crate::logging::LogCategory;

/// How long the thread rests after a failure, at first; twice as long after each other one.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_mins(5);
/// How often a rest looks whether the node stops.
const STOP_LOOK_INTERVAL: Duration = Duration::from_millis(250);

/// What the thread tells the pool.
#[derive(Debug)]
pub enum I2pNews {
    /// A peer called.
    Called(I2pCaller),
    /// Others may call the node at this address.
    CallableAt(I2pAddress),
    /// They no longer can.
    NotCallable,
}

/// A peer that called, and the thread that waits for the next one: it goes on once this is taken, so that no crowd waits for the pool.
#[derive(Debug)]
pub struct I2pCaller {
    pub connection: I2pConnection,
    /// Held for its drop alone.
    _until_taken: Sender<()>,
}

/// The thread that waits for the peers; dropping it ends it.
pub struct I2pCallers {
    way: Arc<I2pWay>,
    thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for I2pCallers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("I2pCallers").finish_non_exhaustive()
    }
}

impl I2pCallers {
    /// Starts the thread, which tells `teller` what happens on `way`.
    ///
    /// # Errors
    ///
    /// The system gives no thread.
    pub fn wait_on<News>(way: &Arc<I2pWay>, teller: Sender<News>) -> io::Result<I2pCallers>
    where
        News: From<I2pNews> + Send + 'static,
    {
        let waited_on = Arc::clone(way);
        let thread = thread::Builder::new()
            .name("i2p callers".to_owned())
            .spawn(move || wait_until_the_node_stops(&waited_on, &teller))?;
        Ok(I2pCallers {
            way: Arc::clone(way),
            thread: Some(thread),
        })
    }
}

impl Drop for I2pCallers {
    fn drop(&mut self) {
        self.way.stop();
        if let Some(thread) = self.thread.take() {
            // A thread that panicked has nothing left to stop.
            thread.join().ok();
        }
    }
}

fn wait_until_the_node_stops<News: From<I2pNews>>(way: &I2pWay, teller: &Sender<News>) {
    let mut pause = FIRST_PAUSE;
    let mut told_at = None;
    while !way.is_stopping() {
        let taken = way.await_a_peer().and_then(|awaited| {
            let own_address = awaited.own_address();
            if told_at != Some(own_address) {
                told_at = Some(own_address);
                teller.send(I2pNews::CallableAt(own_address).into()).ok();
            }
            pause = FIRST_PAUSE;
            way.take_the_peer(awaited)
        });
        let is_heard = match taken {
            Ok(connection) => hand_over(connection, way, teller),
            Err(I2pError::Stopping) => return,
            Err(refusal) => {
                crate::log_debug!(LogCategory::I2p, "no peer calls through I2P: {refusal}");
                if told_at.take().is_some() {
                    teller.send(I2pNews::NotCallable.into()).ok();
                }
                rest(way, pause);
                pause = pause.saturating_mul(2).min(LONGEST_PAUSE);
                true
            }
        };
        if !is_heard {
            return;
        }
    }
}

/// Gives `connection` to the pool, and waits until it takes it; whether the pool is still there.
fn hand_over<News: From<I2pNews>>(
    connection: I2pConnection,
    way: &I2pWay,
    teller: &Sender<News>,
) -> bool {
    let (until_taken, taken) = mpsc::channel();
    let caller = I2pCaller {
        connection,
        _until_taken: until_taken,
    };
    if teller.send(I2pNews::Called(caller).into()).is_err() {
        return false;
    }
    wait_until_dropped(&taken, way);
    true
}

/// Waits until the other end of `taken` is dropped, or the node stops.
fn wait_until_dropped(taken: &Receiver<()>, way: &I2pWay) {
    while !way.is_stopping() {
        if taken.recv_timeout(STOP_LOOK_INTERVAL) == Err(RecvTimeoutError::Disconnected) {
            return;
        }
    }
}

/// Waits for `pause`, or until the node stops.
fn rest(way: &I2pWay, pause: Duration) {
    let started = Instant::now();
    while started.elapsed() < pause && !way.is_stopping() {
        thread::sleep(STOP_LOOK_INTERVAL.min(pause));
    }
}
