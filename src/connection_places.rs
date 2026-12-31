//! The connections that a local socket serves at once: a bounded number of places.
//!
//! A connection that asked nothing of the node yet keeps its place as long as nobody else needs it. When every place is taken, the
//! oldest of these is closed for the newcomer: otherwise connections that say nothing would keep everybody else out, for ever and
//! at no cost.
//!
//! The closed connection's place is given back only once its thread has ended and dropped its slot: a thread holds a slot for as
//! long as it runs, so there are never more threads than places, however fast connections come. The newcomer waits for that, and is
//! refused if the evicted thread does not end within [`EVICTED_THREAD_END`].

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// A connection that holds a place.
pub(crate) trait HeldConnection {
    /// Whether it asked nothing of the node so far: it then leaves its place to whoever comes when all are taken.
    fn is_silent(&self) -> bool;

    /// Closes it: whoever serves it sees its end, and gives the place back.
    fn close(&self);
}

#[derive(Debug)]
struct Holders<Connection> {
    /// In the order they came. `None` while the connection arrives: it cannot be closed from here yet.
    by_arrival: BTreeMap<u64, Option<Connection>>,
    arrivals: u64,
}

/// The places, all of them.
#[derive(Debug)]
pub(crate) struct ConnectionPlaces<Connection> {
    holders: Mutex<Holders<Connection>>,
    /// Told when a place is given back, so a newcomer that evicted one waits for its thread to end.
    freed: Condvar,
    count: usize,
}

/// How long a newcomer waits for the thread of the connection it evicted to end and free the place.
const EVICTED_THREAD_END: Duration = Duration::from_secs(10);

/// The place of one connection, given back when it is dropped, whatever ends it.
#[derive(Debug)]
pub(crate) struct ConnectionPlace<Connection: HeldConnection> {
    places: Arc<ConnectionPlaces<Connection>>,
    arrival: u64,
}

impl<Connection: HeldConnection> ConnectionPlaces<Connection> {
    pub(crate) fn new(count: usize) -> Arc<ConnectionPlaces<Connection>> {
        let holders = Holders {
            by_arrival: BTreeMap::new(),
            arrivals: 0,
        };
        Arc::new(ConnectionPlaces {
            holders: Mutex::new(holders),
            freed: Condvar::new(),
            count,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Holders<Connection>> {
        // A holder is put in or taken out whole, so a thread that panicked leaves a usable list.
        self.holders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a connection that arrives, that of the oldest silent one when all are taken; `None` when no holder
    /// is silent.
    pub(crate) fn enter(self: &Arc<Self>) -> Option<ConnectionPlace<Connection>> {
        let mut holders = self.lock();
        while holders.by_arrival.len() >= self.count {
            if !holders.shut_oldest_silent() {
                // Every place is busy: there is nobody to evict.
                return None;
            }
            // The place comes back when the evicted thread ends and drops its slot.
            let waited = self
                .freed
                .wait_timeout_while(holders, EVICTED_THREAD_END, |holders| {
                    holders.by_arrival.len() >= self.count
                })
                .unwrap_or_else(PoisonError::into_inner);
            holders = waited.0;
            if waited.1.timed_out() && holders.by_arrival.len() >= self.count {
                // The evicted thread did not end: the newcomer is refused rather than one more thread made.
                return None;
            }
        }
        holders.arrivals = holders.arrivals.wrapping_add(1);
        let arrival = holders.arrivals;
        holders.by_arrival.insert(arrival, None);
        Some(ConnectionPlace {
            places: Arc::clone(self),
            arrival,
        })
    }

    /// The places taken.
    pub(crate) fn taken_count(&self) -> usize {
        self.lock().by_arrival.len()
    }

    /// The places held by a connection that asked nothing: a newcomer could take one.
    pub(crate) fn silent_count(&self) -> usize {
        self.lock()
            .by_arrival
            .values()
            .filter(|holder| holder.as_ref().is_some_and(HeldConnection::is_silent))
            .count()
    }
}

impl<Connection: HeldConnection> Holders<Connection> {
    /// Shuts the oldest connection that asked nothing, so its thread ends and drops its slot, which gives the place back; whether
    /// there was one. The entry stays until then, so the place is not counted free before its thread is gone.
    fn shut_oldest_silent(&self) -> bool {
        let oldest_silent = self
            .by_arrival
            .iter()
            .find(|(_, holder)| holder.as_ref().is_some_and(HeldConnection::is_silent));
        let Some((_, Some(connection))) = oldest_silent else {
            return false;
        };
        connection.close();
        true
    }
}

impl<Connection: HeldConnection> ConnectionPlace<Connection> {
    /// The connection has arrived: from now on it may be closed for a newcomer, as long as it is silent.
    pub(crate) fn hold(&self, connection: Connection) {
        let mut holders = self.places.lock();
        if let Some(holder) = holders.by_arrival.get_mut(&self.arrival) {
            *holder = Some(connection);
        }
    }
}

impl<Connection: HeldConnection> Drop for ConnectionPlace<Connection> {
    fn drop(&mut self) {
        self.places.lock().by_arrival.remove(&self.arrival);
        // A newcomer that evicted this connection waits for its place.
        self.places.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;

    const SETTLE: Duration = Duration::from_secs(10);

    /// A connection of the tests, served by a thread of its own, as in the real socket: the thread holds the place until the
    /// connection is closed, then drops it, which gives the place back.
    #[derive(Debug, Default)]
    struct Marks {
        has_spoken: AtomicBool,
        close_asked: AtomicBool,
        thread_ended: AtomicBool,
    }

    #[derive(Debug, Clone)]
    struct Marked(Arc<Marks>);

    impl HeldConnection for Marked {
        fn is_silent(&self) -> bool {
            !self.0.has_spoken.load(Ordering::Acquire)
        }

        fn close(&self) {
            self.0.close_asked.store(true, Ordering::Release);
        }
    }

    type Places = Arc<ConnectionPlaces<Marked>>;

    /// A connection that arrives in `places` and is served by a thread, which holds its place until it is closed. The place of
    /// an evicted connection is given back only when its thread ends, as in the socket. `enter` waits for that; it is called on
    /// a thread of its own so the test does not block on it.
    fn connect(places: &Places) -> Arc<Marks> {
        let marks = Arc::new(Marks::default());
        // The place is taken here, as the socket's one accept thread does: in order, one at a time. A thread of its own then holds
        // it until the connection is closed, so an eviction gives the place back only when that thread ends.
        let Some(place) = places.enter() else {
            marks.thread_ended.store(true, Ordering::Release);
            return marks;
        };
        place.hold(Marked(Arc::clone(&marks)));
        let served = Arc::clone(&marks);
        thread::spawn(move || {
            while !served.close_asked.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(1));
            }
            drop(place);
            served.thread_ended.store(true, Ordering::Release);
        });
        marks
    }

    fn wait_until(condition: impl Fn() -> bool) {
        let deadline = Instant::now() + SETTLE;
        while !condition() {
            assert!(Instant::now() < deadline, "the places never settled");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn close(marks: &Arc<Marks>) {
        marks.close_asked.store(true, Ordering::Release);
        wait_until(|| marks.thread_ended.load(Ordering::Acquire));
    }

    /// As soon as its thread has ended: until then, nobody else is taken in.
    #[test]
    fn passing_a_newcomer_takes_the_place_of_the_oldest_silent_connection() {
        let places: Places = ConnectionPlaces::new(2);
        let oldest = connect(&places);
        let second = connect(&places);
        let arrived = Instant::now();

        let newcomer = connect(&places);

        assert!(arrived.elapsed() < EVICTED_THREAD_END);
        assert!(oldest.close_asked.load(Ordering::Acquire));
        assert!(!second.close_asked.load(Ordering::Acquire));
        assert!(!newcomer.close_asked.load(Ordering::Acquire));
        wait_until(|| places.taken_count() == 2);
        close(&oldest);
        close(&second);
        close(&newcomer);
    }

    #[test]
    fn breaking_a_newcomer_is_refused_when_every_holder_has_spoken() {
        let places: Places = ConnectionPlaces::new(2);
        let first = connect(&places);
        let second = connect(&places);
        first.has_spoken.store(true, Ordering::Release);
        second.has_spoken.store(true, Ordering::Release);

        let refused = places.enter();

        assert!(refused.is_none());
        assert!(!first.close_asked.load(Ordering::Acquire));
        assert!(!second.close_asked.load(Ordering::Acquire));
        close(&first);
        close(&second);
    }

    /// A connection that is still arriving cannot be closed from here: it keeps its place, and the newcomer is refused.
    #[test]
    fn breaking_a_connection_that_arrives_is_not_closed_for_a_newcomer() {
        let places: Places = ConnectionPlaces::new(1);
        let _arriving = places.enter().unwrap();

        let refused = places.enter();

        assert!(refused.is_none());
        assert_eq!(places.taken_count(), 1);
    }

    #[test]
    fn neutral_a_connection_that_spoke_keeps_its_place_among_silent_ones() {
        let places: Places = ConnectionPlaces::new(2);
        let spoken = connect(&places);
        spoken.has_spoken.store(true, Ordering::Release);
        let silent = connect(&places);

        let newcomer = connect(&places);

        assert!(silent.close_asked.load(Ordering::Acquire));
        assert!(!spoken.close_asked.load(Ordering::Acquire));
        close(&spoken);
        close(&silent);
        close(&newcomer);
    }

    #[test]
    fn inverse_a_place_dropped_is_given_back() {
        let places: Places = ConnectionPlaces::new(1);
        let held = connect(&places);
        held.has_spoken.store(true, Ordering::Release);
        assert!(places.enter().is_none());

        close(&held);

        wait_until(|| places.taken_count() == 0);
        assert!(places.enter().is_some());
    }

    /// However many silent connections come, the places taken never pass the count: each newcomer waits for the thread of the
    /// one it evicts to end before it takes the place.
    #[test]
    fn derived_silent_connections_never_hold_more_than_the_places() {
        const PLACE_COUNT: usize = 4;
        let places: Places = ConnectionPlaces::new(PLACE_COUNT);
        let mut all = Vec::new();

        for _ in 0..PLACE_COUNT * 5 {
            all.push(connect(&places));
            assert!(
                places.taken_count() <= PLACE_COUNT,
                "{} places",
                places.taken_count()
            );
        }

        wait_until(|| {
            all.iter()
                .filter(|marks| marks.close_asked.load(Ordering::Acquire))
                .count()
                == PLACE_COUNT * 4
        });
        for marks in &all {
            marks.close_asked.store(true, Ordering::Release);
        }
        for marks in &all {
            wait_until(|| marks.thread_ended.load(Ordering::Acquire));
        }
    }
}
