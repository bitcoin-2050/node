//! The connections served at once: a bounded number of places, one thread each.
//!
//! Nobody has a place before he asked for something whole: those who do not speak yet wait elsewhere ([`super::waiting_room`]) and keep nobody out.
//!
//! Whoever has not given a password keeps his place as long as nobody else needs it. When every place is taken, the oldest of these is
//! closed for the newcomer: otherwise a hundred connections that give wrong passwords would keep everybody else out.
//!
//! He may be the owner, whose password is not looked at yet, and others may come by thousands: he is sure of his place for a moment, unless he has
//! given a wrong password.
//!
//! Whoever gave the password keeps his place while a call of his is read or answered, and for half a minute after it: a program that asked for something so
//! lately is at work. Between two calls he only holds a connection open: silent for longer, he leaves his place to who waits for one, before the strangers who
//! just came. A newcomer who finds nobody to take the place of waits without an answer, as with other nodes: they close a silent client after the same time.
//! Here he leaves then even when his operator lets clients be silent for ever: the owner could not even stop his node otherwise.
//!
//! Whoever asks without a password, as the programs of REST do, has his place among others of their own, as many: he keeps no known user waiting, and nobody
//! cuts his answer before he had the time to read it.

use std::collections::BTreeMap;
use std::net::{Shutdown, TcpStream};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::clock::Instant;

/// A stranger is sure of his place for this long: what he asked is there, and his thread may wait for a processor.
const TIME_TO_BE_READ: Duration = Duration::from_millis(100);
/// A known user who has been silent leaves his place before a stranger who came since this long: some programs open many connections, then speak.
const TIME_TO_SPEAK: Duration = Duration::from_secs(1);
/// A known user is not silent before this long without a call: other nodes close a connection that waits for longer.
const TIME_BETWEEN_TWO_CALLS: Duration = Duration::from_secs(30);
/// Whoever gives no password has this long to read his answers, before he leaves his place to another: a whole block, over a slow line.
const TIME_TO_READ_AN_ANSWER: Duration = Duration::from_secs(30);

/// Who holds a place.
#[derive(Debug)]
struct Holder {
    /// His connection, to close it.
    stream: TcpStream,
    standing: Standing,
}

/// What a holder is to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// He gave no password yet.
    Stranger { came_at: Instant },
    /// The one he gave is wrong, or is not looked at yet because too many were wrong where he calls from.
    Refused,
    /// He gave the right one, and a call of his is being read or answered.
    Served,
    /// He gave the right one, and has asked for nothing since his last answer. The lowest `rest` has rested for the longest.
    AtRest { rest: u64, since: Instant },
}

#[derive(Debug, Default)]
struct Holders {
    /// In the order they came.
    by_arrival: BTreeMap<u64, Holder>,
    arrivals: u64,
    /// How many times a known user began to rest.
    rests: u64,
    /// Those who wait for a place.
    waiting: usize,
}

/// The places, all of them.
#[derive(Debug)]
pub(super) struct ConnectionPlaces {
    holders: Mutex<Holders>,
    /// Told when a place is taken back.
    taken_back: Condvar,
    /// Told when a place is given back, or may be taken back.
    is_free_soon: Condvar,
    count: usize,
    strangers: Strangers,
}

/// What becomes of the strangers who have a place when a newcomer wants one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strangers {
    /// The first who came leaves, once he had the time to be read.
    LeaveInTurn,
    /// Each has the time to read a long answer, and so many newcomers wait at most.
    ReadTheirAnswers { most_waiting: usize },
}

/// What became of the search for a place to take back.
#[derive(Debug, PartialEq, Eq)]
enum Search {
    TakenBack,
    /// Nobody has to leave his before this has passed.
    NotBefore(Duration),
    /// A known user is in each, and one of them leaves his after this if he stays silent.
    KnownUsersUntil(Duration),
    /// A known user is being served in each.
    Nobody,
}

/// Whether a newcomer waited for long enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Patience {
    /// There is a place for him.
    Lasted,
    IsOver,
}

/// The place of one connection, given back when it is dropped, whatever ends it.
#[derive(Debug)]
pub(super) struct ConnectionPlace<'places> {
    places: &'places ConnectionPlaces,
    arrival: u64,
}

impl ConnectionPlaces {
    pub(super) fn new(count: usize) -> ConnectionPlaces {
        ConnectionPlaces {
            holders: Mutex::new(Holders::default()),
            taken_back: Condvar::new(),
            is_free_soon: Condvar::new(),
            count,
            strangers: Strangers::LeaveInTurn,
        }
    }

    /// Places where whoever is being answered has [`TIME_TO_READ_AN_ANSWER`] before another takes his, and where no more than `most_waiting` newcomers wait.
    pub(super) fn where_answers_are_read(count: usize, most_waiting: usize) -> ConnectionPlaces {
        ConnectionPlaces {
            strangers: Strangers::ReadTheirAnswers { most_waiting },
            ..ConnectionPlaces::new(count)
        }
    }

    fn has_too_many_waiting(&self, holders: &Holders) -> bool {
        match self.strangers {
            Strangers::LeaveInTurn => false,
            Strangers::ReadTheirAnswers { most_waiting } => holders.waiting >= most_waiting,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Holders> {
        self.holders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for `stream`. When all are taken, that of the oldest stranger, or else that of the known user who has rested for the
    /// longest, once he is silent; `None` when each is held by a known user who is not. Waits while every stranger is still sure of his.
    ///
    /// # Errors
    ///
    /// The system gave no second handle of the connection.
    #[cfg(test)]
    pub(super) fn enter(&self, stream: &TcpStream) -> std::io::Result<Option<ConnectionPlace<'_>>> {
        self.enter_in_turn(stream, Some(Duration::ZERO))
    }

    /// The same, once a place can be had: a newcomer waits while each is held by a known user, `patience` at most, for as long as it takes without one.
    ///
    /// # Errors
    ///
    /// The system gave no second handle of the connection.
    pub(super) fn enter_in_turn(
        &self,
        stream: &TcpStream,
        patience: Option<Duration>,
    ) -> std::io::Result<Option<ConnectionPlace<'_>>> {
        let mut holders = self.lock();
        if holders.by_arrival.len() >= self.count && self.has_too_many_waiting(&holders) {
            return Ok(None);
        }
        holders.waiting = holders.waiting.saturating_add(1);
        let (mut holders, outcome) = self.until_a_place_is_free(holders, patience);
        holders.waiting = holders.waiting.saturating_sub(1);
        if outcome == Patience::IsOver {
            return Ok(None);
        }
        // Not before: whoever waits costs one open file, and not two. Without a second handle, the place goes to the next one who waits.
        let second_handle = stream.try_clone().inspect_err(|_refusal| {
            self.is_free_soon.notify_one();
        })?;
        let came_at = Instant::now();
        let stranger = Holder {
            stream: second_handle,
            standing: Standing::Stranger { came_at },
        };
        holders.arrivals = holders.arrivals.wrapping_add(1);
        let arrival = holders.arrivals;
        holders.by_arrival.insert(arrival, stranger);
        Ok(Some(ConnectionPlace {
            places: self,
            arrival,
        }))
    }

    /// The holders, once there are fewer of them than places, or once `patience` is over while each is a known user.
    fn until_a_place_is_free<'places>(
        &self,
        mut holders: MutexGuard<'places, Holders>,
        patience: Option<Duration>,
    ) -> (MutexGuard<'places, Holders>, Patience) {
        let called_at = Instant::now();
        while holders.by_arrival.len() >= self.count {
            let wait = match holders.close_the_least_needed(Instant::now(), self.strangers) {
                Search::TakenBack => {
                    self.taken_back.notify_all();
                    continue;
                }
                Search::NotBefore(wait) => Some(wait),
                search @ (Search::KnownUsersUntil(_) | Search::Nobody) => {
                    let left = patience.map(|most| most.saturating_sub(called_at.elapsed()));
                    if left == Some(Duration::ZERO) {
                        return (holders, Patience::IsOver);
                    }
                    match search {
                        Search::KnownUsersUntil(silent_in) => {
                            Some(left.map_or(silent_in, |left| left.min(silent_in)))
                        }
                        _nobody => left,
                    }
                }
            };
            holders = self.until_one_is_free_soon(holders, wait);
        }
        (holders, Patience::Lasted)
    }

    /// The holders, once a place is given back or may be taken back, or once `wait` has passed, when there is an end to it.
    fn until_one_is_free_soon<'places>(
        &self,
        holders: MutexGuard<'places, Holders>,
        wait: Option<Duration>,
    ) -> MutexGuard<'places, Holders> {
        let Some(wait) = wait else {
            let waited = self.is_free_soon.wait(holders);
            return waited.unwrap_or_else(PoisonError::into_inner);
        };
        let waited = self.is_free_soon.wait_timeout(holders, wait);
        waited.unwrap_or_else(PoisonError::into_inner).0
    }
}

impl Holders {
    /// Closes the connection of who needs it the least.
    fn close_the_least_needed(&mut self, now: Instant, strangers: Strangers) -> Search {
        let arrival = match self.least_needed_among(now, strangers) {
            Ok(arrival) => arrival,
            Err(search) => return search,
        };
        if let Some(holder) = self.by_arrival.remove(&arrival) {
            // One that closed already leaves its place all the same.
            holder.stream.shutdown(Shutdown::Both).ok();
        }
        Search::TakenBack
    }

    /// The oldest of those who were refused; then the oldest stranger, once he had the time to speak; then the known user who has rested for the longest, once
    /// he is silent; then the oldest stranger, once he had the time to be read. Else, why there is none. Where strangers read their answers, the oldest of
    /// them leaves after that time alone.
    fn least_needed_among(&self, now: Instant, strangers: Strangers) -> Result<u64, Search> {
        let refused = self.oldest(|standing| (standing == Standing::Refused).then_some(()));
        if let Some((arrival, ())) = refused {
            return Ok(arrival);
        }
        let stranger = self.oldest(|standing| {
            let Standing::Stranger { came_at } = standing else {
                return None;
            };
            Some(now.saturating_duration_since(came_at))
        });
        if let Strangers::ReadTheirAnswers { .. } = strangers
            && let Some((arrival, here_for)) = stranger
        {
            let left = TIME_TO_READ_AN_ANSWER.saturating_sub(here_for);
            return if left.is_zero() {
                Ok(arrival)
            } else {
                Err(Search::NotBefore(left))
            };
        }
        let at_rest = self.longest_at_rest();
        match (stranger, at_rest) {
            (Some((arrival, here_for)), _) if here_for >= TIME_TO_SPEAK => Ok(arrival),
            (_, Some((arrival, since)))
                if now.saturating_duration_since(since) >= TIME_BETWEEN_TWO_CALLS =>
            {
                Ok(arrival)
            }
            (Some((arrival, here_for)), _) if here_for >= TIME_TO_BE_READ => Ok(arrival),
            (Some((_, here_for)), _) => {
                Err(Search::NotBefore(TIME_TO_BE_READ.saturating_sub(here_for)))
            }
            (None, Some((_, since))) => {
                let rested_for = now.saturating_duration_since(since);
                let silent_in = TIME_BETWEEN_TWO_CALLS.saturating_sub(rested_for);
                Err(Search::KnownUsersUntil(silent_in))
            }
            (None, None) => Err(Search::Nobody),
        }
    }

    /// The first who came of those of whom `what_counts` says something, and what it says.
    fn oldest<T>(&self, what_counts: impl Fn(Standing) -> Option<T>) -> Option<(u64, T)> {
        let mut holders = self.by_arrival.iter();
        holders.find_map(|(arrival, holder)| Some((*arrival, what_counts(holder.standing)?)))
    }

    /// The known user who has rested for the longest, and since when.
    fn longest_at_rest(&self) -> Option<(u64, Instant)> {
        let at_rest =
            self.by_arrival
                .iter()
                .filter_map(|(arrival, holder)| match holder.standing {
                    Standing::AtRest { rest, since } => Some((rest, *arrival, since)),
                    Standing::Stranger { .. } | Standing::Refused | Standing::Served => None,
                });
        let longest = at_rest.min_by_key(|(rest, _, _)| *rest);
        longest.map(|(_rest, arrival, since)| (arrival, since))
    }
}

impl ConnectionPlace<'_> {
    pub(super) fn is_of_a_stranger(&self) -> bool {
        let holders = self.places.lock();
        holders
            .by_arrival
            .get(&self.arrival)
            .is_none_or(|holder| match holder.standing {
                Standing::Stranger { .. } | Standing::Refused => true,
                Standing::Served | Standing::AtRest { .. } => false,
            })
    }

    /// Its holder gave the right password: nobody takes it back while he is served.
    pub(super) fn keep(&self) {
        let mut holders = self.places.lock();
        if let Some(holder) = holders.by_arrival.get_mut(&self.arrival) {
            holder.standing = Standing::Served;
        }
    }

    /// Its holder has his answer. A known user may lose his place from now on, until he asks for something else.
    pub(super) fn rest(&self) {
        let mut holders = self.places.lock();
        holders.rests = holders.rests.wrapping_add(1);
        let rest = holders.rests;
        if let Some(holder) = holders.by_arrival.get_mut(&self.arrival)
            && holder.standing == Standing::Served
        {
            holder.standing = Standing::AtRest {
                rest,
                since: Instant::now(),
            };
            self.places.is_free_soon.notify_one();
        }
    }

    /// Its holder asks for something: whether the place is still his. One that another took has no way for an answer any more, and
    /// what it asks must not be begun.
    pub(super) fn wake(&self) -> bool {
        let mut holders = self.places.lock();
        let Some(holder) = holders.by_arrival.get_mut(&self.arrival) else {
            return false;
        };
        if let Standing::AtRest { .. } = holder.standing {
            holder.standing = Standing::Served;
        }
        true
    }

    /// Whether nobody took the place.
    pub(super) fn is_held(&self) -> bool {
        self.places.lock().by_arrival.contains_key(&self.arrival)
    }

    /// Its holder gave a wrong password: his place is taken back before any other, whatever he asked and for as long as he is answered.
    pub(super) fn refuse(&self) {
        drop(self.refused());
    }

    fn refused(&self) -> MutexGuard<'_, Holders> {
        let mut holders = self.places.lock();
        if let Some(holder) = holders.by_arrival.get_mut(&self.arrival) {
            holder.standing = Standing::Refused;
            self.places.is_free_soon.notify_one();
        }
        holders
    }

    /// Its holder was refused: waits for `pause`, or until the place is taken back, which it is before any other.
    pub(super) fn pause(&self, pause: Duration) {
        let holders = self.refused();
        let is_held = |now: &mut Holders| now.by_arrival.contains_key(&self.arrival);
        drop(
            self.places
                .taken_back
                .wait_timeout_while(holders, pause, is_held),
        );
    }
}

impl Drop for ConnectionPlace<'_> {
    fn drop(&mut self) {
        self.places.lock().by_arrival.remove(&self.arrival);
        self.places.is_free_soon.notify_one();
    }
}

#[cfg(test)]
impl ConnectionPlaces {
    pub(super) fn place_count(&self) -> usize {
        self.count
    }

    pub(super) fn holder_count(&self) -> usize {
        self.lock().by_arrival.len()
    }
}

#[cfg(test)]
impl ConnectionPlace<'_> {
    pub(super) fn is_refused(&self) -> bool {
        let holders = self.places.lock();
        let holder = holders.by_arrival.get(&self.arrival);
        holder.is_some_and(|holder| holder.standing == Standing::Refused)
    }
}

#[cfg(test)]
impl Holders {
    fn least_needed(&self, now: Instant) -> Result<u64, Search> {
        self.least_needed_among(now, Strangers::LeaveInTurn)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    const PATIENCE: Duration = Duration::from_secs(20);

    /// A connection to ourselves: the client's end, then the server's.
    fn connected(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        (client, listener.accept().unwrap().0)
    }

    fn is_closed(client: &mut TcpStream) -> bool {
        client.read(&mut [0]).unwrap() == 0
    }

    #[test]
    fn breaking_when_all_places_are_taken_the_oldest_stranger_leaves_his() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(3);
        let mut connections: Vec<_> = (0..4).map(|_| connected(&listener)).collect();

        let held: Vec<_> = connections
            .iter()
            .map(|(_, server)| places.enter(server).unwrap().unwrap())
            .collect();

        assert!(is_closed(&mut connections[0].0));
        assert_eq!(places.lock().by_arrival.len(), 3);
        drop(held);
        assert_eq!(places.lock().by_arrival.len(), 0);
    }

    /// He may be the owner, whose call is there already: whoever comes behind him by thousands waits.
    #[test]
    fn breaking_a_stranger_does_not_leave_his_place_before_he_had_the_time_to_be_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(1);
        let (mut first_client, first_server) = connected(&listener);
        let (_second_client, second_server) = connected(&listener);
        let before = Instant::now();
        let first = places.enter(&first_server).unwrap().unwrap();
        let at_once = places.lock().least_needed(before);
        assert_eq!(at_once, Err(Search::NotBefore(TIME_TO_BE_READ)));

        let second = places.enter(&second_server).unwrap().unwrap();

        assert!(before.elapsed() >= TIME_TO_BE_READ);
        assert!(is_closed(&mut first_client));
        assert!(!first.wake() && second.wake());
    }

    /// Programs that open many connections, then speak: a known user who has been silent leaves before them, and they before him once they are silent. One who
    /// asked for something a moment ago is at work: strangers who come by hundreds do not close his connection.
    #[test]
    fn breaking_a_known_user_leaves_his_place_to_a_stranger_who_just_came_once_he_is_silent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(2);
        let connections: Vec<_> = (0..2).map(|_| connected(&listener)).collect();
        let known = places.enter(&connections[0].1).unwrap().unwrap();
        let stranger = places.enter(&connections[1].1).unwrap().unwrap();
        let start = Instant::now();
        let least_needed = |rested_for: Duration, here_for: Duration| {
            let now = start + rested_for.max(here_for);
            let since = start + (now - start).saturating_sub(rested_for);
            let came_at = start + (now - start).saturating_sub(here_for);
            let mut holders = places.lock();
            let mut stand = |arrival: u64, standing: Standing| {
                holders.by_arrival.get_mut(&arrival).unwrap().standing = standing;
            };
            stand(known.arrival, Standing::AtRest { rest: 1, since });
            stand(stranger.arrival, Standing::Stranger { came_at });
            holders.least_needed(now)
        };
        let a_moment = Duration::from_millis(1);
        let not_yet = Err(Search::NotBefore(TIME_TO_BE_READ.saturating_sub(a_moment)));

        assert_eq!(least_needed(a_moment, a_moment), not_yet);
        assert_eq!(
            least_needed(a_moment, TIME_TO_BE_READ),
            Ok(stranger.arrival)
        );
        let silent = TIME_BETWEEN_TWO_CALLS;
        assert_eq!(least_needed(silent, a_moment), Ok(known.arrival));
        assert_eq!(least_needed(silent, TIME_TO_BE_READ), Ok(known.arrival));
        assert_eq!(least_needed(silent, TIME_TO_SPEAK), Ok(stranger.arrival));
    }

    /// Whoever reads a long answer without a password is not cut for the next one, who waits.
    #[test]
    fn neutral_whoever_reads_his_answer_keeps_his_place_while_few_wait() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::where_answers_are_read(1, 1);
        let connections: Vec<_> = (0..2).map(|_| connected(&listener)).collect();
        let first = places.enter(&connections[0].1).unwrap().unwrap();

        thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                places
                    .enter_in_turn(&connections[1].1, None)
                    .unwrap()
                    .is_some()
            });
            thread::sleep(TIME_TO_BE_READ * 3);
            assert!(!waiting.is_finished() && first.is_held());
            drop(first);
            assert!(waiting.join().unwrap());
        });
        assert_eq!(places.lock().waiting, 0);
    }

    /// Past the most who wait, one more is refused at once; and whoever reads without an end leaves after his time.
    #[test]
    fn breaking_one_more_than_may_wait_is_refused_and_an_endless_reader_leaves() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::where_answers_are_read(1, 0);
        let connections: Vec<_> = (0..2).map(|_| connected(&listener)).collect();
        let first = places.enter(&connections[0].1).unwrap().unwrap();

        assert!(
            places
                .enter_in_turn(&connections[1].1, None)
                .unwrap()
                .is_none()
        );

        let now = Instant::now() + TIME_TO_READ_AN_ANSWER;
        let least = places.lock().least_needed_among(now, places.strangers);
        assert_eq!(least, Ok(first.arrival));
    }

    /// Many more programs than places, each with one short call: they do not wait for the time that the others are sure of.
    #[test]
    fn inverse_a_place_given_back_is_taken_at_once() {
        const TURNS: u32 = 10;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(1);
        let (_client, server) = connected(&listener);
        let started = Instant::now();
        let mut held = places.enter(&server).unwrap().unwrap();

        for _ in 0..TURNS {
            held = thread::scope(|scope| {
                let next = scope.spawn(|| places.enter(&server).unwrap().unwrap());
                thread::sleep(TIME_TO_BE_READ / 50);
                drop(held);
                next.join().unwrap()
            });
        }

        assert!(started.elapsed() < TIME_TO_BE_READ * TURNS / 2);
        drop(held);
    }

    #[test]
    fn breaking_who_gave_a_wrong_password_leaves_his_place_before_a_stranger() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(2);
        let mut connections: Vec<_> = (0..3).map(|_| connected(&listener)).collect();
        let first = places.enter(&connections[0].1).unwrap().unwrap();
        let second = places.enter(&connections[1].1).unwrap().unwrap();
        second.pause(Duration::ZERO);

        let _third = places.enter(&connections[2].1).unwrap().unwrap();

        assert!(is_closed(&mut connections[1].0));
        assert!(first.wake() && !second.wake());
    }

    #[test]
    fn inverse_those_who_gave_the_password_keep_theirs_and_the_newcomer_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(2);
        let connections: Vec<_> = (0..3).map(|_| connected(&listener)).collect();
        let first = places.enter(&connections[0].1).unwrap().unwrap();
        let second = places.enter(&connections[1].1).unwrap().unwrap();
        first.keep();
        second.keep();

        assert!(places.enter(&connections[2].1).unwrap().is_none());
        assert!(!first.is_of_a_stranger());
        drop(second);
        assert!(places.enter(&connections[2].1).unwrap().is_some());
    }

    /// The holder of `place` asked for nothing for as long as this.
    fn has_rested_for(places: &ConnectionPlaces, place: &ConnectionPlace<'_>, silence: Duration) {
        place.keep();
        place.rest();
        let mut holders = places.lock();
        let holder = holders.by_arrival.get_mut(&place.arrival).unwrap();
        let Standing::AtRest { since, .. } = &mut holder.standing else {
            panic!("a known user without a call rests");
        };
        *since = since.checked_sub(silence).unwrap();
    }

    #[test]
    fn inverse_a_newcomer_waits_for_a_known_user_to_leave() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        for patience in [None, Some(PATIENCE)] {
            let places = ConnectionPlaces::new(1);
            let connections: Vec<_> = (0..2).map(|_| connected(&listener)).collect();
            let first = places.enter(&connections[0].1).unwrap().unwrap();
            first.keep();
            let started = Instant::now();

            thread::scope(|scope| {
                let waiting = scope.spawn(|| {
                    let second = places.enter_in_turn(&connections[1].1, patience);
                    assert!(second.unwrap().is_some());
                });
                thread::sleep(Duration::from_millis(50));
                assert!(!waiting.is_finished());
                drop(first);
            });
            assert!(started.elapsed() < PATIENCE);
        }
    }

    #[test]
    fn passing_a_newcomer_takes_the_place_of_the_known_user_who_has_been_silent_for_the_longest() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(3);
        let mut connections: Vec<_> = (0..4).map(|_| connected(&listener)).collect();
        let held: Vec<_> = connections[..3]
            .iter()
            .map(|(_, server)| places.enter(server).unwrap().unwrap())
            .collect();
        held[0].keep();
        // The first one came first, and is being served: the second and the third are silent, the third for longer.
        has_rested_for(&places, &held[2], TIME_BETWEEN_TWO_CALLS);
        has_rested_for(&places, &held[1], TIME_BETWEEN_TWO_CALLS);

        let newcomer = places.enter(&connections[3].1).unwrap();

        assert!(newcomer.is_some());
        assert!(is_closed(&mut connections[2].0));
        assert!(held[0].wake() && held[1].wake());
    }

    /// A program that asked for something lately keeps its connection: whoever comes waits for a place.
    #[test]
    fn breaking_a_newcomer_does_not_take_the_place_of_a_known_user_who_called_lately() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(1);
        let connections: Vec<_> = (0..2).map(|_| connected(&listener)).collect();
        let known = places.enter(&connections[0].1).unwrap().unwrap();
        let almost_silent = TIME_BETWEEN_TWO_CALLS.saturating_sub(Duration::from_secs(1));
        has_rested_for(&places, &known, almost_silent);

        assert!(places.enter(&connections[1].1).unwrap().is_none());

        assert!(known.wake());
    }

    /// Where clients may be silent for ever, nobody closes the connection of one: who waits has his place all the same, at the end of the half minute.
    #[test]
    fn derived_who_waits_for_as_long_as_it_takes_has_the_place_of_the_first_to_be_silent() {
        const LEFT_BEFORE_SILENCE: Duration = Duration::from_millis(300);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(2);
        let mut connections: Vec<_> = (0..3).map(|_| connected(&listener)).collect();
        let known: Vec<_> = connections[..2]
            .iter()
            .map(|(_, server)| places.enter(server).unwrap().unwrap())
            .collect();
        let almost_silent = TIME_BETWEEN_TWO_CALLS.saturating_sub(LEFT_BEFORE_SILENCE);
        has_rested_for(&places, &known[0], almost_silent);
        known[1].keep();
        let started = Instant::now();

        let newcomer = places.enter_in_turn(&connections[2].1, None).unwrap();

        assert!(newcomer.is_some());
        assert!((LEFT_BEFORE_SILENCE / 2..PATIENCE).contains(&started.elapsed()));
        assert!(is_closed(&mut connections[0].0));
        assert!(known[1].wake());
    }

    /// Strangers who say nothing hold no program back: the first of them leaves at once, and the known users stay.
    #[test]
    fn neutral_a_silent_stranger_leaves_his_place_at_once_beside_known_users() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(2);
        let mut connections: Vec<_> = (0..3).map(|_| connected(&listener)).collect();
        let known = places.enter(&connections[0].1).unwrap().unwrap();
        has_rested_for(&places, &known, Duration::ZERO);
        let _stranger = places.enter(&connections[1].1).unwrap().unwrap();
        let started = Instant::now();

        assert!(places.enter(&connections[2].1).unwrap().is_some());

        assert!(started.elapsed() < TIME_TO_SPEAK);
        assert!(is_closed(&mut connections[1].0));
        assert!(known.wake());
    }

    /// The answer of a call begun without a place would go nowhere, and a payment may have left.
    #[test]
    fn breaking_a_user_whose_place_was_taken_is_told_so_before_his_call_begins() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(1);
        let connections: Vec<_> = (0..3).map(|_| connected(&listener)).collect();
        let first = places.enter(&connections[0].1).unwrap().unwrap();
        has_rested_for(&places, &first, TIME_BETWEEN_TWO_CALLS);

        let second = places.enter(&connections[1].1).unwrap().unwrap();

        assert!(!first.wake());
        second.keep();
        second.rest();
        assert!(second.wake());
        assert!(places.enter(&connections[2].1).unwrap().is_none());
    }

    #[test]
    fn neutral_a_stranger_keeps_his_place_as_long_as_one_is_free() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(2);
        let (_first_client, first_server) = connected(&listener);
        let first = places.enter(&first_server).unwrap().unwrap();

        for _ in 0..10 {
            let (_client, server) = connected(&listener);
            drop(places.enter(&server).unwrap().unwrap());
        }

        assert!(places.lock().by_arrival.contains_key(&first.arrival));
    }

    /// The pause after a wrong password holds a thread: it ends with the place.
    #[test]
    fn derived_the_pause_of_a_place_taken_back_ends_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let places = ConnectionPlaces::new(1);
        let (_first_client, first_server) = connected(&listener);
        let (_second_client, second_server) = connected(&listener);
        let first = places.enter(&first_server).unwrap().unwrap();
        let started = Instant::now();

        thread::scope(|scope| {
            scope.spawn(|| first.pause(PATIENCE));
            let _second = places.enter(&second_server).unwrap().unwrap();
        });

        assert!(started.elapsed() < PATIENCE);
    }
}
