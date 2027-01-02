//! Where the clients that have not finished asking wait, when there are more of them than places.
//!
//! A client may open its connection well before it speaks: it is far away, or it opens several at once. Each has a thread for a moment; then, in a crowd,
//! it waits here with what it said so far. One thread listens to all of them, so that they cost a socket each and nothing else, and hold nobody back. Whoever
//! has asked for something whole has a thread again.
//!
//! They are so many at most. Past that the first who came leaves: those who never finish would keep the others out otherwise.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::net::TcpStream;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::thread;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use zeroize::Zeroize;

use super::http::{HttpParseError, HttpRequest, HttpVersion, RequestParser};
use crate::clock::Instant;
use crate::logging::LogCategory;

/// The clients that wait here at most, where the system allows the node many open files.
pub(super) const MOST_WAITING: usize = 256;
/// The connections open at most for them: those who wait, as many as may be at the door, and as many just let in, before the first of them leave.
pub(super) const MOST_OPEN_FOR_THE_ROOM: usize = MOST_WAITING + 2 * most_at_the_door(MOST_WAITING);
/// Where it allows few, one in so many is for them: the blocks, the coins and the other nodes need theirs.
const SHARE_OF_THE_OPEN_FILES: u64 = 4;
/// What is read of a body before the password is asked for: more than any call by hand takes.
pub(super) const MAX_BODY_BYTES_BEFORE_A_PASSWORD: usize = 64 * 1024;
/// Bytes read at once from one that waits.
const READ_CHUNK_BYTES: usize = 16 * 1024;
/// How often those who just came are let in, while others are listened to.
const LOOK_AT_THE_DOOR: Duration = Duration::from_millis(20);

/// How many clients may wait where the node may open `limit` files (`None`: as many as it wants).
pub(super) fn most_waiting_within(limit: Option<u64>) -> usize {
    let share = limit.map(|files| files / SHARE_OF_THE_OPEN_FILES);
    let share = share.and_then(|files| usize::try_from(files).ok());
    share.unwrap_or(MOST_WAITING).clamp(1, MOST_WAITING)
}

/// How many may be at the door of a room for `most_waiting`, not let in yet. One more keeps his thread, and threads are counted: a flood faster than the room
/// looks at its door would open files without an end otherwise.
const fn most_at_the_door(most_waiting: usize) -> usize {
    most_waiting.div_ceil(2)
}

/// What a client has asked for so far.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Heard {
    /// Nothing that can be answered yet.
    Unfinished,
    Whole(HttpRequest),
    /// A body so long that the password is looked at before the rest of it.
    LongBody,
    /// It is no request, and the connection is of no further use.
    Malformed(HttpParseError),
}

/// What comes from a client, read into requests.
#[derive(Debug)]
pub(super) struct Asking {
    pub(super) parser: RequestParser,
    heard: Heard,
    /// When something last came.
    heard_at: Instant,
}

impl Asking {
    fn nothing_yet() -> Asking {
        Asking {
            parser: RequestParser::new(),
            heard: Heard::Unfinished,
            heard_at: Instant::now(),
        }
    }

    /// Takes in the first `read_bytes` of `chunk`, and wipes them there: a password or a key may be among them.
    pub(super) fn take_in(&mut self, chunk: &mut [u8], read_bytes: usize) {
        let received = chunk.get_mut(..read_bytes).unwrap_or_default();
        self.heard_at = Instant::now();
        let parsed = self.parser.push_bytes(received);
        self.heard = self.understood(parsed);
        received.zeroize();
    }

    /// What was heard, left to whoever answers it. What came behind it is looked at next.
    pub(super) fn take_heard(&mut self) -> Heard {
        let heard = std::mem::replace(&mut self.heard, Heard::Unfinished);
        if let Heard::Whole(_) = heard {
            let parsed = self.parser.next_request();
            self.heard = self.understood(parsed);
        }
        heard
    }

    fn understood(&self, parsed: Result<Option<HttpRequest>, HttpParseError>) -> Heard {
        match parsed {
            Ok(Some(request)) => Heard::Whole(request),
            Ok(None) if self.awaits_a_long_body() => Heard::LongBody,
            Ok(None) => Heard::Unfinished,
            Err(error) => Heard::Malformed(error),
        }
    }

    fn awaits_a_long_body(&self) -> bool {
        let awaited = self.parser.awaited_body();
        awaited.is_some_and(|body| body.received_bytes() > MAX_BODY_BYTES_BEFORE_A_PASSWORD)
    }

    /// Whether what was heard comes with a password, right or wrong.
    pub(super) fn gives_a_password(&self) -> bool {
        match &self.heard {
            Heard::Whole(request) => request.header("authorization").is_some(),
            Heard::LongBody => {
                let awaited = self.parser.awaited_body();
                awaited.is_some_and(|body| body.header("authorization").is_some())
            }
            Heard::Unfinished | Heard::Malformed(_) => false,
        }
    }

    /// The HTTP version of what was heard.
    pub(super) fn version(&self) -> HttpVersion {
        match &self.heard {
            Heard::Whole(request) => request.version,
            Heard::LongBody | Heard::Unfinished | Heard::Malformed(_) => {
                self.parser.version_so_far()
            }
        }
    }

    pub(super) fn is_unfinished(&self) -> bool {
        self.heard == Heard::Unfinished
    }

    /// For how long nothing came.
    pub(super) fn silence(&self) -> Duration {
        self.heard_at.elapsed()
    }
}

/// A client, and what it has asked for so far.
#[derive(Debug)]
pub(super) struct Visitor {
    pub(super) stream: TcpStream,
    pub(super) asking: Asking,
    came_at: Instant,
}

impl Visitor {
    pub(super) fn just_came(stream: TcpStream) -> Visitor {
        Visitor {
            stream,
            asking: Asking::nothing_yet(),
            came_at: Instant::now(),
        }
    }

    /// Takes in what is there, without waiting for more; whether the client is still there.
    fn hear_what_is_there(&mut self, chunk: &mut [u8]) -> bool {
        match self.stream.read(chunk) {
            Ok(0) => false,
            Ok(read_bytes) => {
                self.asking.take_in(chunk, read_bytes);
                true
            }
            Err(error) => matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ),
        }
    }
}

/// What comes to the door of the room.
#[derive(Debug)]
enum Entry {
    Visitor(Box<Visitor>),
    /// The server stops: nobody waits any more.
    Closing,
}

/// The way in.
#[derive(Debug)]
pub(super) struct WaitingRoom {
    door: SyncSender<Entry>,
}

impl WaitingRoom {
    /// A room for `most_waiting` clients, where nobody stays silent for longer than `longest_silence`, and who listens to them.
    pub(super) fn open(most_waiting: usize, longest_silence: Duration) -> (WaitingRoom, Attendant) {
        let (door, entries) = mpsc::sync_channel(most_at_the_door(most_waiting));
        let attendant = Attendant {
            entries,
            unfinished: Vec::new(),
            finished: VecDeque::new(),
            most_waiting,
            longest_silence,
        };
        (WaitingRoom { door }, attendant)
    }

    /// Lets `visitor` in, or gives him back when too many are at the door. Once the room is closed, his connection is closed with it.
    pub(super) fn let_in_at_once(&self, visitor: Visitor) -> Result<(), Box<Visitor>> {
        match self.door.try_send(Entry::Visitor(Box::new(visitor))) {
            Err(TrySendError::Full(Entry::Visitor(visitor))) => Err(visitor),
            Ok(()) | Err(TrySendError::Full(Entry::Closing) | TrySendError::Disconnected(_)) => {
                Ok(())
            }
        }
    }

    #[cfg(test)]
    fn let_in(&self, visitor: Visitor) {
        self.door.send(Entry::Visitor(Box::new(visitor))).ok();
    }

    pub(super) fn close(&self) {
        // Refused, it is closed already.
        self.door.send(Entry::Closing).ok();
    }
}

/// Who listens to those that wait.
#[derive(Debug)]
pub(super) struct Attendant {
    entries: Receiver<Entry>,
    unfinished: Vec<Visitor>,
    /// Those that asked for something, in the order they did, until each has a thread.
    finished: VecDeque<Box<Visitor>>,
    most_waiting: usize,
    longest_silence: Duration,
}

impl Attendant {
    /// Listens until the room closes. Whoever has asked for something goes to `serve`, which gives back the one it has no thread for yet.
    pub(super) fn listen(
        mut self,
        mut serve: impl FnMut(Box<Visitor>) -> Result<(), Box<Visitor>>,
    ) {
        let mut chunk = vec![0_u8; READ_CHUNK_BYTES];
        while self.is_open_after_the_entries() {
            let have_news = self.wait_for_news();
            self.hear(&have_news, &mut chunk);
            self.send_to_be_served(&mut serve);
            self.close_the_silent();
            self.close_the_first_who_came_when_full();
        }
    }

    /// Lets in those at the door, and waits for one when nobody is here; whether the room is still open.
    fn is_open_after_the_entries(&mut self) -> bool {
        if self.unfinished.is_empty() && self.finished.is_empty() {
            match self.entries.recv() {
                Ok(Entry::Visitor(visitor)) => self.seat(visitor),
                Ok(Entry::Closing) | Err(_) => return false,
            }
        }
        for _ in 0..most_at_the_door(self.most_waiting) {
            match self.entries.try_recv() {
                Ok(Entry::Visitor(visitor)) => self.seat(visitor),
                Err(TryRecvError::Empty) => return true,
                Ok(Entry::Closing) | Err(TryRecvError::Disconnected) => return false,
            }
        }
        true
    }

    fn seat(&mut self, visitor: Box<Visitor>) {
        match visitor.stream.set_nonblocking(true) {
            Ok(()) => self.unfinished.push(*visitor),
            Err(refusal) => crate::log_debug!(
                LogCategory::Http,
                "the connection of an RPC client is closed, its socket cannot be set: {refusal}"
            ),
        }
    }

    /// Waits until one of the unfinished has something to say, for a moment at most; which of them have.
    fn wait_for_news(&self) -> Vec<bool> {
        if self.unfinished.is_empty() {
            thread::sleep(LOOK_AT_THE_DOOR);
            return Vec::new();
        }
        let mut watched = Vec::with_capacity(self.unfinished.len());
        for visitor in &self.unfinished {
            watched.push(PollFd::new(&visitor.stream, PollFlags::IN));
        }
        // A wait this short always fits.
        let moment = Timespec::try_from(LOOK_AT_THE_DOOR).unwrap_or_default();
        match poll(&mut watched, Some(&moment)) {
            Ok(_count) => {}
            Err(Errno::INTR) => return Vec::new(),
            Err(refusal) => {
                // Each is then asked in turn: nobody waits for a system that cannot watch them all.
                crate::log_debug!(LogCategory::Http, "the system watches no socket: {refusal}");
                thread::sleep(LOOK_AT_THE_DOOR);
                return vec![true; self.unfinished.len()];
            }
        }
        let has_news = |one: &PollFd<'_>| !one.revents().is_empty();
        watched.iter().map(has_news).collect()
    }

    /// Takes in what those of `have_news` say; those who left are forgotten.
    fn hear(&mut self, have_news: &[bool], chunk: &mut [u8]) {
        let mut have_news = have_news.iter();
        let is_here = |visitor: &mut Visitor| {
            let has_news = have_news.next().is_some_and(|has_news| *has_news);
            !has_news || visitor.hear_what_is_there(chunk)
        };
        self.unfinished.retain_mut(is_here);
        let have_asked = self
            .unfinished
            .extract_if(.., |visitor| !visitor.asking.is_unfinished());
        self.finished.extend(have_asked.map(Box::new));
    }

    fn send_to_be_served(
        &mut self,
        serve: &mut impl FnMut(Box<Visitor>) -> Result<(), Box<Visitor>>,
    ) {
        while let Some(visitor) = self.finished.pop_front() {
            if let Err(visitor) = serve(visitor) {
                self.finished.push_front(visitor);
                return;
            }
        }
    }

    fn close_the_silent(&mut self) {
        let longest_silence = self.longest_silence;
        self.unfinished
            .retain(|visitor| visitor.asking.silence() < longest_silence);
    }

    /// The first is who connected first, whatever he said since: counted from his last word, whoever sends a byte now and then would outlast the silent. A
    /// stranger served a moment ago may thus leave before one who came after him and never spoke.
    fn close_the_first_who_came_when_full(&mut self) {
        while self.unfinished.len().saturating_add(self.finished.len()) > self.most_waiting {
            let by_arrival = self.unfinished.iter().enumerate();
            let first = by_arrival.min_by_key(|(_index, visitor)| visitor.came_at);
            let Some((index, _visitor)) = first else {
                return;
            };
            drop(self.unfinished.swap_remove(index));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::mpsc::RecvTimeoutError;

    use super::*;

    const WITHIN: Duration = Duration::from_secs(20);
    /// Long enough to see that nothing happens.
    const A_WHILE: Duration = Duration::from_millis(200);
    const CALL: &str = "GET /one HTTP/1.1\r\n\r\n";

    /// A room with its listener at work, the door of a server, and those sent to be served.
    struct Opened {
        room: WaitingRoom,
        door: TcpListener,
        served: Receiver<Box<Visitor>>,
        listening: thread::JoinHandle<()>,
    }

    fn opened(most_waiting: usize, longest_silence: Duration) -> Opened {
        let (room, attendant) = WaitingRoom::open(most_waiting, longest_silence);
        let (sender, served) = mpsc::channel();
        let listening = thread::spawn(move || {
            attendant.listen(|visitor| {
                sender.send(visitor).unwrap();
                Ok(())
            });
        });
        Opened {
            room,
            door: TcpListener::bind("127.0.0.1:0").unwrap(),
            served,
            listening,
        }
    }

    impl Opened {
        /// The client's end of one that waits from now on.
        fn one_who_waits(&self) -> TcpStream {
            let client = TcpStream::connect(self.door.local_addr().unwrap()).unwrap();
            client.set_read_timeout(Some(WITHIN)).unwrap();
            let (stream, _address) = self.door.accept().unwrap();
            self.room.let_in(Visitor::just_came(stream));
            client
        }

        fn end(self) {
            self.room.close();
            self.listening.join().unwrap();
        }
    }

    fn target_of(visitor: &mut Visitor) -> String {
        match visitor.asking.take_heard() {
            Heard::Whole(request) => request.target.clone(),
            other => panic!("{other:?} is no request"),
        }
    }

    #[test]
    fn passing_who_asks_piece_by_piece_is_served_once_it_is_whole() {
        let opened = opened(2, WITHIN);
        let mut client = opened.one_who_waits();
        let (first, last) = CALL.split_at(9);

        client.write_all(first.as_bytes()).unwrap();
        let too_early = opened.served.recv_timeout(A_WHILE).map(|_| ());
        client.write_all(last.as_bytes()).unwrap();
        let mut visitor = opened.served.recv_timeout(WITHIN).unwrap();

        assert_eq!(too_early, Err(RecvTimeoutError::Timeout));
        assert_eq!(target_of(&mut visitor), "/one");
        assert!(visitor.asking.is_unfinished());
        opened.end();
    }

    #[test]
    fn breaking_past_the_last_place_the_first_who_came_leaves() {
        let opened = opened(2, WITHIN);
        let mut first = opened.one_who_waits();
        let mut others = [opened.one_who_waits(), opened.one_who_waits()];

        assert_eq!(first.read(&mut [0]).unwrap(), 0);

        for client in &mut others {
            client.write_all(CALL.as_bytes()).unwrap();
            assert!(opened.served.recv_timeout(WITHIN).is_ok());
        }
        opened.end();
    }

    #[test]
    fn breaking_who_stays_silent_for_too_long_leaves() {
        let opened = opened(2, A_WHILE);
        let started = Instant::now();
        let mut client = opened.one_who_waits();

        assert_eq!(client.read(&mut [0]).unwrap(), 0);

        assert!(started.elapsed() >= A_WHILE);
        opened.end();
    }

    /// What is no request, and a long body whose password is to be looked at, go to whoever answers them.
    #[test]
    fn breaking_what_cannot_wait_is_sent_on_as_it_is() {
        let opened = opened(2, WITHIN);
        opened
            .one_who_waits()
            .write_all(b"no request\r\n\r\n")
            .unwrap();
        let mut malformed = opened.served.recv_timeout(WITHIN).unwrap();
        let mut client = opened.one_who_waits();
        let announced = "POST / HTTP/1.1\r\nContent-Length: 999999\r\n\r\n";
        client.write_all(announced.as_bytes()).unwrap();
        client
            .write_all(&vec![b' '; MAX_BODY_BYTES_BEFORE_A_PASSWORD + 1])
            .unwrap();
        let mut long = opened.served.recv_timeout(WITHIN).unwrap();

        assert!(matches!(malformed.asking.take_heard(), Heard::Malformed(_)));
        assert_eq!(long.asking.take_heard(), Heard::LongBody);
        opened.end();
    }

    /// A flood comes faster than the room looks at its door: past so many, one more is given back, and let in once the room has looked.
    #[test]
    fn breaking_past_those_at_the_door_one_more_is_given_back() {
        const MOST: usize = 4;
        let (room, attendant) = WaitingRoom::open(MOST, WITHIN);
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut clients = Vec::new();
        let mut one_who_comes = || {
            clients.push(TcpStream::connect(door.local_addr().unwrap()).unwrap());
            Visitor::just_came(door.accept().unwrap().0)
        };
        for _ in 0..most_at_the_door(MOST) {
            assert!(room.let_in_at_once(one_who_comes()).is_ok());
        }

        let mut given_back = room.let_in_at_once(one_who_comes()).unwrap_err();

        let listening = thread::spawn(move || attendant.listen(|_visitor| Ok(())));
        let deadline = Instant::now() + WITHIN;
        while let Err(visitor) = room.let_in_at_once(*given_back) {
            assert!(Instant::now() < deadline);
            thread::sleep(LOOK_AT_THE_DOOR);
            given_back = visitor;
        }
        room.close();
        listening.join().unwrap();
    }

    /// The system gives no thread for a while: whoever asked waits for one, and keeps what was said.
    #[test]
    fn neutral_who_has_asked_waits_for_a_thread() {
        let (room, attendant) = WaitingRoom::open(1, WITHIN);
        let (sender, served) = mpsc::channel();
        let listening = thread::spawn(move || {
            let mut refusals_left = 3;
            attendant.listen(|visitor| {
                if refusals_left > 0 {
                    refusals_left -= 1;
                    return Err(visitor);
                }
                sender.send(visitor).unwrap();
                Ok(())
            });
        });
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(door.local_addr().unwrap()).unwrap();
        client.write_all(CALL.as_bytes()).unwrap();
        room.let_in(Visitor::just_came(door.accept().unwrap().0));

        let mut visitor = served.recv_timeout(WITHIN).unwrap();

        assert_eq!(target_of(&mut visitor), "/one");
        room.close();
        listening.join().unwrap();
    }

    #[test]
    fn inverse_closed_the_room_lets_everybody_go() {
        let opened = opened(2, WITHIN);
        let mut client = opened.one_who_waits();

        opened.end();

        assert_eq!(client.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn derived_the_room_is_a_share_of_the_files_that_may_be_open() {
        let cases = [
            (None, MOST_WAITING),
            (Some(1_048_576), MOST_WAITING),
            (Some(1_024), MOST_WAITING),
            (Some(256), 64),
            (Some(0), 1),
        ];
        for (limit, expected) in cases {
            assert_eq!(most_waiting_within(limit), expected, "{limit:?}");
        }
    }

    /// A password is seen as soon as the head is read, before the rest of a long body; and a refusal is in the version of what it refuses.
    #[test]
    fn derived_what_was_heard_tells_its_password_and_its_version() {
        let password = "Authorization: Basic guess\r\n";
        let long_body = format!("Content-Length: 999999\r\n\r\n{}", " ".repeat(70_000));
        let cases = [
            (format!("GET /one HTTP/1.0\r\n{password}\r\n"), true, 0),
            ("GET /one HTTP/1.1\r\n\r\n".to_owned(), false, 1),
            (format!("POST / HTTP/1.0\r\n{password}{long_body}"), true, 0),
            (format!("POST / HTTP/1.1\r\n{long_body}"), false, 1),
            ("no request\r\n\r\n".to_owned(), false, 1),
        ];
        for (words, gives_a_password, minor_version) in cases {
            let mut asking = Asking::nothing_yet();
            let mut chunk = words.clone().into_bytes();
            let read_bytes = chunk.len();

            asking.take_in(&mut chunk, read_bytes);

            let first_line = words.lines().next().unwrap();
            assert!(!asking.is_unfinished(), "{first_line}");
            assert_eq!(asking.gives_a_password(), gives_a_password, "{first_line}");
            assert_eq!(asking.version().minor, minor_version, "{first_line}");
        }
    }

    /// Two calls in one piece: the second is there once the first is taken.
    #[test]
    fn derived_what_comes_behind_a_request_is_kept() {
        let mut asking = Asking::nothing_yet();
        let mut chunk = format!("{CALL}{CALL}").into_bytes();
        let read_bytes = chunk.len();

        asking.take_in(&mut chunk, read_bytes);

        assert!(matches!(asking.take_heard(), Heard::Whole(_)));
        assert!(matches!(asking.take_heard(), Heard::Whole(_)));
        assert_eq!(asking.take_heard(), Heard::Unfinished);
        assert!(
            chunk.iter().all(|byte| *byte == 0),
            "what was read is wiped"
        );
    }
}
