//! Programs that open their connection to the RPC server, then take their time to speak: each has its answer, however many they are, and those who never
//! speak keep nobody out.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use daemon::Daemon;
use rpc_client::encode_base64;

/// No other node is called.
const ALONE: [&str; 1] = ["-connect=0"];
const ANSWER_PATIENCE: Duration = Duration::from_secs(60);
/// What an answer takes at most beside a crowd that says nothing, on a busy machine.
const SOON: Duration = Duration::from_secs(5);
/// As long as a distant network, or a program that prepares its call, takes.
const LATE: Duration = Duration::from_millis(300);
const VERY_LATE: Duration = Duration::from_secs(2);
const ANSWERED: &str = "HTTP/1.1 200";
const BODY: &str = r#"{"method": "uptime"}"#;

/// The head of a call with the password of the node, and its body.
fn call(node: &Daemon) -> (String, &'static str) {
    let cookie = std::fs::read(node.directory.join("regtest/.cookie")).unwrap();
    let head = format!(
        "POST / HTTP/1.1\r\nHost: node\r\nAuthorization: Basic {}\r\nContent-Length: {}\r\n\r\n",
        encode_base64(&cookie),
        BODY.len()
    );
    (head, BODY)
}

fn connected(node: &Daemon) -> TcpStream {
    let stream = TcpStream::connect(node.rpc_address).unwrap();
    stream.set_read_timeout(Some(ANSWER_PATIENCE)).unwrap();
    stream
}

/// The start of the answer, or why there is none.
fn answer_to(mut stream: &TcpStream, call: &str) -> String {
    let mut start = [0_u8; ANSWERED.len()];
    let sent = stream.write_all(call.as_bytes());
    match sent.and_then(|()| stream.read_exact(&mut start)) {
        Ok(()) => String::from_utf8_lossy(&start).into_owned(),
        Err(error) => format!("no answer: {error}"),
    }
}

/// So many programs connect one after the other, say `first_words`, and `delay` after that the rest: how many are answered.
fn answered_after(node: &Daemon, callers: usize, words: (&str, &str), delay: Duration) -> usize {
    let (first_words, last_words) = words;
    let streams: Vec<TcpStream> = (0..callers).map(|_| connected(node)).collect();
    for mut stream in &streams {
        stream.write_all(first_words.as_bytes()).unwrap();
    }
    thread::sleep(delay);
    thread::scope(|scope| {
        let waiting: Vec<_> = streams
            .into_iter()
            // Each leaves once answered, as a command does.
            .map(|stream| scope.spawn(move || answer_to(&stream, last_words)))
            .collect();
        let answers = waiting.into_iter().map(|one| one.join().unwrap());
        answers.filter(|answer| answer == ANSWERED).count()
    })
}

/// How long the node takes to answer a program that connects now.
fn time_of_a_call(node: &Daemon, call: &str) -> Duration {
    let asked_at = Instant::now();
    assert_eq!(answer_to(&connected(node), call), ANSWERED);
    asked_at.elapsed()
}

#[test]
fn passing_every_caller_that_speaks_late_is_answered() {
    let node = Daemon::start_with("slow-callers", &ALONE);
    let (head, body) = call(&node);
    let whole = format!("{head}{body}");

    for (callers, delay) in [
        (16, LATE),
        (17, LATE),
        (32, LATE),
        (64, VERY_LATE),
        (200, VERY_LATE),
    ] {
        let answered = answered_after(&node, callers, ("", &whole), delay);
        assert_eq!(answered, callers, "after {delay:?}");
    }
}

/// The head of the call comes at once, and its body after a while: nobody is cut in the middle of what he says.
#[test]
fn inverse_a_call_in_two_parts_is_answered_as_one() {
    let node = Daemon::start_with("slow-callers-parts", &ALONE);
    let (head, body) = call(&node);

    for callers in [32, 200] {
        let answered = answered_after(&node, callers, (&head, body), VERY_LATE);
        assert_eq!(answered, callers);
    }
}

/// More strangers than the node keeps, who never speak or never end their first line: a call is answered soon, and so are the programs that speak late.
#[test]
fn breaking_strangers_who_never_ask_keep_nobody_out() {
    const STRANGERS: usize = 400;
    let node = Daemon::start_with("slow-callers-strangers", &ALONE);
    let (head, body) = call(&node);
    let whole = format!("{head}{body}");

    for first_words in ["", "POST / HT"] {
        let strangers: Vec<TcpStream> = (0..STRANGERS)
            .map(|_| {
                let mut stranger = connected(&node);
                stranger.write_all(first_words.as_bytes()).unwrap();
                stranger
            })
            .collect();

        for _ in 0..5 {
            let taken = time_of_a_call(&node, &whole);
            assert!(taken < SOON, "{taken:?} beside {first_words:?}");
        }
        assert_eq!(answered_after(&node, 32, ("", &whole), LATE), 32);
        drop(strangers);
    }
}

/// Strangers who send a byte now and then are never silent, and never ask for anything.
#[test]
fn breaking_strangers_who_speak_without_an_end_keep_nobody_out() {
    const STRANGERS: usize = 200;
    const BETWEEN_TWO_BYTES: Duration = Duration::from_millis(50);
    let node = Daemon::start_with("slow-callers-endless", &ALONE);
    let (head, body) = call(&node);
    let whole = format!("{head}{body}");
    let strangers: Vec<TcpStream> = (0..STRANGERS).map(|_| connected(&node)).collect();
    let is_over = AtomicBool::new(false);

    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Ordering::Relaxed) {
                for mut stranger in &strangers {
                    // One whose connection was closed for another has nothing more to say.
                    stranger.write_all(b"a").ok();
                }
                thread::sleep(BETWEEN_TWO_BYTES);
            }
        });
        let times: Vec<Duration> = (0..5).map(|_| time_of_a_call(&node, &whole)).collect();
        let answered = answered_after(&node, 32, ("", &whole), LATE);
        is_over.store(true, Ordering::Relaxed);

        assert!(times.iter().all(|taken| *taken < SOON), "{times:?}");
        assert_eq!(answered, 32);
    });
}

/// A program that gave its password keeps its connection while many others open theirs and speak late.
#[test]
fn neutral_a_known_program_keeps_its_connection_beside_late_callers() {
    let node = Daemon::start_with("slow-callers-known", &ALONE);
    let (head, body) = call(&node);
    let whole = format!("{head}{body}");
    let known = connected(&node);
    assert_eq!(answer_to(&known, &whole), ANSWERED);

    assert_eq!(answered_after(&node, 64, ("", &whole), LATE), 64);

    let mut left = [0_u8; 4_096];
    let mut reader = &known;
    assert!(
        reader.read(&mut left).unwrap() > 0,
        "the rest of its answer"
    );
    assert_eq!(answer_to(&known, &whole), ANSWERED);
}

/// With one place, the callers that speak late are answered one after the other.
#[test]
fn derived_a_single_place_serves_every_late_caller() {
    let options = ["-connect=0", "-rpcmaxconnections=1"];
    let node = Daemon::start_with("slow-callers-one-place", &options);
    let (head, body) = call(&node);
    let whole = format!("{head}{body}");

    assert_eq!(answered_after(&node, 32, ("", &whole), LATE), 32);
}
