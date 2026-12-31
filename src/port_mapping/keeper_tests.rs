//! The thread against a router of this machine: what it asks, what it tells, and when it stops.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::scripted_router::{ScriptedRouter, opened_by_pcp};
use super::{Pace, PortKeeper, Routers, Surroundings};

const PORT: u16 = 18_444;
const EXTERNAL: &str = "203.0.114.7:9000";
/// What a test waits for something that must come, on a machine at work.
const WITHIN: Duration = Duration::from_secs(60);
/// What a test waits to see that nothing comes.
const A_WHILE: Duration = Duration::from_millis(300);
/// The place of the nonce in a question.
const NONCE: std::ops::Range<usize> = 24..36;

/// A second of the lifetime lasts a millisecond; a new try after a failure waits for longer than any test.
const QUICK: Pace = Pace {
    answer_patience: Duration::from_millis(100),
    lifetime_second: Duration::from_millis(1),
    retry_wait: Duration::from_secs(3_600),
};

fn external() -> SocketAddr {
    EXTERNAL.parse().unwrap()
}

fn behind(router: &ScriptedRouter) -> Surroundings {
    let mut surroundings = Surroundings::default();
    match router.address {
        SocketAddr::V4(address) => surroundings.router_v4 = Some(address),
        SocketAddr::V6(address) => {
            surroundings.router_v6 = Some(address);
            surroundings.own_v6 = vec![Ipv6Addr::LOCALHOST];
        }
    }
    surroundings
}

fn keep_open(surroundings: Surroundings, pace: Pace) -> (PortKeeper, Receiver<SocketAddr>) {
    let (teller, news) = mpsc::channel();
    let routers = Routers::Named(surroundings);
    let keeper = PortKeeper::start(PORT, routers, pace, teller).unwrap();
    (keeper, news)
}

/// Waits until the router was asked `count` times.
fn wait_for_questions(router: &ScriptedRouter, count: usize) -> Vec<Vec<u8>> {
    let started = Instant::now();
    loop {
        let questions = router.questions();
        if questions.len() >= count {
            return questions;
        }
        assert!(started.elapsed() < WITHIN, "{} asked", questions.len());
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn passing_the_address_that_the_router_opens_is_told() {
    let router = ScriptedRouter::start(|question| vec![opened_by_pcp(question, external(), 3_600)]);
    let (_keeper, news) = keep_open(behind(&router), Pace::default());

    assert_eq!(news.recv_timeout(WITHIN), Ok(external()));
    let questions = router.questions();
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0][40..42], PORT.to_be_bytes());
    assert_eq!(questions[0][20..24], [127, 0, 0, 1]);
}

/// A router that knows NAT-PMP alone refuses the first question, and is asked in its own words.
#[test]
fn passing_an_older_router_is_asked_by_the_older_protocol() {
    let router = ScriptedRouter::start(|question| {
        let answer = match question {
            [2, ..] => vec![0, 0x81, 0, 1, 0, 0, 0, 9],
            [0, 0] => vec![0, 0x80, 0, 0, 0, 0, 0, 9, 203, 0, 114, 7],
            [0, 2, _, _, high, low, ..] => {
                let mut opened = vec![0, 0x82, 0, 0, 0, 0, 0, 9, *high, *low];
                opened.extend(9_000_u16.to_be_bytes());
                opened.extend(3_600_u32.to_be_bytes());
                opened
            }
            _ => Vec::new(),
        };
        vec![answer]
    });
    let (_keeper, news) = keep_open(behind(&router), Pace::default());

    assert_eq!(news.recv_timeout(WITHIN), Ok(external()));
    assert_eq!(router.questions().len(), 3);
}

/// Anybody of the local network may send this: a thousand datagrams that answer nothing, for each question. They hold nothing up, however long
/// the true answer would be waited for.
#[test]
fn breaking_a_flood_of_strangers_answers_opens_nothing_and_ends() {
    let router = ScriptedRouter::start(|question| {
        let mut of_another = opened_by_pcp(question, external(), 3_600);
        of_another[NONCE.start] ^= 1;
        vec![of_another; 1_000]
    });
    let patient = Pace {
        answer_patience: Duration::from_secs(3_600),
        ..QUICK
    };
    let (_keeper, news) = keep_open(behind(&router), patient);

    assert_eq!(wait_for_questions(&router, 3).len(), 3);
    assert_eq!(news.recv_timeout(A_WHILE), Err(RecvTimeoutError::Timeout));
    assert_eq!(
        router.questions().len(),
        3,
        "a question is asked three times"
    );
}

#[test]
fn breaking_a_refusal_or_a_time_too_short_waits_for_the_next_try() {
    /// The code of a refusal, or of none, and the time given, in seconds.
    const REFUSED: (u8, u32) = (2, 0);
    const TOO_SHORT: (u8, u32) = (0, 29);
    for (code, lifetime_seconds) in [REFUSED, TOO_SHORT] {
        let router = ScriptedRouter::start(move |question| {
            let mut answer = opened_by_pcp(question, external(), lifetime_seconds);
            answer[3] = code;
            vec![answer]
        });
        let (_keeper, _news) = keep_open(behind(&router), QUICK);

        wait_for_questions(&router, 1);
        std::thread::sleep(A_WHILE);
        assert_eq!(router.questions().len(), 1);
    }
}

#[test]
fn neutral_without_a_router_nothing_is_told() {
    let (_keeper, news) = keep_open(Surroundings::default(), QUICK);
    assert_eq!(news.recv_timeout(A_WHILE), Err(RecvTimeoutError::Timeout));
}

/// The node stops at once: neither a router that says nothing nor the wait before the next question holds it, and nothing more is asked.
#[test]
fn inverse_the_stop_waits_for_no_router() {
    let patient = Pace {
        answer_patience: Duration::from_secs(3_600),
        ..Pace::default()
    };
    let silent = ScriptedRouter::start(|_| Vec::new());
    let opening =
        ScriptedRouter::start(|question| vec![opened_by_pcp(question, external(), 3_600)]);
    for router in [silent, opening] {
        let (keeper, _news) = keep_open(behind(&router), patient);
        wait_for_questions(&router, 1);

        let asked_at = Instant::now();
        drop(keeper);

        assert!(asked_at.elapsed() < Duration::from_secs(30));
        std::thread::sleep(A_WHILE);
        assert_eq!(router.questions().len(), 1);
    }
}

/// The router knows the port again by the nonce it was opened with.
#[test]
fn derived_the_port_is_asked_for_again_with_the_same_nonce() {
    let router = ScriptedRouter::start(|question| vec![opened_by_pcp(question, external(), 100)]);
    let (_keeper, news) = keep_open(behind(&router), QUICK);

    let questions = wait_for_questions(&router, 3);
    assert!(questions.iter().all(|question| question == &questions[0]));
    assert_ne!(questions[0][NONCE], [0; 12]);
    for _ in 0..3 {
        assert_eq!(news.recv_timeout(WITHIN), Ok(external()));
    }
}

/// In IPv6 each address of the machine is asked for by itself, and the question leaves from it.
#[test]
fn derived_an_address_of_ipv6_is_asked_for_by_itself() {
    let opened_at: SocketAddr = "[2a00:1450::2]:18444".parse().unwrap();
    let router =
        ScriptedRouter::start_v6(move |question| vec![opened_by_pcp(question, opened_at, 3_600)]);
    let (_keeper, news) = keep_open(behind(&router), Pace::default());

    assert_eq!(news.recv_timeout(WITHIN), Ok(opened_at));
    let questions = router.questions();
    assert_eq!(questions[0][8..24], Ipv6Addr::LOCALHOST.octets());
    assert_eq!(questions[0][44..60], Ipv6Addr::LOCALHOST.octets());
}
