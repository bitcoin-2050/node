//! The moment between two sessions, when nobody takes the requests: a stop asked then is kept, and the command that loads a snapshot answers once it is over.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_validation::chain::ChainTip;

use super::AskedSwitch;
use crate::peer_pool::PeerEvent;
use crate::rpc::context::RpcContext;
use crate::services::requests::{LocalRequest, LocalRequests, RequestFailure};
use crate::shutdown::{ShutdownAction, answer_stop_signal};
use crate::sync::NetworkActivity;

/// Longer than a command that should be over takes to say so.
const A_WHILE: Duration = Duration::from_millis(300);
/// How long the answer is waited for at most.
const MOST: Duration = Duration::from_secs(20);

fn asked() -> AskedSwitch {
    AskedSwitch {
        base: ChainTip {
            height: 1,
            block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
        },
        activity: NetworkActivity::Active,
    }
}

/// A session that takes the requests, and what it gets.
fn session_open_on(requests: &LocalRequests) -> Receiver<PeerEvent> {
    let (events_sender, events) = mpsc::channel();
    requests.attach_during_initial_sync(events_sender);
    events
}

fn is_a_stop(event: &PeerEvent) -> bool {
    matches!(event, PeerEvent::Local(request) if matches!(**request, LocalRequest::Stop))
}

#[test]
fn passing_a_stop_asked_between_two_sessions_is_kept_for_the_next_one() {
    let requests = LocalRequests::new();
    let switch = requests.snapshot_switch();
    drop(session_open_on(&requests));
    let loading = switch.start_loading().unwrap();
    loading.ask(asked());
    assert!(requests.is_leaving_for_a_snapshot());
    requests.detach();

    assert_eq!(requests.send(LocalRequest::Stop), Ok(()));

    assert!(requests.is_stop_asked());
    assert!(!requests.is_leaving_for_a_snapshot());
    switch.tell_end(Ok(()));
    let next_session = session_open_on(&requests);
    assert!(is_a_stop(&next_session.try_recv().unwrap()));
}

/// Asked once more, by an impatient operator, a signal ends the program at once: what the disk has is enough for the next start.
#[test]
fn breaking_a_second_signal_between_two_sessions_ends_the_program() {
    let requests = LocalRequests::new();
    let loading = requests.snapshot_switch().start_loading().unwrap();
    loading.ask(asked());

    let first = answer_stop_signal(&requests);
    let second = answer_stop_signal(&requests);

    assert_eq!(first, ShutdownAction::StopRequested);
    assert_eq!(second, ShutdownAction::ExitNow);
}

/// What is asked for something else than a stop is not kept: whoever asks is told to come back. And a node that has not begun has no session to stop.
#[test]
fn neutral_nothing_but_a_stop_is_kept_and_only_between_two_sessions() {
    let requests = LocalRequests::new();
    let before = requests.send(LocalRequest::Stop);
    let loading = requests.snapshot_switch().start_loading().unwrap();
    loading.ask(asked());

    let clock = requests.send(LocalRequest::ClockMoved);

    assert_eq!(before, Err(RequestFailure::WarmingUp));
    assert_eq!(clock, Err(RequestFailure::WarmingUp));
    assert!(!requests.is_stop_asked());
    requests.snapshot_switch().tell_end(Ok(()));
    let next_session = session_open_on(&requests);
    assert!(matches!(next_session.try_recv(), Err(TryRecvError::Empty)));
    assert_eq!(requests.send(LocalRequest::Stop), Ok(()));
}

/// Called again, `stop` is answered between two sessions, and the other commands are told to come back.
#[test]
fn inverse_the_command_that_stops_is_run_when_the_others_are_not() {
    let context = RpcContext::for_tests();
    let loading = context.requests.snapshot_switch().start_loading().unwrap();
    loading.ask(asked());
    context.requests.detach();
    let why_not_run = |method: &str| context.why_not_run(method);

    assert!(why_not_run("uptime").is_some());
    assert_eq!(why_not_run("stop"), None);

    context.requests.send(LocalRequest::Stop).unwrap();
    context.chain.announce_shutdown();
    assert_eq!(why_not_run("stop").as_deref(), Some("Shutting down..."));
}

/// The command answers when the next session takes the requests, not before: whoever is answered asks for something else at once. And not later either: that
/// session has then the whole network to catch up with.
#[test]
fn derived_the_command_answers_once_the_next_session_takes_the_requests() {
    for told in [Ok(()), Err("the disk is full".to_owned())] {
        let requests = LocalRequests::new();
        let switch = requests.snapshot_switch();
        let loading = switch.start_loading().unwrap();
        loading.ask(asked());
        let (answer_sender, answers) = mpsc::channel();
        let is_given_up = AtomicBool::new(false);

        std::thread::scope(|scope| {
            scope.spawn(|| {
                let answer = loading.wait_for_the_end(&|| is_given_up.load(Ordering::Relaxed));
                answer_sender.send(answer).unwrap();
            });
            switch.tell_end(told.clone());
            let too_soon = answers.recv_timeout(A_WHILE);
            let _catching_up = session_open_on(&requests);
            let answer = answers.recv_timeout(MOST);
            is_given_up.store(true, Ordering::Relaxed);

            assert!(too_soon.is_err(), "{too_soon:?}");
            assert!(!requests.is_following());
            assert_eq!(answer, Ok(Some(told.clone())));
        });
    }
}

/// A change that stops the node says why to whoever asked for it; a node that stops for something else says that alone.
#[test]
fn derived_a_node_that_stops_because_of_the_change_says_why() {
    let requests = LocalRequests::new();
    let switch = requests.snapshot_switch();
    let loading = switch.start_loading().unwrap();
    loading.ask(asked());
    assert_eq!(loading.wait_for_the_end(&|| true), None);

    switch.tell_end(Err("the disk is gone".to_owned()));

    let told = loading.wait_for_the_end(&|| true);
    assert_eq!(told, Some(Err("the disk is gone".to_owned())));
}
