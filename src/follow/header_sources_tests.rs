use std::time::Duration;

use super::{Distance, HeaderSources, Moment};
use crate::clock::Instant;
use crate::follow::announced_blocks::HeaderTurn;
use crate::peer_pool::PeerId;

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

fn three_that_wait() -> HeaderSources {
    let mut sources = HeaderSources::default();
    for number in 1..=3 {
        sources.wait_for_its_turn(peer(number));
    }
    sources
}

fn anybody(_peer: PeerId) -> bool {
    true
}

fn nobody(_peer: PeerId) -> bool {
    false
}

/// Who is asked far from the present, when no other is but one that `may_be_alone`.
fn asked_alone(sources: &mut HeaderSources, may_be_alone: impl Fn(PeerId) -> bool) -> Vec<PeerId> {
    sources.take_those_whose_turn_it_is(&Moment {
        distance: Distance::Far,
        is_answer_awaited: false,
        may_be_alone,
        has_told_its_height: nobody,
    })
}

#[test]
fn passing_far_from_the_present_the_first_come_is_asked_alone() {
    let mut sources = three_that_wait();

    let first = asked_alone(&mut sources, anybody);

    assert_eq!(first, [peer(1)]);
    assert_eq!(sources.turn_of(peer(1)), HeaderTurn::Come);
    assert_eq!(sources.turn_of(peer(2)), HeaderTurn::Awaited);
    let next = asked_alone(&mut sources, anybody);
    assert_eq!(next, []);
}

#[test]
fn breaking_who_may_not_be_asked_alone_gives_its_turn() {
    let mut sources = three_that_wait();

    let chosen = asked_alone(&mut sources, |asked| asked != peer(1));

    assert_eq!(chosen, [peer(2)]);
    let nobody = asked_alone(&mut three_that_wait(), nobody);
    assert_eq!(nobody, []);
}

#[test]
fn neutral_near_the_present_all_are_asked() {
    let mut sources = three_that_wait();
    asked_alone(&mut sources, anybody);

    let others = sources.take_those_whose_turn_it_is(&Moment {
        distance: Distance::Near,
        is_answer_awaited: true,
        may_be_alone: nobody,
        has_told_its_height: nobody,
    });

    assert_eq!(others, [peer(2), peer(3)]);
}

#[test]
fn inverse_when_the_one_asked_leaves_the_next_has_its_turn() {
    let mut sources = three_that_wait();
    asked_alone(&mut sources, anybody);

    sources.keep_connected(|connected| *connected != peer(1));

    let next = asked_alone(&mut sources, anybody);
    assert_eq!(next, [peer(2)]);
}

/// Put back, it goes behind the others, and nobody is late any more.
#[test]
fn derived_the_one_asked_alone_is_late_once_its_time_is_past() {
    let mut sources = three_that_wait();
    asked_alone(&mut sources, anybody);
    let now = Instant::now();
    let a_moment = Duration::from_secs(1);
    sources.deadline = Some(now);
    assert_eq!(sources.late_alone(now), None);
    assert_eq!(sources.late_alone(now + a_moment), Some(peer(1)));

    sources.put_back(peer(1));

    assert_eq!(sources.late_alone(now + a_moment), None);
    let order: Vec<_> = sources.waiting.iter().copied().collect();
    assert_eq!(order, [peer(2), peer(3), peer(1)]);
}

/// The first one has given what it has: the next that told the height of its chain is asked, and nobody is before.
#[test]
fn derived_who_told_its_height_is_asked_once_nobody_is_answering() {
    let mut sources = three_that_wait();
    asked_alone(&mut sources, anybody);
    let mut asked_while = |is_answer_awaited: bool| {
        sources.take_those_whose_turn_it_is(&Moment {
            distance: Distance::Far,
            is_answer_awaited,
            may_be_alone: anybody,
            has_told_its_height: |asked| asked == peer(3),
        })
    };

    assert_eq!(asked_while(true), []);
    assert_eq!(asked_while(false), [peer(3)]);
    assert_eq!(asked_while(false), []);
}
