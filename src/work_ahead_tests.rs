use bitcoin2050_primitives::{Hash256, MerkleRoot};

use super::*;

/// The work of the last block checked, at height 100.
const CHECKED_WORK: u128 = 100;

/// A chain checked, and headers followed on it. A block is named by a letter.
struct Stage {
    book: WorkAhead,
    checked: Vec<BlockHash>,
    checked_work: ChainWork,
    now: Instant,
    known: Vec<HeaderAhead>,
}

fn named(letter: char) -> BlockHash {
    let mut bytes = [0; 32];
    bytes[0] = u8::try_from(letter).unwrap();
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

impl Stage {
    /// The block `t`, checked, and nothing followed.
    fn new() -> Stage {
        Stage {
            book: WorkAhead::default(),
            checked: vec![named('t')],
            checked_work: ChainWork::from_u128(CHECKED_WORK),
            now: Instant::now(),
            known: Vec::new(),
        }
    }

    fn header(&self, letter: char, under: char, peer: u64, cost: HeaderCost) -> HeaderAhead {
        let parent = self
            .known
            .iter()
            .find(|known| known.block_hash == named(under));
        let (parent_height, parent_work) = parent.map_or((100, CHECKED_WORK), |parent| {
            (parent.height, parent.chain_work.as_u128())
        });
        HeaderAhead {
            header: BlockHeader {
                version: 1,
                previous_block_hash: named(under),
                merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([0; 32])),
                time: 0,
                bits: 0,
                nonce: 0,
            },
            block_hash: named(letter),
            height: parent_height + 1,
            chain_work: ChainWork::from_u128(parent_work + 1),
            announcer: Some(PeerId::for_tests(peer)),
            cost,
        }
    }

    /// The header `letter` on `under`, from `peer`.
    fn follow(&mut self, letter: char, under: char, peer: u64) -> Result<(), NotFollowed> {
        let ahead = self.header(letter, under, peer, HeaderCost::OwnDifficulty);
        self.known.push(ahead);
        self.book.follow(ahead)
    }

    fn follow_of_no_cost(
        &mut self,
        letter: char,
        under: char,
        peer: u64,
    ) -> Result<(), NotFollowed> {
        let ahead = self.header(letter, under, peer, HeaderCost::LowestDifficulty);
        self.known.push(ahead);
        self.book.follow(ahead)
    }

    /// The block the miners are given; `None` for the last one checked.
    fn given(&mut self) -> Option<char> {
        let checked = &self.checked;
        let is_checked = |block_hash: &BlockHash| checked.contains(block_hash);
        let given = self.book.choose(self.now, self.checked_work, is_checked);
        given.map(|given| char::from(given.ahead.block_hash.as_hash().as_bytes()[0]))
    }

    fn refuse(&mut self, letter: char) {
        self.book.note_refused(&named(letter));
    }

    fn check(&mut self, letter: char) {
        let known = self.known.iter();
        let work = known
            .filter(|known| known.block_hash == named(letter))
            .map(|known| known.chain_work)
            .next()
            .unwrap();
        self.checked.push(named(letter));
        self.checked_work = work;
        self.book.note_checked(&named(letter), work);
    }

    fn wait(&mut self, elapsed: Duration) {
        self.now += elapsed;
    }
}

#[test]
fn passing_the_miners_are_given_the_header_then_the_one_on_it() {
    let mut stage = Stage::new();
    let before = stage.given();
    stage.follow('a', 't', 1).unwrap();
    let on_the_first = stage.given();
    stage.follow('b', 'a', 2).unwrap();
    let on_the_second = stage.given();
    stage.check('a');
    let once_the_first_is_checked = stage.given();
    stage.check('b');

    assert_eq!(before, None);
    assert_eq!(on_the_first, Some('a'));
    assert_eq!(on_the_second, Some('b'));
    assert_eq!(once_the_first_is_checked, Some('b'));
    assert_eq!(stage.given(), None);
}

/// Three blocks of the same height: the first is refused, the second is never checked, the third is good. Whatever the order
/// of their verdicts, the miners go at once to the best that is left.
#[test]
fn breaking_whatever_the_order_of_the_verdicts_the_miners_go_to_the_best_that_is_left() {
    #[derive(Clone, Copy)]
    enum Verdict {
        FirstRefused,
        TimeOver,
        ThirdChecked,
    }
    use Verdict::{FirstRefused, ThirdChecked, TimeOver};
    let after_each_verdict = [
        (
            [FirstRefused, TimeOver, ThirdChecked],
            [Some('b'), Some('c'), None],
        ),
        (
            [FirstRefused, ThirdChecked, TimeOver],
            [Some('b'), None, None],
        ),
        (
            [TimeOver, FirstRefused, ThirdChecked],
            [Some('b'), Some('b'), None],
        ),
        (
            [TimeOver, ThirdChecked, FirstRefused],
            [Some('b'), None, None],
        ),
        ([ThirdChecked, FirstRefused, TimeOver], [None, None, None]),
        ([ThirdChecked, TimeOver, FirstRefused], [None, None, None]),
    ];
    for (verdicts, best_after_each) in after_each_verdict {
        let mut stage = Stage::new();
        for (letter, peer) in [('a', 1), ('b', 2), ('c', 3)] {
            stage.follow(letter, 't', peer).unwrap();
        }
        assert_eq!(stage.given(), Some('a'));
        for (verdict, best) in verdicts.into_iter().zip(best_after_each) {
            match verdict {
                FirstRefused => stage.refuse('a'),
                TimeOver => stage.wait(LONGEST_CHECK),
                ThirdChecked => stage.check('c'),
            }
            assert_eq!(stage.given(), best);
        }
    }
}

#[test]
fn breaking_a_block_refused_takes_with_it_what_is_built_on_it() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 'a', 2).unwrap();
    stage.follow('c', 'b', 3).unwrap();
    stage.follow('z', 't', 4).unwrap();
    assert_eq!(stage.given(), Some('c'));

    stage.refuse('a');

    assert_eq!(stage.given(), Some('z'));
    // They leave their places to others.
    assert_eq!(stage.book.followed.len(), 1);
}

#[test]
fn breaking_the_time_of_a_block_starts_when_the_miners_are_given_it() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 't', 2).unwrap();
    assert_eq!(stage.given(), Some('a'));
    let almost = LONGEST_CHECK.saturating_sub(Duration::from_millis(1));

    stage.wait(almost);
    let just_before = stage.given();
    stage.wait(Duration::from_millis(1));
    let once_over = stage.given();
    stage.wait(almost);
    let the_other_just_before = stage.given();
    stage.wait(Duration::from_millis(1));

    assert_eq!(just_before, Some('a'));
    assert_eq!(once_over, Some('b'));
    assert_eq!(the_other_just_before, Some('b'));
    assert_eq!(stage.given(), None);
}

#[test]
fn breaking_a_peer_whose_block_was_refused_is_not_believed_ahead_any_more() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 't', 1).unwrap();
    stage.refuse('a');

    assert_eq!(stage.given(), None);
    assert_eq!(
        stage.follow('c', 't', 1),
        Err(NotFollowed::AnnouncerNotBelieved)
    );
    assert_eq!(stage.follow('d', 't', 2), Ok(()));
    assert_eq!(stage.given(), Some('d'));
}

/// A header at the lowest difficulty costs nothing: a chain of them would lead the miners astray for as long as one likes.
#[test]
fn breaking_a_header_of_no_cost_is_not_followed_on_another_of_its_kind() {
    let mut stage = Stage::new();
    stage.follow_of_no_cost('a', 't', 1).unwrap();

    assert_eq!(
        stage.follow_of_no_cost('b', 'a', 2),
        Err(NotFollowed::OnAnotherOfNoCost)
    );
    assert_eq!(stage.given(), Some('a'));
    // One that costs its work is, and another of no cost beside the first too.
    assert_eq!(stage.follow('c', 'a', 3), Ok(()));
    assert_eq!(stage.follow_of_no_cost('d', 't', 4), Ok(()));
    assert_eq!(stage.given(), Some('c'));
}

#[test]
fn breaking_past_the_most_followed_the_weakest_is_let_go() {
    let mut stage = Stage::new();
    let letters = "abcdefgh".chars();
    for (letter, peer) in letters.zip(1..) {
        stage.follow(letter, 't', peer).unwrap();
    }

    assert_eq!(stage.follow('i', 't', 20), Err(NotFollowed::Weakest));
    assert_eq!(stage.follow('j', 'a', 21), Ok(()));
    assert_eq!(stage.book.followed.len(), MOST_HEADERS_AHEAD);
    assert_eq!(stage.given(), Some('j'));
    stage.refuse('j');
    assert_eq!(stage.given(), Some('a'));
}

#[test]
fn neutral_a_block_of_as_much_work_as_the_one_checked_changes_nothing() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 't', 2).unwrap();
    stage.check('a');

    assert_eq!(stage.given(), None);
}

#[test]
fn neutral_a_header_whose_parent_nobody_checked_is_not_given() {
    let mut stage = Stage::new();
    stage.follow('b', 'u', 1).unwrap();

    assert_eq!(stage.given(), None);
}

/// The other branch wins after all: the miners follow its header, on a block beaten a moment ago.
#[test]
fn inverse_a_header_on_the_beaten_block_turns_the_miners_to_its_branch() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 't', 2).unwrap();
    stage.check('a');
    stage.wait(LONGEST_CHECK * 10);
    stage.follow('c', 'b', 3).unwrap();

    assert_eq!(stage.given(), Some('c'));
}

/// Its block was only late: the peer is believed again.
#[test]
fn inverse_a_late_block_checked_after_all_clears_its_peer() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    assert_eq!(stage.given(), Some('a'));
    stage.wait(LONGEST_CHECK);
    assert_eq!(stage.given(), None);

    stage.check('a');

    assert_eq!(stage.follow('b', 'a', 1), Ok(()));
    assert_eq!(stage.given(), Some('b'));
}

/// Two blocks of the same height, and the node checks the second one first: the first was good, and nobody waits for it any more.
#[test]
fn neutral_a_block_beaten_by_another_of_its_height_breaks_no_promise() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 't', 2).unwrap();
    assert_eq!(stage.given(), Some('a'));
    stage.check('b');
    assert_eq!(stage.given(), None);

    stage.wait(LONGEST_CHECK * 2);
    let once_its_time_would_be_over = stage.given();

    assert_eq!(once_its_time_would_be_over, None);
    assert_eq!(stage.follow('c', 'b', 1), Ok(()));
    assert_eq!(stage.given(), Some('c'));
}

/// The miners were on it when it was beaten: the next block comes on it all the same, long after, and they go back to it.
#[test]
fn inverse_a_header_on_a_block_that_was_given_then_beaten_is_given() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 't', 2).unwrap();
    assert_eq!(stage.given(), Some('a'));
    stage.check('b');
    stage.given();

    stage.wait(LONGEST_CHECK * 100);
    stage.given();
    stage.follow('c', 'a', 3).unwrap();

    assert_eq!(stage.given(), Some('c'));
}

/// Beaten, then given again under another block, its time is counted anew, and is over as that of any other.
#[test]
fn breaking_a_beaten_block_given_again_has_its_time_and_no_more() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 't', 2).unwrap();
    stage.given();
    stage.check('b');
    stage.given();
    stage.wait(LONGEST_CHECK * 100);
    stage.follow('c', 'a', 3).unwrap();
    assert_eq!(stage.given(), Some('c'));

    stage.wait(LONGEST_CHECK);

    assert_eq!(stage.given(), None);
    assert_eq!(
        stage.follow('d', 'b', 1),
        Err(NotFollowed::AnnouncerNotBelieved)
    );
}

/// A block of the best chain under another one keeps its time, whatever is checked beside it: the one above came later, and has
/// time left of its own.
#[test]
fn breaking_a_block_under_the_one_given_is_not_given_more_time_by_a_rival() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 't', 2).unwrap();
    assert_eq!(stage.given(), Some('a'));
    stage.wait(LONGEST_CHECK / 2);
    stage.follow('c', 'a', 3).unwrap();
    assert_eq!(stage.given(), Some('c'));
    stage.check('b');
    assert_eq!(stage.given(), Some('c'));

    stage.wait(LONGEST_CHECK / 2);

    assert_eq!(stage.given(), None);
}

/// The first word came from a peer that is not believed: that of another one counts.
#[test]
fn passing_a_header_told_by_a_second_peer_is_followed_when_the_first_is_not_believed() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.refuse('a');
    assert_eq!(
        stage.follow('b', 't', 1),
        Err(NotFollowed::AnnouncerNotBelieved)
    );

    let again = stage.follow('b', 't', 2);

    assert_eq!(again, Ok(()));
    assert_eq!(stage.given(), Some('b'));
}

/// Each new peer that tells of a block that never comes would keep the miners on it as long again.
#[test]
fn breaking_a_block_that_never_came_is_followed_on_nobody_s_word() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    assert_eq!(stage.given(), Some('a'));
    stage.wait(LONGEST_CHECK);
    assert_eq!(stage.given(), None);

    assert_eq!(
        stage.follow('a', 't', 2),
        Err(NotFollowed::RefusedOrNeverCame)
    );
    assert_eq!(stage.given(), None);
}

/// Every peer tells of every block: the words after the first take no place, and give no time.
#[test]
fn neutral_a_header_followed_already_is_not_followed_twice() {
    let mut stage = Stage::new();
    let started = stage.now;
    stage.follow('a', 't', 1).unwrap();
    stage.given();
    stage.wait(LONGEST_CHECK / 2);

    for peer in 2..100 {
        assert_eq!(stage.follow('a', 't', peer), Ok(()));
        assert_eq!(stage.given(), Some('a'));
    }

    assert_eq!(stage.book.followed.len(), 1);
    assert_eq!(stage.book.next_deadline(), Some(started + LONGEST_CHECK));
}

/// Thousands of chains where two peers find blocks of the same height, and the node checks one of each pair in time: whoever
/// wins, whatever the wait between two heights, both peers are believed to the end.
#[test]
fn derived_no_order_of_races_between_good_blocks_makes_a_peer_disbelieved() {
    for seed in 0..1_000 {
        let mut lot = Lot(seed);
        let mut stage = Stage::new();
        let mut tip = 't';
        for pair in ["ab", "cd", "ef", "gh", "ij", "kl"] {
            let mut rivals: Vec<char> = pair.chars().collect();
            for letter in &rivals {
                let peer = u64::try_from(lot.draw(2)).unwrap();
                assert_eq!(stage.follow(*letter, tip, peer), Ok(()), "seed {seed}");
                stage.given();
            }
            stage.wait(LONGEST_CHECK / 2);
            tip = rivals.remove(lot.draw(rivals.len()));
            stage.check(tip);
            stage.given();
            let pauses = u32::try_from(lot.draw(4)).unwrap();
            stage.wait(LONGEST_CHECK * pauses);
            stage.given();
        }
        assert!(stage.book.broken_promises.is_empty(), "seed {seed}");
    }
}

/// The two blocks at the foot of a branch were let go of, and are followed again after the one that stands on them: refused, they take
/// it with them all the same.
#[test]
fn breaking_a_block_followed_again_and_refused_takes_with_it_those_that_came_before_it() {
    let mut stage = Stage::new();
    stage.follow('a', 't', 1).unwrap();
    stage.follow('b', 'a', 2).unwrap();
    stage.follow('c', 'b', 3).unwrap();
    let foot = stage.book.followed.drain(..2).collect::<Vec<_>>();
    stage.book.followed.extend(foot);

    stage.refuse('a');

    assert!(stage.book.followed.is_empty());
    assert_eq!(stage.given(), None);
}

#[test]
fn derived_the_next_deadline_is_that_of_the_block_given_first() {
    let mut stage = Stage::new();
    let started = stage.now;
    stage.follow('a', 't', 1).unwrap();
    assert_eq!(stage.book.next_deadline(), None);
    stage.given();
    stage.wait(Duration::from_secs(1));
    stage.follow('b', 'a', 2).unwrap();
    stage.given();

    assert_eq!(stage.book.next_deadline(), Some(started + LONGEST_CHECK));
}

/// Numbers that look drawn by lot, the same at each run.
struct Lot(u64);

impl Lot {
    fn draw(&mut self, below: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        usize::try_from(self.0 >> 33).unwrap() % below
    }
}

/// Thousands of trees of headers and orders of verdicts: what is given is, each time, the first come of those of most work
/// that stand on the chain checked through no block refused or late, as counted by hand over everything that came.
#[test]
fn derived_no_order_of_headers_and_verdicts_gives_anything_but_the_best_that_stands() {
    for seed in 0..3_000 {
        let mut lot = Lot(seed);
        let mut stage = Stage::new();
        let mut fallen: Vec<char> = Vec::new();
        let mut letters = "abcdefgh".chars();
        let mut came: Vec<(char, char)> = Vec::new();
        for _step in 0..16 {
            match lot.draw(3) {
                0 | 1 => {
                    let Some(letter) = letters.next() else {
                        continue;
                    };
                    let place = lot.draw(came.len() + 1);
                    let under = came.get(place).map_or('t', |(earlier, _)| *earlier);
                    // Each from a peer of its own: what a peer loses is another test's.
                    if stage.follow(letter, under, u64::from(letter)) == Ok(()) {
                        came.push((letter, under));
                    }
                }
                _ => {
                    let place = lot.draw(came.len() + 1);
                    if let Some((letter, _under)) = came.get(place) {
                        stage.refuse(*letter);
                        fallen.push(*letter);
                    }
                }
            }
            let expected = best_standing(&came, &fallen);
            assert_eq!(
                stage.given(),
                expected,
                "seed {seed}: {came:?}, fallen {fallen:?}"
            );
        }
    }
}

/// The first come of the longest chains on `t` without any of `fallen`.
fn best_standing(came: &[(char, char)], fallen: &[char]) -> Option<char> {
    let mut best: Option<(usize, char)> = None;
    for (letter, _under) in came {
        let mut length = 0;
        let mut next = *letter;
        while next != 't' && !fallen.contains(&next) {
            length += 1;
            next = came.iter().find(|(one, _)| *one == next).unwrap().1;
        }
        let is_standing = next == 't';
        if is_standing && best.is_none_or(|(longest, _letter)| length > longest) {
            best = Some((length, *letter));
        }
    }
    best.map(|(_length, letter)| letter)
}
