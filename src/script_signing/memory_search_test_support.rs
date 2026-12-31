//! A secret looked for in the whole memory of this program: its heap, its stacks, whatever it can write. What a test looks for is held here with every
//! byte changed, so that the search does not find itself.

use std::fs::{File, read_to_string};
use std::io::BufRead;
use std::os::unix::fs::FileExt;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

/// Enough of a secret to be found by, and no more: a call that comes after may write over a part of what another left on the stack.
const SECRET_BYTES: usize = 16;
const MASK: u8 = 0xa5;
const CHUNK_BYTES: usize = 1 << 20;
const LOOKS: usize = 20;
const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(50);

/// The searches of this program.
static SEARCHES: Turns = Turns::new();

/// One search at a time: what it reads holds the secrets of the other tests for a moment, and theirs would find them there. They go in the order they
/// were asked for. A lock alone may be taken again by who has just let go of it, before the one that waits is awake: next to a test that searches again and
/// again, three others waited for 274 of its searches.
struct Turns {
    counts: Mutex<TurnCounts>,
    one_is_over: Condvar,
}

/// How many turns were asked for, and how many of them are over.
struct TurnCounts {
    asked: u64,
    over: u64,
}

/// The turn under way: the next one starts when it is dropped.
struct Turn<'turns>(&'turns Turns);

impl Turns {
    const fn new() -> Turns {
        Turns {
            counts: Mutex::new(TurnCounts { asked: 0, over: 0 }),
            one_is_over: Condvar::new(),
        }
    }

    fn counts(&self) -> MutexGuard<'_, TurnCounts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for those that asked before, and for no other.
    fn wait_for_mine(&self) -> Turn<'_> {
        let mut counts = self.counts();
        let asked_before = counts.asked;
        counts.asked += 1;
        while counts.over < asked_before {
            counts = self
                .one_is_over
                .wait(counts)
                .unwrap_or_else(PoisonError::into_inner);
        }
        Turn(self)
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.counts().over += 1;
        self.0.one_is_over.notify_all();
    }
}

/// A secret, every byte of it changed.
pub(crate) struct Masked([u8; SECRET_BYTES]);

impl Masked {
    /// The secret that `bytes` starts with.
    pub(crate) fn starting(bytes: &[u8]) -> Masked {
        let mut masked = [0; SECRET_BYTES];
        for (kept, byte) in masked.iter_mut().zip(bytes) {
            *kept = byte ^ MASK;
        }
        Masked(masked)
    }

    fn is_at(&self, place: &[u8]) -> bool {
        self.0
            .iter()
            .zip(place)
            .all(|(kept, byte)| kept ^ MASK == *byte)
    }

    /// Where the byte is that the search goes by, the first that is not a zero: there are hundreds of millions of zeros in the memory of this program, and
    /// to stop at each of them takes a minute.
    fn telling_place(&self) -> usize {
        let is_told = |kept: &u8| kept ^ MASK != 0;
        self.0.iter().position(is_told).unwrap_or(0)
    }

    fn places_in(&self, bytes: &[u8]) -> usize {
        let telling_place = self.telling_place();
        let telling_byte = self.0[telling_place] ^ MASK;
        let mut found = 0;
        let mut rest = bytes.get(telling_place..).unwrap_or_default();
        // The library goes from one such byte to the next: these tests are not built to be fast, and it is.
        while rest.skip_until(telling_byte).unwrap() > 0 {
            let start = bytes.len() - rest.len() - 1 - telling_place;
            let place = bytes.get(start..start + SECRET_BYTES);
            if place.is_some_and(|place| self.is_at(place)) {
                found += 1;
            }
        }
        found
    }

    /// At how many places it is once another thread, which has just answered, is done with it: looked for again and again until it is at `expected` places,
    /// for a few seconds at most. What nobody wipes stays.
    pub(crate) fn places_once_settled(&self, expected: usize) -> usize {
        for _ in 0..LOOKS {
            if self.places_in_memory() == expected {
                return expected;
            }
            thread::sleep(BETWEEN_TWO_LOOKS);
        }
        self.places_in_memory()
    }

    /// At how many places it is in the memory of this program.
    pub(crate) fn places_in_memory(&self) -> usize {
        let _alone = SEARCHES.wait_for_mine();
        let memory = File::open("/proc/self/mem").unwrap();
        let mut chunk = vec![0; CHUNK_BYTES + SECRET_BYTES - 1];
        // Read into itself, the chunk would hold again and again what stands just before it.
        let chunk_start = u64::try_from(chunk.as_ptr().addr()).unwrap();
        let chunk_end = chunk_start + u64::try_from(chunk.len()).unwrap();
        let around_the_chunk = |(start, end): (u64, u64)| {
            let before = (start, end.min(chunk_start));
            let after = (start.max(chunk_end), end);
            [before, after]
        };
        let mut found = 0;
        for (start, end) in writable_regions().into_iter().flat_map(around_the_chunk) {
            let mut address = start;
            while address < end {
                let wanted = usize::try_from(end - address).unwrap().min(chunk.len());
                // Another test may give a region back in the meantime: what is not there any more holds nothing.
                let read = memory.read_at(&mut chunk[..wanted], address).unwrap_or(0);
                found += self.places_in(&chunk[..read]);
                chunk[..read].fill(0);
                address += u64::try_from(CHUNK_BYTES).unwrap();
            }
        }
        found
    }
}

/// Where the memory that this program writes starts and ends, the files that it maps aside.
fn writable_regions() -> Vec<(u64, u64)> {
    let mut regions = Vec::new();
    for line in read_to_string("/proc/self/maps").unwrap().lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let is_of_a_file = columns.get(5).is_some_and(|name| name.starts_with('/'));
        if !columns[1].starts_with("rw") || is_of_a_file {
            continue;
        }
        let (start, end) = columns[0].split_once('-').unwrap();
        let address = |digits: &str| u64::from_str_radix(digits, 16).unwrap();
        regions.push((address(start), address(end)));
    }
    regions
}

/// Writes over what the calls before left on the stack, as those that follow do.
#[inline(never)]
pub(crate) fn write_over_the_stack(frames: usize) {
    std::hint::black_box([0_u8; 1 << 13]);
    if let Some(below) = frames.checked_sub(1) {
        write_over_the_stack(below);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::thread;
    use std::time::Duration;

    use super::{Masked, SEARCHES, SECRET_BYTES, Turns};

    const LOOKS: usize = 5_000;
    const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(1);
    /// Alone in its program, a search takes a few milliseconds.
    const LONGER_THAN_A_SEARCH: Duration = Duration::from_millis(200);

    /// One key in 256 starts with a zero: it is found like another, at the start, in the middle and at the end of what is read, and the zeros around it
    /// are passed over.
    #[test]
    fn passing_a_secret_that_starts_with_zeros_is_found_at_each_place() {
        const ZEROS: usize = 3;
        let mut secret = [7; SECRET_BYTES];
        secret[..ZEROS].fill(0);
        let sought = Masked::starting(&secret);
        let nothing = [0; 2 * SECRET_BYTES];

        let bytes = [&secret[..], &nothing, &secret, &nothing, &secret].concat();

        assert_eq!(sought.places_in(&bytes), 3);
        assert_eq!(sought.places_in(&bytes[1..bytes.len() - 1]), 1);
        assert_eq!(sought.places_in(&secret[..ZEROS - 1]), 0);
        assert_eq!(sought.telling_place(), ZEROS);
    }

    /// Whether as many turns as `expected` were asked for, looked at again and again for a few seconds.
    fn are_asked_for(turns: &Turns, expected: u64) -> bool {
        for _ in 0..LOOKS {
            if turns.counts().asked == expected {
                return true;
            }
            thread::sleep(BETWEEN_TWO_LOOKS);
        }
        false
    }

    /// A test that searches in a loop asks again as soon as its search is over: the one that waits goes first, and not before that search is over.
    #[test]
    fn breaking_who_asks_again_at_once_does_not_go_before_the_one_that_waits() {
        let turns = Turns::new();
        let order = Mutex::new(Vec::new());
        let tell = |what: &'static str| order.lock().unwrap().push(what);
        let first = turns.wait_for_mine();

        let is_waiting = thread::scope(|scope| {
            scope.spawn(|| {
                let _turn = turns.wait_for_mine();
                tell("the one that waits");
            });
            let is_waiting = are_asked_for(&turns, 2);
            // The time to go too early.
            thread::sleep(BETWEEN_TWO_LOOKS);
            tell("the first is over");
            drop(first);
            let _turn = turns.wait_for_mine();
            tell("the one that asks again");
            is_waiting
        });

        assert_eq!(
            *order.lock().unwrap(),
            [
                "the first is over",
                "the one that waits",
                "the one that asks again"
            ]
        );
        assert!(is_waiting);
    }

    /// What a search reads is for it alone, as long as it lasts.
    #[test]
    fn neutral_a_search_does_not_start_while_another_is_under_way() {
        let order = Mutex::new(Vec::new());
        let tell = |what: &'static str| order.lock().unwrap().push(what);
        let under_way = SEARCHES.wait_for_mine();

        thread::scope(|scope| {
            scope.spawn(|| {
                Masked::starting(b"sixteen letters.").places_in_memory();
                tell("another search");
            });
            thread::sleep(LONGER_THAN_A_SEARCH);
            tell("the one under way is over");
            drop(under_way);
        });

        assert_eq!(
            *order.lock().unwrap(),
            ["the one under way is over", "another search"]
        );
    }
}
