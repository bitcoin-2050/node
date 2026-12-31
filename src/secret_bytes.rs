//! Bytes that may be a passphrase or a private key, in a room that grows and that is emptied: what leaves a place leaves nothing there. A vector on its own
//! leaves a copy wherever it was, for as long as nobody writes over it.

use zeroize::Zeroize;

/// Makes room for `added` more bytes. What moves is wiped where it was.
pub(crate) fn make_room(bytes: &mut Vec<u8>, added: usize) {
    let needed_bytes = bytes.len().saturating_add(added);
    if needed_bytes <= bytes.capacity() {
        return;
    }
    let twice_the_room = bytes.capacity().saturating_mul(2);
    let mut larger = Vec::with_capacity(needed_bytes.max(twice_the_room));
    larger.extend_from_slice(bytes);
    bytes.zeroize();
    *bytes = larger;
}

/// Adds `more` at the end.
pub(crate) fn append(bytes: &mut Vec<u8>, more: &[u8]) {
    make_room(bytes, more.len());
    bytes.extend_from_slice(more);
}

/// Takes the first `count` bytes away, or all of them. Those that come after move to the front, and are wiped where they were.
pub(crate) fn take_away_first(bytes: &mut Vec<u8>, count: usize) {
    let taken = count.min(bytes.len());
    let kept = bytes.len().saturating_sub(taken);
    bytes.copy_within(taken.., 0);
    if let Some(moved_from) = bytes.get_mut(kept..) {
        moved_from.zeroize();
    }
    bytes.truncate(kept);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failing unwrap is the test failure")]
mod tests {
    use super::*;

    #[test]
    fn passing_bytes_added_and_taken_are_those_of_a_vector() {
        let mut kept = Vec::new();
        let mut expected: Vec<u8> = Vec::new();
        for (added, taken) in [(40_u8, 0), (90, 25), (3, 60), (200, 100), (1, 500)] {
            let more: Vec<u8> = (0..added).collect();
            append(&mut kept, &more);
            expected.extend_from_slice(&more);
            take_away_first(&mut kept, taken);
            expected.drain(..taken.min(expected.len()));

            assert_eq!(kept, expected, "{added} added, {taken} taken");
        }
    }

    /// A secret in a place of its own: a call apart draws it, so that what the draw leaves on the stack is not among the places of the test.
    #[cfg(target_os = "linux")]
    #[inline(never)]
    fn new_secret() -> zeroize::Zeroizing<Vec<u8>> {
        use crate::random::NodeRandom;

        zeroize::Zeroizing::new(NodeRandom::from_system().unwrap().next_32_bytes().to_vec())
    }

    /// It comes in two pieces, moves when the room grows, and moves again when what came before it is taken away.
    #[cfg(target_os = "linux")]
    #[test]
    fn breaking_a_secret_that_moved_is_nowhere_in_the_memory() {
        use crate::script_signing::memory_search_test_support::{Masked, write_over_the_stack};

        let secret = new_secret();
        let sought = Masked::starting(&secret[..]);
        write_over_the_stack(8);
        let places_of_the_first = sought.places_in_memory();
        let (start, end) = secret.split_at(20);
        let mut bytes = Vec::new();
        for piece in [&[1; 100], start, end] {
            append(&mut bytes, piece);
        }
        let room = bytes.capacity();
        assert!(sought.places_in_memory() > places_of_the_first);

        append(&mut bytes, &vec![2; room]);
        take_away_first(&mut bytes, 100);
        assert!(bytes.starts_with(&secret[..]));
        take_away_first(&mut bytes, 32);

        assert_eq!(sought.places_in_memory(), places_of_the_first);
    }
}
