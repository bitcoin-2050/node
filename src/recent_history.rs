//! What the node keeps of the events strangers cause, for its reports and its answers: the last
//! ones.

/// The most entries a history keeps.
const MOST_ENTRIES_KEPT: usize = 1_000;

/// Adds `entry` to `history`; past [`MOST_ENTRIES_KEPT`], its oldest half goes first, so that a
/// flood of entries does not move the whole list each time.
pub(crate) fn push_recent<Entry>(history: &mut Vec<Entry>, entry: Entry) {
    if history.len() >= MOST_ENTRIES_KEPT {
        history.drain(..MOST_ENTRIES_KEPT / 2);
    }
    history.push(entry);
}

#[cfg(test)]
mod tests {
    use super::{MOST_ENTRIES_KEPT, push_recent};

    #[test]
    fn passing_a_short_history_keeps_every_entry_in_order() {
        let mut history = Vec::new();
        for entry in 0..MOST_ENTRIES_KEPT {
            push_recent(&mut history, entry);
        }

        assert_eq!(history, (0..MOST_ENTRIES_KEPT).collect::<Vec<usize>>());
    }

    #[test]
    fn breaking_a_flood_of_entries_never_passes_the_bound_and_keeps_the_last() {
        let mut history = Vec::new();
        let mut longest = 0;
        for entry in 0..50 * MOST_ENTRIES_KEPT {
            push_recent(&mut history, entry);
            longest = longest.max(history.len());
        }

        assert_eq!(longest, MOST_ENTRIES_KEPT);
        assert_eq!(history.last(), Some(&(50 * MOST_ENTRIES_KEPT - 1)));
        assert!(history.len() >= MOST_ENTRIES_KEPT / 2);
        assert!(history.is_sorted());
    }
}
