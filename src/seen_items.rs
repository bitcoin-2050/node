//! What has come already, among many: each item is looked up, never searched for among all the others.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};

/// The items that came so far.
#[derive(Debug)]
pub(crate) struct SeenItems<Item> {
    items: HashSet<Compared<Item>>,
}

impl<Item: Eq + Hash> SeenItems<Item> {
    pub(crate) fn new() -> SeenItems<Item> {
        SeenItems {
            items: HashSet::new(),
        }
    }

    /// Whether `item` comes for the first time; it is one of them from then on.
    pub(crate) fn is_first(&mut self, item: Item) -> bool {
        #[cfg(test)]
        LOOKUPS.set(LOOKUPS.get() + 1);
        self.items.insert(Compared(item))
    }
}

/// An item whose comparisons with others the tests count.
#[derive(Debug, Eq)]
struct Compared<Item>(Item);

impl<Item: PartialEq> PartialEq for Compared<Item> {
    fn eq(&self, other: &Compared<Item>) -> bool {
        #[cfg(test)]
        COMPARISONS.set(COMPARISONS.get() + 1);
        self.0 == other.0
    }
}

impl<Item: Hash> Hash for Compared<Item> {
    fn hash<State: Hasher>(&self, state: &mut State) {
        self.0.hash(state);
    }
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time: the items this thread looked up, and those compared to find them.
    static LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Checks that `work` looks up `item_count` items, all different, and compares next to none of them: searched for one
/// after the other, they would be compared `item_count` times each.
#[cfg(test)]
pub(crate) fn check_each_is_looked_up(item_count: usize, work: impl FnOnce()) {
    LOOKUPS.set(0);
    COMPARISONS.set(0);
    work();
    assert_eq!(LOOKUPS.get(), item_count);
    let compared_count = COMPARISONS.get();
    assert!(
        compared_count <= item_count,
        "{compared_count} comparisons for {item_count} items"
    );
}

#[cfg(test)]
mod tests {
    use super::{SeenItems, check_each_is_looked_up};

    #[test]
    fn passing_an_item_is_first_once() {
        let mut seen = SeenItems::new();

        assert!(seen.is_first("a"));
        assert!(seen.is_first("b"));
        assert!(!seen.is_first("a"));
    }

    #[test]
    fn derived_a_thousand_items_are_looked_up_without_comparing_them_all() {
        check_each_is_looked_up(1_000, || {
            let mut seen = SeenItems::new();
            for number in 0..1_000 {
                assert!(seen.is_first(number));
            }
        });
    }
}
