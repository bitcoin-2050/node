//! The order in which the commands list addresses: by kind, then by the bytes of what they pay to.
//! An address book kept by its texts would list them in another one.

use std::borrow::Cow;

use bitcoin2050_primitives::address::Destination;

/// A destination, ordered among the others as the commands list them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OrderedDestination(pub(crate) Destination);

impl OrderedDestination {
    /// The rank of its kind, then its witness version, then the bytes it pays to.
    fn sort_key(&self) -> (u8, u8, Cow<'_, [u8]>) {
        match &self.0 {
            Destination::PublicKeyHash(hash) => (0, 0, Cow::Borrowed(hash.as_slice())),
            Destination::ScriptHash(hash) => (1, 0, Cow::Borrowed(hash.as_slice())),
            Destination::WitnessV0ScriptHash(program) => (2, 0, Cow::Borrowed(program.as_slice())),
            Destination::WitnessV0KeyHash(hash) => (3, 0, Cow::Borrowed(hash.as_slice())),
            Destination::WitnessV1Taproot(output_key) => {
                (4, 0, Cow::Borrowed(output_key.as_slice()))
            }
            Destination::Anchor => (5, 0, Cow::Borrowed(&[])),
            Destination::WitnessUnknown(_) => {
                let (version, program) = self.0.witness().unwrap_or_default();
                (6, version, Cow::Owned(program))
            }
        }
    }
}

impl PartialOrd for OrderedDestination {
    fn partial_cmp(&self, other: &OrderedDestination) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrderedDestination {
    fn cmp(&self, other: &OrderedDestination) -> std::cmp::Ordering {
        #[cfg(test)]
        COMPARISONS.with(|made| made.set(made.get() + 1));
        self.sort_key().cmp(&other.sort_key())
    }
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time.
    static COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
impl OrderedDestination {
    /// How many comparisons this thread has made so far.
    pub(crate) fn comparisons_made() -> usize {
        COMPARISONS.with(std::cell::Cell::get)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn passing_addresses_are_listed_by_kind_then_by_their_bytes() {
        let listed: BTreeSet<OrderedDestination> = [
            Destination::WitnessV1Taproot([0; 32]),
            Destination::WitnessV0KeyHash([9; 20]),
            Destination::WitnessV0KeyHash([1; 20]),
            Destination::PublicKeyHash([255; 20]),
        ]
        .into_iter()
        .map(OrderedDestination)
        .collect();

        let kinds: Vec<Destination> = listed.into_iter().map(|ordered| ordered.0).collect();

        assert_eq!(
            kinds,
            vec![
                Destination::PublicKeyHash([255; 20]),
                Destination::WitnessV0KeyHash([1; 20]),
                Destination::WitnessV0KeyHash([9; 20]),
                Destination::WitnessV1Taproot([0; 32]),
            ]
        );
    }
}
