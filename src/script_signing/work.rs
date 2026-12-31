//! How much may be computed for one payment that a stranger describes.
//!
//! A PSBT may hold as many leaves and aggregate keys as its size allows, each of them costly to look into. All its inputs share what is allowed here: a
//! payment made to keep the node busy is refused. What a wallet does to sign with others is counted apart, because the largest payments that it is
//! asked for cost much more than those of one signer.

use std::cell::Cell;
use std::rc::Rc;

/// What one payment may cost, in comparisons of two ways to satisfy a script. The largest leaf there is, a thousand keys of which it takes any number,
/// costs half a million of them.
const COMPARISONS_FOR_A_PAYMENT: u64 = 100_000_000;
/// A point added on the curve takes as long as this many comparisons.
const COMPARISONS_OF_A_POINT: u64 = 4_000;
/// Something looked for in a table of a PSBT, by a key.
const COMPARISONS_OF_A_SEARCH: u64 = 50;

/// The points added to sign with others, or to join what they all signed. The heaviest payment that nodes relay spends 763 coins of five signers out of
/// nine: a leaf for each choice of five, 126 of them, and a dozen points for each.
const POINTS_TO_SIGN_A_PAYMENT: u64 = 1_200_000;
/// The nonces that one signer gives for it: one for each of the 70 leaves of each coin where its key is.
pub(super) const NONCES_FOR_A_PAYMENT: usize = 60_000;

/// What points are added for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PointsFor {
    /// To see what a key is, or where a long way leads, whoever named it.
    Looking,
    /// A signature that this wallet takes part in, or that everybody took part in.
    Signing,
}

#[cfg(test)]
thread_local! {
    /// How many points this thread counted for signatures.
    pub(crate) static POINTS_TO_SIGN: Cell<u64> = const { Cell::new(0) };
}

/// What is left of one thing that a payment may take. Its copies share it.
#[derive(Debug, Clone)]
struct Allowance(Rc<Cell<Option<u64>>>);

impl Allowance {
    fn new(count: u64) -> Allowance {
        Allowance(Rc::new(Cell::new(Some(count))))
    }

    /// Whether `count` more are allowed. Once some are not, nothing is any more.
    fn allows(&self, count: u64) -> bool {
        let left = self.0.get().and_then(|left| left.checked_sub(count));
        self.0.set(left);
        left.is_some()
    }

    fn is_over(&self) -> bool {
        self.0.get().is_none()
    }
}

/// What is left of the work allowed for a payment. Its copies share it.
#[derive(Debug, Clone)]
pub(crate) struct WorkLeft {
    comparisons: Allowance,
    points_to_sign: Allowance,
    nonces: Allowance,
}

impl Default for WorkLeft {
    fn default() -> WorkLeft {
        WorkLeft {
            comparisons: Allowance::new(COMPARISONS_FOR_A_PAYMENT),
            points_to_sign: Allowance::new(POINTS_TO_SIGN_A_PAYMENT),
            nonces: Allowance::new(as_count(NONCES_FOR_A_PAYMENT)),
        }
    }
}

#[cfg(test)]
impl WorkLeft {
    /// The work of a payment that may ask for `count` nonces.
    pub(crate) fn with_nonces(count: u64) -> WorkLeft {
        WorkLeft {
            nonces: Allowance::new(count),
            ..WorkLeft::default()
        }
    }
}

fn as_count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

impl WorkLeft {
    /// Whether `count` more comparisons are allowed. Once some are not, nothing is any more.
    pub(crate) fn allows_comparisons(&self, count: usize) -> bool {
        self.comparisons.allows(as_count(count))
    }

    /// Whether `count` more points may be added, for `purpose`.
    pub(crate) fn allows_points(&self, count: usize, purpose: PointsFor) -> bool {
        match purpose {
            PointsFor::Looking => self.allows_each(count, COMPARISONS_OF_A_POINT),
            PointsFor::Signing => {
                #[cfg(test)]
                POINTS_TO_SIGN.with(|counted| counted.set(counted.get() + as_count(count)));
                self.points_to_sign.allows(as_count(count))
            }
        }
    }

    /// Whether `count` more keys may be looked for in the tables of the PSBT.
    pub(crate) fn allows_searches(&self, count: usize) -> bool {
        self.allows_each(count, COMPARISONS_OF_A_SEARCH)
    }

    fn allows_each(&self, count: usize, comparisons: u64) -> bool {
        self.comparisons
            .allows(as_count(count).saturating_mul(comparisons))
    }

    /// Whether one more nonce may be given.
    pub(crate) fn allows_a_nonce(&self) -> bool {
        self.nonces.allows(1)
    }

    /// Whether more was asked than what is allowed.
    pub(crate) fn is_over(&self) -> bool {
        let every = [&self.comparisons, &self.points_to_sign, &self.nonces];
        every.into_iter().any(Allowance::is_over)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_the_whole_of_the_work_is_allowed_and_shared() {
        let work = WorkLeft::default();
        let shared = work.clone();

        assert!(work.allows_comparisons(99_996_000));
        assert!(shared.allows_points(1, PointsFor::Looking));

        assert!(!work.is_over());
        assert!(!shared.allows_comparisons(1));
        assert!(work.is_over());
    }

    /// Once too much was asked, what is small is refused too: the payment is judged as a whole.
    #[test]
    fn breaking_nothing_is_allowed_once_too_much_was_asked() {
        let work = WorkLeft::default();

        assert!(!work.allows_points(usize::MAX, PointsFor::Looking));

        assert!(!work.allows_comparisons(0));
        assert!(work.is_over());
    }

    /// The largest payment of five signers out of nine, which nodes relay: each signer gives its nonces, and what they signed is joined.
    #[test]
    fn neutral_what_is_done_to_sign_is_counted_apart() {
        const COINS: usize = 763;
        const LEAVES: usize = 126;
        const POINTS_OF_A_LEAF: usize = 12;
        let work = WorkLeft::default();

        assert!(work.allows_points(COINS * LEAVES * POINTS_OF_A_LEAF, PointsFor::Signing));
        for _ in 0..COINS * 70 {
            assert!(work.allows_a_nonce());
        }

        assert!(work.allows_comparisons(100_000_000));
        assert!(!work.is_over());
    }

    #[test]
    fn derived_each_allowance_ends_by_itself() {
        let (signed, given) = (WorkLeft::default(), WorkLeft::default());

        assert!(!signed.allows_points(1_200_001, PointsFor::Signing));
        assert!((0..NONCES_FOR_A_PAYMENT).all(|_| given.allows_a_nonce()));
        assert!(!given.is_over());
        assert!(!given.allows_a_nonce());

        assert!(signed.is_over() && given.is_over());
    }
}
