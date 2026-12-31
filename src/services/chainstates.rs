//! The node's chainstates as the interfaces read them (`getchainstates`, `getblockchaininfo`'s
//! `backgroundvalidation`).

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use bitcoin2050_validation::chain::ChainTip;

use crate::chainstate_share::{
    ChainstateRole, ChainstateShare, ChainstatesPhase, cache_share_percent,
};
use crate::coins_cache::CacheSizes;
use crate::services::chain_view::PublishedChain;

/// Where the validation of the history under the snapshot stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryValidation {
    /// The background chainstate has not reached the snapshot's base block yet.
    Pending,
    /// Its set at the base block hashes to the anchor: the snapshot is validated.
    Validated,
    /// Its set does not: the snapshot is invalid, with the message.
    Invalid {
        /// The message, as logged.
        message: String,
    },
    /// The background session stopped on a failure before the base block; the snapshot stays
    /// unvalidated until the next start.
    Stopped {
        /// Why.
        reason: String,
    },
}

/// The snapshot the active chainstate stands on, and the background chainstate that validates its
/// history.
#[derive(Debug, Clone)]
pub struct SnapshotChainstates {
    /// The snapshot's base block.
    pub base: ChainTip,
    /// The chain's transactions up to the base block included, pinned with the snapshot, when
    /// known.
    pub base_chain_transaction_count: Option<u64>,
    /// The background chainstate's chain, published by its session as it validates.
    pub background_chain: PublishedChain,
    /// The height the background chainstate resumed from (0 from the genesis block), shown until
    /// its session publishes its chain.
    pub resumed_height: u32,
    /// The active chainstate's handle on what the two share: the phase gives the split.
    pub share: ChainstateShare,
}

#[derive(Debug)]
struct Shared {
    /// The split of `-dbcache` (`kernel::CacheSizes`).
    cache_sizes: CacheSizes,
    snapshot: Option<SnapshotChainstates>,
    validation: Mutex<HistoryValidation>,
    /// The transactions of the history up to the block that it resumed from.
    resumed_transaction_count: OnceLock<u64>,
}

/// What the interfaces read of the chainstates.
#[derive(Debug, Clone)]
pub struct ChainstatesPublication {
    shared: Arc<Shared>,
}

impl ChainstatesPublication {
    /// One chainstate, validated, with the split of `-dbcache`.
    #[must_use]
    pub fn single(cache_sizes: CacheSizes) -> ChainstatesPublication {
        ChainstatesPublication {
            shared: Arc::new(Shared {
                cache_sizes,
                snapshot: None,
                validation: Mutex::new(HistoryValidation::Validated),
                resumed_transaction_count: OnceLock::new(),
            }),
        }
    }

    /// Two chainstates: the active one on `snapshot`, not validated yet.
    #[must_use]
    pub fn with_snapshot(
        cache_sizes: CacheSizes,
        snapshot: SnapshotChainstates,
    ) -> ChainstatesPublication {
        ChainstatesPublication {
            shared: Arc::new(Shared {
                cache_sizes,
                snapshot: Some(snapshot),
                validation: Mutex::new(HistoryValidation::Pending),
                resumed_transaction_count: OnceLock::new(),
            }),
        }
    }

    /// Tells once how many transactions the history has up to the block that it resumed from: how far it is, before its session publishes its chain.
    pub fn tell_resumed_transactions(&self, transaction_count: u64) {
        self.shared
            .resumed_transaction_count
            .get_or_init(|| transaction_count);
    }

    /// See [`ChainstatesPublication::tell_resumed_transactions`]; `None` when nobody told.
    #[must_use]
    pub fn resumed_transaction_count(&self) -> Option<u64> {
        self.shared.resumed_transaction_count.get().copied()
    }

    /// The snapshot and the background chainstate, while there is one to show
    #[must_use]
    pub fn historical(&self) -> Option<&SnapshotChainstates> {
        let snapshot = self.shared.snapshot.as_ref()?;
        match self.validation() {
            HistoryValidation::Pending | HistoryValidation::Stopped { .. } => Some(snapshot),
            HistoryValidation::Validated | HistoryValidation::Invalid { .. } => None,
        }
    }

    /// The snapshot the active chainstate stands on, validated or not.
    #[must_use]
    pub fn snapshot(&self) -> Option<&SnapshotChainstates> {
        self.shared.snapshot.as_ref()
    }

    /// Whether the active chainstate's blocks were all validated: no snapshot, or a snapshot
    /// validated by the background chainstate.
    #[must_use]
    pub fn is_active_validated(&self) -> bool {
        self.shared.snapshot.is_none() || self.validation() == HistoryValidation::Validated
    }

    /// Where the validation of the history stands.
    #[must_use]
    pub fn validation(&self) -> HistoryValidation {
        self.shared
            .validation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Sets where the validation of the history stands.
    pub fn set_validation(&self, validation: HistoryValidation) {
        let mut current = self
            .shared
            .validation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *current = validation;
    }

    /// The caches of `role`: the split of `-dbcache`. The node bounds its coins cache and its
    /// engine together under the second.
    #[must_use]
    pub fn cache_bytes_of(&self, role: ChainstateRole) -> (u64, u64) {
        let phase = match self.historical() {
            Some(snapshot) => snapshot.share.phase(),
            None => ChainstatesPhase::SingleChainstate,
        };
        let share_percent = cache_share_percent(role, phase);
        let sizes = self.shared.cache_sizes;
        (
            share_of(sizes.coins_db_bytes, share_percent),
            share_of(sizes.coins_bytes, share_percent),
        )
    }
}

/// `bytes` times the share: a double product converted to `size_t`.
fn share_of(bytes: u64, share_percent: u64) -> u64 {
    #[expect(clippy::cast_precision_loss, reason = "a share of the cache's size")]
    let bytes_as_double = bytes as f64;
    #[expect(
        clippy::cast_precision_loss,
        reason = "a percentage of at most 100 is exact as a double"
    )]
    let fraction = share_percent as f64 / 100.0;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the product is not negative, and is truncated"
    )]
    let share_bytes = (bytes_as_double * fraction) as u64;
    share_bytes
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::ChainTip;

    use super::{ChainstatesPublication, HistoryValidation, SnapshotChainstates, share_of};
    use crate::chain::ChainName;
    use crate::chainstate_share::{ChainstateRole, ChainstateShare, ChainstatesPhase};
    use crate::coins_cache::{CoinsCacheBudget, DbCache, MEBIBYTE_BYTES};
    use crate::services::chain_view::PublishedChain;

    fn two_chainstates(phase: ChainstatesPhase) -> ChainstatesPublication {
        let sizes = DbCache::from_mebibytes(1024).sizes();
        let (active, _background) =
            ChainstateShare::pair(CoinsCacheBudget::of_bytes(sizes.coins_bytes), phase);
        ChainstatesPublication::with_snapshot(
            sizes,
            SnapshotChainstates {
                base: ChainTip {
                    height: 299,
                    block_hash: BlockHash::from_hash(Hash256::from_bytes([3; 32])),
                },
                base_chain_transaction_count: Some(334),
                background_chain: PublishedChain::new(ChainName::Regtest, None),
                resumed_height: 0,
                share: active,
            },
        )
    }

    /// While the active chainstate catches up, the node shows it 95 % of each cache and the
    /// historical one 5 %.
    #[test]
    fn passing_two_chainstates_show_the_split_of_dbcache() {
        let publication = two_chainstates(ChainstatesPhase::ActiveInInitialDownload);
        let coins_db_bytes = 8 * MEBIBYTE_BYTES;
        let coins_bytes = 1014 * MEBIBYTE_BYTES;

        assert_eq!(
            publication.cache_bytes_of(ChainstateRole::Active),
            (share_of(coins_db_bytes, 95), share_of(coins_bytes, 95))
        );
        assert_eq!(
            publication.cache_bytes_of(ChainstateRole::Background),
            (share_of(coins_db_bytes, 5), share_of(coins_bytes, 5))
        );
        assert!(publication.historical().is_some());
        assert!(!publication.is_active_validated());
    }

    /// An invalid snapshot shows no historical chainstate, and the active one is not validated.
    #[test]
    fn breaking_an_invalid_snapshot_is_neither_validated_nor_historical() {
        let publication = two_chainstates(ChainstatesPhase::ActiveOutOfInitialDownload);

        publication.set_validation(HistoryValidation::Invalid {
            message: "failed to validate".to_owned(),
        });

        assert!(publication.historical().is_none());
        assert!(!publication.is_active_validated());
    }

    /// A node without a snapshot shows one validated chainstate with the whole split.
    #[test]
    fn neutral_a_single_chainstate_shows_the_whole_split() {
        let sizes = DbCache::from_mebibytes(450).sizes();
        let publication = ChainstatesPublication::single(sizes);

        assert!(publication.historical().is_none());
        assert!(publication.is_active_validated());
        assert_eq!(
            publication.cache_bytes_of(ChainstateRole::Active),
            (sizes.coins_db_bytes, sizes.coins_bytes)
        );
    }

    /// Once validated, the historical chainstate is no longer shown, and the active one takes every
    /// byte back.
    #[test]
    fn inverse_a_validated_snapshot_gives_every_byte_back_to_the_active_chainstate() {
        let publication = two_chainstates(ChainstatesPhase::ActiveOutOfInitialDownload);

        publication.set_validation(HistoryValidation::Validated);

        assert!(publication.historical().is_none());
        assert!(publication.is_active_validated());
        assert_eq!(
            publication.cache_bytes_of(ChainstateRole::Active),
            (8 * MEBIBYTE_BYTES, 1014 * MEBIBYTE_BYTES)
        );
    }

    /// The double product truncates: 5 % of 1,014 MiB is 53,162,803 bytes, not rounded up.
    #[test]
    fn derived_the_split_truncates_its_product() {
        assert_eq!(share_of(1014 * MEBIBYTE_BYTES, 5), 53_162_803);
        assert_eq!(share_of(1014 * MEBIBYTE_BYTES, 95), 1_010_093_260);
        assert_eq!(share_of(8 * MEBIBYTE_BYTES, 100), 8 * MEBIBYTE_BYTES);
    }
}
