//! The bounds of the mempool: its memory, the age of its transactions, and the fee rate asked once
//! it is full.

use bitcoin2050_primitives::Txid;

use super::events::RemovalReason;
use super::fee_rate::{FeeRate, VBYTES_PER_KILO_VBYTE};
use super::{Mempool, MempoolFault};
use crate::logging::LogCategory;

/// Twelve hours.
const ROLLING_FEE_HALF_LIFE_SECONDS: f64 = 12.0 * 60.0 * 60.0;
/// Seconds between two decays of the rolling minimum.
const ROLLING_FEE_UPDATE_INTERVAL_SECONDS: i64 = 10;
/// Weight units per virtual byte (BIP141).
const WEIGHT_UNITS_PER_VBYTE: i64 = 4;

/// The rolling minimum fee rate's state.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct RollingMinimumFee {
    rate_sats_per_kilo_vbyte: f64,
    last_update_seconds: i64,
    has_block_since_last_bump: bool,
}

/// What the size and age limits removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LimitRemovals {
    /// Removed for their age.
    pub expired: Vec<Txid>,
    /// Removed for the size limit.
    pub evicted: Vec<Txid>,
}

impl Mempool {
    /// The rolling minimum fee rate at `now_seconds`, decayed and stored.
    pub fn minimum_fee_rate(&mut self, now_seconds: i64) -> FeeRate {
        let (rate, state) = self.decayed_minimum(now_seconds);
        self.rolling_minimum = state;
        rate
    }

    /// The same rate, without storing the decay: for readers (`getmempoolinfo`).
    #[must_use]
    pub fn minimum_fee_rate_at(&self, now_seconds: i64) -> FeeRate {
        self.decayed_minimum(now_seconds).0
    }

    /// The computation: the rate it returns and the state it leaves.
    fn decayed_minimum(&self, now_seconds: i64) -> (FeeRate, RollingMinimumFee) {
        let mut state = self.rolling_minimum;
        let has_rate = state.rate_sats_per_kilo_vbyte != 0.0;
        if !state.has_block_since_last_bump || !has_rate {
            return (rounded_rate(state.rate_sats_per_kilo_vbyte), state);
        }
        let incremental = self.options.incremental_relay_fee_rate;
        let next_update = state
            .last_update_seconds
            .saturating_add(ROLLING_FEE_UPDATE_INTERVAL_SECONDS);
        if now_seconds > next_update {
            let elapsed_seconds = now_seconds.saturating_sub(state.last_update_seconds);
            let half_life = self.rolling_fee_half_life_seconds();
            #[expect(clippy::cast_precision_loss, reason = "a division between doubles")]
            let halvings = elapsed_seconds as f64 / half_life;
            state.rate_sats_per_kilo_vbyte /= 2.0_f64.powf(halvings);
            state.last_update_seconds = now_seconds;
            #[expect(clippy::cast_precision_loss, reason = "a comparison between doubles")]
            let floor = incremental.sats_per_kilo_vbyte() as f64 / 2.0;
            if state.rate_sats_per_kilo_vbyte < floor {
                state.rate_sats_per_kilo_vbyte = 0.0;
                return (FeeRate::per_kilo_vbyte(0), state);
            }
        }
        let rolling = rounded_rate(state.rate_sats_per_kilo_vbyte);
        (rolling.max(incremental), state)
    }

    /// The half-life: 12 hours, a quarter of it under a quarter of the size limit, half of it under
    /// half.
    fn rolling_fee_half_life_seconds(&self) -> f64 {
        let limit = self.options.max_size_bytes;
        let usage_bytes = self.usage_bytes();
        if usage_bytes < limit / 4 {
            return ROLLING_FEE_HALF_LIFE_SECONDS / 4.0;
        }
        if usage_bytes < limit / 2 {
            return ROLLING_FEE_HALF_LIFE_SECONDS / 2.0;
        }
        ROLLING_FEE_HALF_LIFE_SECONDS
    }

    /// The rolling minimum rises to `rate` if `rate` is above it.
    fn raise_rolling_minimum(&mut self, rate: FeeRate) {
        #[expect(clippy::cast_precision_loss, reason = "a comparison between doubles")]
        let rate_per_kilo = rate.sats_per_kilo_vbyte() as f64;
        if rate_per_kilo > self.rolling_minimum.rate_sats_per_kilo_vbyte {
            self.rolling_minimum.rate_sats_per_kilo_vbyte = rate_per_kilo;
            self.rolling_minimum.has_block_since_last_bump = false;
        }
    }

    /// A block came: the rolling minimum may decay from now on.
    pub(crate) fn note_block_for_rolling_minimum(&mut self, now_seconds: i64) {
        self.rolling_minimum.last_update_seconds = now_seconds;
        self.rolling_minimum.has_block_since_last_bump = true;
    }

    /// Expiry, then the size limit.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn limit_size(&mut self, now_seconds: i64) -> Result<LimitRemovals, MempoolFault> {
        let expiry_seconds = i64::try_from(self.options.expiry.as_secs()).unwrap_or(i64::MAX);
        let cutoff_seconds = now_seconds.saturating_sub(expiry_seconds);
        let expired = self.expire_before(cutoff_seconds)?;
        let evicted = self.trim_to_size(self.options.max_size_bytes)?;
        Ok(LimitRemovals { expired, evicted })
    }

    /// `Expire`: every transaction entered before `cutoff_seconds`, with its descendants.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn expire_before(&mut self, cutoff_seconds: i64) -> Result<Vec<Txid>, MempoolFault> {
        let mut too_old = Vec::new();
        for (place, txid) in &self.entries_by_time {
            if place.entry_time_seconds >= cutoff_seconds {
                break;
            }
            too_old.push(*txid);
        }
        let removed = self.with_descendants(&too_old);
        self.remove_entries(&removed, RemovalReason::Expiry)?;
        Ok(removed)
    }

    /// The worst chunk leaves while the memory counted is above `size_limit_bytes`.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn trim_to_size(&mut self, size_limit_bytes: u64) -> Result<Vec<Txid>, MempoolFault> {
        let mut evicted = Vec::new();
        let mut highest_rate = FeeRate::ZERO;
        while !self.entries.is_empty() && self.usage_bytes() > size_limit_bytes {
            let Some(worst) = self.worst_chunk() else {
                break;
            };
            let removed_rate = worst
                .fee_rate
                .plus_per_kilo(self.options.incremental_relay_fee_rate);
            self.raise_rolling_minimum(removed_rate);
            self.remove_entries(&worst.transactions, RemovalReason::SizeLimit)?;
            evicted.extend(worst.transactions);
            highest_rate = highest_rate.max(removed_rate);
        }
        if !evicted.is_empty() {
            crate::log_debug!(
                LogCategory::Mempool,
                "Removed {} txn, rolling minimum fee bumped to {highest_rate}",
                evicted.len()
            );
        }
        Ok(evicted)
    }

    /// The last chunk of the mining order, its rate in virtual bytes (the weight divided by four,
    /// rounded up).
    fn worst_chunk(&self) -> Option<WorstChunk> {
        let key = self.graph.chunks_in_mining_order().last()?;
        let cluster = self.graph.cluster(key.cluster())?;
        let chunk = cluster.chunks().get(key.chunk_index())?;
        let fee_and_weight = key.fee_and_weight();
        let size_vbytes = fee_and_weight
            .weight_units()
            .saturating_add(WEIGHT_UNITS_PER_VBYTE - 1)
            / WEIGHT_UNITS_PER_VBYTE;
        Some(WorstChunk {
            transactions: chunk.transactions.clone(),
            fee_rate: FeeRate::from_fee_and_size(fee_and_weight.fee_sats(), size_vbytes),
        })
    }
}

/// The chunk the size limit evicts next.
struct WorstChunk {
    transactions: Vec<Txid>,
    fee_rate: FeeRate,
}

/// A rate per 1,000 virtual bytes, rounded half away from zero.
fn rounded_rate(rate_sats_per_kilo_vbyte: f64) -> FeeRate {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the rate is a fee rate of the mempool, far inside i64"
    )]
    let rounded = rate_sats_per_kilo_vbyte.round() as i64;
    FeeRate::from_fee_and_size(rounded, VBYTES_PER_KILO_VBYTE)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, OutPoint, Txid};

    use super::RollingMinimumFee;
    use crate::mempool::Mempool;
    use crate::mempool::accept::{AcceptArguments, AcceptContext, AcceptFailure};
    use crate::mempool::fee_rate::FeeRate;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::reject::RejectClass;
    use crate::test_mempool::{
        FEE_SATS, NOW_SECONDS, TEST_COIN_VALUE_SATS, TestChain, accept, bytes_of,
        confirmed_outpoint, context_on, spending,
    };

    /// A raised rolling minimum, a block seen since, last decayed at the tests' clock.
    fn raised_minimum() -> RollingMinimumFee {
        RollingMinimumFee {
            rate_sats_per_kilo_vbyte: 5_000.0,
            last_update_seconds: NOW_SECONDS,
            has_block_since_last_bump: true,
        }
    }

    /// Two transactions of 126 virtual bytes together, which paid 2,500 satoshis, have left: the least rate that nodes then ask, from
    /// half a day to half a day. It waits for a block, falls faster when the mempool has room, and ends at zero.
    #[test]
    fn derived_the_least_rate_falls_as_on_other_nodes() {
        const HALF_LIFE_SECONDS: i64 = 12 * 60 * 60;
        let chain = TestChain::with_coins(1);
        let mut mempool = Mempool::new(MempoolOptions::default());
        let held = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        accept(&mut mempool, &chain, &held).unwrap();
        let usage_bytes = mempool.usage_bytes();
        let rate_of_the_last = FeeRate::from_fee_and_size(2_500, 126);
        let incremental = mempool.options.incremental_relay_fee_rate;
        let raised = rate_of_the_last.sats_per_kilo_vbyte() + incremental.sats_per_kilo_vbyte();
        assert_eq!(raised, 19_941);
        mempool.raise_rolling_minimum(FeeRate::per_kilo_vbyte(raised));

        let mut now_seconds = NOW_SECONDS + HALF_LIFE_SECONDS;
        let mut rate_with_room_for = |size_bytes: u64, seconds: i64, has_block: bool| {
            mempool.options.max_size_bytes = size_bytes;
            if has_block {
                mempool.note_block_for_rolling_minimum(now_seconds);
            }
            now_seconds += seconds;
            mempool.minimum_fee_rate(now_seconds).sats_per_kilo_vbyte()
        };
        let known = [
            (1, 0, false, raised),
            (1, HALF_LIFE_SECONDS, true, 9_971),
            (usage_bytes * 5 / 2, HALF_LIFE_SECONDS / 2, false, 4_985),
            (usage_bytes * 9 / 2, HALF_LIFE_SECONDS / 4, false, 2_493),
            (1, 5 * HALF_LIFE_SECONDS, false, 100),
            (1, HALF_LIFE_SECONDS, false, 0),
        ];
        for (size_bytes, seconds, has_block, rate) in known {
            assert_eq!(rate_with_room_for(size_bytes, seconds, has_block), rate);
        }
    }

    /// A transaction refused before the fee check (its input is missing) leaves the rolling minimum
    /// as it was.
    #[test]
    fn neutral_a_transaction_refused_before_the_fee_check_leaves_the_rolling_minimum_alone() {
        let chain = TestChain::with_coins(1);
        let mut mempool = Mempool::new(MempoolOptions::default());
        mempool.rolling_minimum = raised_minimum();
        let unknown = OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([0xee; 32])),
            output_index: 0,
        };
        let orphan = spending(&[unknown], &[TEST_COIN_VALUE_SATS]);
        let later = NOW_SECONDS + 100;
        let context = AcceptContext {
            now_seconds: later,
            ..context_on(&chain)
        };

        let refused = mempool.accept_transaction(
            orphan.clone(),
            bytes_of(&orphan),
            context,
            &AcceptArguments::single(later),
        );

        let Err(AcceptFailure::Rejected(rejection)) = refused else {
            panic!("an orphan is refused: {refused:?}");
        };
        assert_eq!(rejection.reason.class(), RejectClass::MissingInputs);
        assert_eq!(mempool.rolling_minimum, raised_minimum());
    }

    /// The other side: a transaction that reaches the fee check stores the decay.
    #[test]
    fn inverse_a_transaction_reaching_the_fee_check_stores_the_decay() {
        let chain = TestChain::with_coins(1);
        let mut mempool = Mempool::new(MempoolOptions::default());
        mempool.rolling_minimum = raised_minimum();
        let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let later = NOW_SECONDS + 100;
        let context = AcceptContext {
            now_seconds: later,
            ..context_on(&chain)
        };

        mempool
            .accept_transaction(
                transaction.clone(),
                bytes_of(&transaction),
                context,
                &AcceptArguments::single(later),
            )
            .unwrap();

        assert_eq!(mempool.rolling_minimum.last_update_seconds, later);
    }
}
