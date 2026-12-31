//! The template on the tip made beside the follower, on the thread of who asks for it: the follower stays free for the
//! block that may come at that very moment.
//!
//! The mempool is lent for as long as the transactions are chosen, and no longer. The rest is read from memory: the headers
//! that the published chain shares, the coins and the scripts that the mempool knows, one at a time.

use std::sync::PoisonError;
use std::sync::atomic::{AtomicU64, Ordering};

use bitcoin2050_block_template::versionbits::gbt_status;
use bitcoin2050_block_template::{
    ChunkSource, MiningChunk, MissingEntry, TemplateBuilder, TemplateChain,
};
use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds};
use bitcoin2050_primitives::OutPoint;
use bitcoin2050_utxo_store::Coin;

use super::assembler::template_request;
use super::chain_after_block::{ChainAfterBlock, CoinsInMemory};
use super::newest_transactions::LateComers;
use super::{CachedTemplate, MiningService, TEMPLATE_REUSE_SECONDS, TemplateCounts};
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::mempool::Mempool;
use crate::services::chain_view::PublishedChain;
use crate::tip_timeline::{lent_suffix, template_line};

/// What came of a template made beside the follower.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum MadeBeside {
    /// A template on the tip is kept, to be served.
    Kept,
    /// None is: a block came meanwhile, the memory was not enough, or a rule was broken. The follower makes it, or says why
    /// none can be made.
    LeftToTheFollower,
}

/// The mempool, whose chunks end at once when the tip moves: the block that comes does not wait for them.
struct UntilTheTipMoves<'mempool> {
    mempool: &'mempool Mempool,
    tip_moves: &'mempool AtomicU64,
    /// How many times it had moved when the mempool was lent.
    moves_seen: u64,
}

impl ChunkSource for UntilTheTipMoves<'_> {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<MiningChunk, MissingEntry>> {
        let chunks = ChunkSource::chunks_in_mining_order(self.mempool);
        chunks.take_while(|_chunk| self.tip_moves.load(Ordering::Acquire) == self.moves_seen)
    }
}

/// The coins as the choice of the transactions sees them: it needs none. One asked of the shared mempool while this thread
/// holds it would wait behind the follower, which waits for this thread: for ever.
struct NoCoins;

impl CoinsInMemory for NoCoins {
    fn coin_in_memory(&self, _outpoint: &OutPoint) -> Option<Coin> {
        None
    }
}

impl MiningService {
    /// Makes the template on the tip of `chain` at `now` and keeps it, unless the one kept is still fresh. `are_absent` tells
    /// whether no coin of the state stands at some outpoints, which the old rule of BIP30 asks on some chains.
    ///
    /// Never kept: a template on another block than the last one told.
    pub fn make_template_beside(
        &self,
        chain: &PublishedChain,
        now: UnixTimeSeconds,
        are_absent: impl FnOnce(&[OutPoint]) -> bool,
    ) -> MadeBeside {
        // Whoever asks meanwhile takes the one being made.
        let _made_alone = self.making.lock().unwrap_or_else(PoisonError::into_inner);
        let is_fresh = chain
            .tip()
            .is_some_and(|tip| self.is_template_fresh(&tip.block_hash, now));
        if is_fresh || self.make_on_the_tip(chain, now, are_absent).is_some() {
            return MadeBeside::Kept;
        }
        MadeBeside::LeftToTheFollower
    }

    /// [`MiningService::make_template_beside`]; `None` when it is left to the follower.
    fn make_on_the_tip(
        &self,
        chain: &PublishedChain,
        now: UnixTimeSeconds,
        are_absent: impl FnOnce(&[OutPoint]) -> bool,
    ) -> Option<()> {
        let started = Instant::now();
        let shared = self.mempool.as_ref()?;
        // While the gate is held, no block is told: the headers, the mempool and the count of moves are of the same tip.
        let mut lent = shared.lend();
        let moves_seen = self.tip_moves.load(Ordering::Acquire);
        let headers = chain.active_headers();
        let transactions_updated = lent.transactions_updated();
        lent.let_the_tip_move();

        let known_scripts = lent.shared_script_cache();
        let without_coins = ChainAfterBlock::as_it_stands(self.parameters, &headers, &NoCoins)?;
        let chooser = TemplateBuilder::new(&without_coins, &self.verifier, &known_scripts);
        let until_the_tip_moves = UntilTheTipMoves {
            mempool: &lent,
            tip_moves: &self.tip_moves,
            moves_seen,
        };
        let source = self.without_the_youngest(&until_the_tip_moves, Some(&*lent));
        let chosen = chooser.choose(&source, &template_request(now, self.assembler));
        let transactions_updated = source.updates_taken_in(transactions_updated);
        let late_comers = LateComers::held_in(&lent, now);
        drop(lent);
        let given_back = Instant::now();
        if self.tip_moves.load(Ordering::Acquire) != moves_seen {
            return None;
        }

        let on_the_tip = ChainAfterBlock::as_it_stands(self.parameters, &headers, shared)?;
        let builder = TemplateBuilder::new(&on_the_tip, &self.verifier, &known_scripts);
        let built = builder.build_from(chosen.ok()?, now).ok()?;
        let status = gbt_status(&on_the_tip, BlockHeight::new(on_the_tip.tip().height)).ok()?;
        let tip = on_the_tip.tip();
        let must_be_absent = on_the_tip.into_must_be_absent();
        if !must_be_absent.is_empty() && !are_absent(&must_be_absent) {
            return None;
        }
        let sent_whole = late_comers.places_in(&built.template);
        let counts = TemplateCounts::from_template(&built.template);
        let work = self.work_of(built.template, built.coinbase_branch, sent_whole);
        let made = CachedTemplate {
            work: work.into(),
            gbt_status: status,
            transactions_updated,
            made_at_seconds: now.seconds(),
            served_despite_payments_until_seconds: Some(
                now.seconds().saturating_add(TEMPLATE_REUSE_SECONDS),
            ),
        };
        let tip_moved_at = self.keep_unless_the_tip_moved(made, counts, moves_seen)?;
        let since_the_tip = tip_moved_at.elapsed();
        let line = template_line(
            &tip.block_hash,
            tip.height,
            since_the_tip,
            started.elapsed(),
        );
        let lent_for = given_back.duration_since(started);
        crate::log_debug!(LogCategory::Bench, "{line}{}", lent_suffix(lent_for));
        Some(())
    }

    /// Keeps `made`, of a tip that had moved `moves_seen` times, and gives when it moved; `None`, and nothing kept, when it
    /// moved since. The tip moves under the same lock: what is kept is of the last block told.
    fn keep_unless_the_tip_moved(
        &self,
        made: CachedTemplate,
        counts: TemplateCounts,
        moves_seen: u64,
    ) -> Option<Instant> {
        let mut state = self.lock();
        if self.tip_moves.load(Ordering::Acquire) != moves_seen {
            return None;
        }
        state.last_counts = Some(counts);
        let replaced = state.cached.replace(made);
        let tip_moved_at = state.tip_moved_at;
        drop(state);
        // Thousands of references: given back once nobody waits for the lock.
        drop(replaced);
        Some(tip_moved_at)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_block_template::ChunkSource;

    use super::*;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{TEST_COIN_VALUE_SATS, confirmed_outpoint, spending};

    /// The block that comes waits for the mempool: it is given back at the next chunk, and not at the last.
    #[test]
    fn derived_the_chunks_end_as_soon_as_the_tip_moves() {
        const PAYMENT_COUNT: u8 = 20;
        const READ_BEFORE: usize = 3;
        let mut mempool = Mempool::new(MempoolOptions::default());
        for index in 0..PAYMENT_COUNT {
            let payment = spending(&[confirmed_outpoint(index)], &[TEST_COIN_VALUE_SATS / 2]);
            mempool.hold_for_tests(&payment);
        }
        let tip_moves = AtomicU64::new(7);
        let source = UntilTheTipMoves {
            mempool: &mempool,
            tip_moves: &tip_moves,
            moves_seen: 7,
        };
        assert_eq!(
            source.chunks_in_mining_order().count(),
            usize::from(PAYMENT_COUNT)
        );

        let mut chunks = source.chunks_in_mining_order();
        assert_eq!(chunks.by_ref().take(READ_BEFORE).count(), READ_BEFORE);
        tip_moves.fetch_add(1, Ordering::AcqRel);

        assert_eq!(chunks.count(), 0);
    }
}
