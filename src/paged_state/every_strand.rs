//! The coins of a write, gone through strand by strand on every core: the thread that validates waits
//! for it, with millions of coins to look at.

use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::thread::available_parallelism;

use bitcoin2050_utxo_store::{OutPoint, make_in_order};
use bitcoin2050_validation::prepared_set::{
    CoinStrand, KeyedOutPoint, OutPointSet, OutPointStrand, PreparedSet, STRANDS,
    script_heap_bytes_of,
};

use crate::coins_cache::CoinsHeld;

/// Does `work` on each of `parts`, on every core; what it gives, in the order of the parts.
fn on_every_core<Part: Send, Done: Send>(
    parts: Vec<Part>,
    work: &(dyn Fn(Part) -> Done + Sync),
) -> Vec<Done> {
    let thread_count = available_parallelism().unwrap_or(NonZeroUsize::MIN);
    let mut every_part = parts.into_iter();
    let mut every_done = Vec::with_capacity(every_part.len());
    let Ok(_all_taken) = make_in_order(
        thread_count,
        &mut || every_part.next(),
        &|part| Ok::<Done, Infallible>(work(part)),
        &mut |done| {
            every_done.push(done);
            ControlFlow::Continue(())
        },
    );
    every_done
}

/// What `memory` and `kept` hold at each creation height.
pub(super) fn coins_held_by_height(
    memory: &PreparedSet,
    kept: &PreparedSet,
) -> BTreeMap<u32, CoinsHeld> {
    let by_strand = on_every_core((0..STRANDS).collect(), &|position| {
        let mut held_by_height: BTreeMap<u32, CoinsHeld> = BTreeMap::new();
        let coins = memory.coins_of_strand(position);
        for coin in coins.chain(kept.coins_of_strand(position)) {
            let at_height = held_by_height.entry(coin.height).or_default();
            add_to(at_height, 1, script_heap_bytes_of(coin));
        }
        held_by_height
    });
    let mut held_by_height: BTreeMap<u32, CoinsHeld> = BTreeMap::new();
    for (height, held) in by_strand.into_iter().flatten() {
        let at_height = held_by_height.entry(height).or_default();
        add_to(at_height, held.coin_count, held.script_heap_bytes);
    }
    held_by_height
}

fn add_to(held: &mut CoinsHeld, coin_count: usize, script_heap_bytes: u64) {
    held.coin_count = held.coin_count.saturating_add(coin_count);
    held.script_heap_bytes = held.script_heap_bytes.saturating_add(script_heap_bytes);
}

/// Splits both sets among the threads when one is large enough for it: beside it, the small one costs
/// little in as many tables. Whether they are split.
pub(super) fn split_together(first: &mut PreparedSet, second: &mut PreparedSet) -> bool {
    let is_one_large = first.is_split() || second.is_split();
    if is_one_large {
        first.split_now();
        second.split_now();
    }
    is_one_large
}

/// Takes out of `created` the coins that the engine has, those of `from_engine` still unspent, and out
/// of `from_engine` their outpoints; the coins go to `kept`. A coin of `replaced` stays in both: the
/// new one is written, and the old one deleted.
pub(super) fn part_clean_coins(
    created: &mut PreparedSet,
    from_engine: &mut OutPointSet,
    replaced: &HashSet<OutPoint>,
    kept: &mut PreparedSet,
) {
    if !split_together(created, kept) {
        from_engine.retain(|key| {
            if replaced.contains(key.outpoint()) {
                return true;
            }
            let Some(unspent) = created.take_at(key) else {
                return true;
            };
            kept.put_at(*key, unspent);
            false
        });
        return;
    }
    let every_created = created.take_strands().unwrap_or_default();
    let every_kept = kept.take_strands().unwrap_or_default();
    let layers = every_created.into_iter().zip(every_kept);
    let mut strands = Vec::with_capacity(STRANDS);
    for ((of_created, of_kept), of_engine) in layers.zip(from_engine.take_strands()) {
        strands.push(StrandOfWrite {
            created: of_created,
            from_engine: of_engine,
            kept: of_kept,
        });
    }
    let strands = on_every_core(strands, &|strand| strand.with_clean_coins_apart(replaced));
    let mut parted_created = Vec::with_capacity(STRANDS);
    let mut parted_from_engine = Vec::with_capacity(STRANDS);
    let mut parted_kept = Vec::with_capacity(STRANDS);
    for strand in strands {
        parted_created.push(strand.created);
        parted_from_engine.push(strand.from_engine);
        parted_kept.push(strand.kept);
    }
    created.put_strands(parted_created);
    from_engine.put_strands(parted_from_engine);
    kept.put_strands(parted_kept);
}

/// One strand of a change about to be written.
struct StrandOfWrite {
    created: CoinStrand,
    from_engine: OutPointStrand,
    kept: CoinStrand,
}

impl StrandOfWrite {
    fn with_clean_coins_apart(self, replaced: &HashSet<OutPoint>) -> StrandOfWrite {
        let StrandOfWrite {
            mut created,
            mut from_engine,
            mut kept,
        } = self;
        from_engine.retain(|key: &KeyedOutPoint| {
            if replaced.contains(key.outpoint()) {
                return true;
            }
            let Some(unspent) = created.take(key) else {
                return true;
            };
            kept.put(*key, unspent);
            false
        });
        StrandOfWrite {
            created,
            from_engine,
            kept,
        }
    }
}

/// Keeps in `kept` the coins created at `first_height` or after.
pub(super) fn keep_from_height(kept: &mut PreparedSet, first_height: u32) {
    let Some(strands) = kept.take_strands() else {
        kept.keep_only(|coin| coin.height >= first_height);
        return;
    };
    let strands = on_every_core(strands, &|mut strand| {
        strand.keep_only(|coin| coin.height >= first_height);
        strand
    });
    kept.put_strands(strands);
}

/// Moves to `kept` the coins of `written`, now on the disk, created at `first_height` or after, but
/// those of `brought`, that the blocks since took from the engine.
pub(super) fn keep_written_coins(
    mut written: PreparedSet,
    brought: &OutPointSet,
    first_height: u32,
    kept: &mut PreparedSet,
) {
    if !split_together(&mut written, kept) {
        for key in brought.iter() {
            written.take_at(key);
        }
        written.move_matching_into(kept, |coin| coin.height >= first_height);
        return;
    }
    let every_written = written.take_strands().unwrap_or_default();
    let every_kept = kept.take_strands().unwrap_or_default();
    let strands = every_written.into_iter().zip(every_kept).enumerate();
    let joined = on_every_core(strands.collect(), &|(position, (of_written, of_kept))| {
        let mut to_keep: CoinStrand = of_written;
        for key in brought.of_strand(position) {
            to_keep.take(key);
        }
        let mut now_kept: CoinStrand = of_kept;
        to_keep.move_matching_into(&mut now_kept, |coin| coin.height >= first_height);
        now_kept
    });
    kept.put_strands(joined);
}

#[cfg(test)]
mod tests;
