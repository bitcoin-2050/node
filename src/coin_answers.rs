//! What is asked of the coins, answered from a set and the block that it stands after: by the
//! follower at its tip, and by the first download between two batches of blocks.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

use bitcoin2050_primitives::OutPoint;
use bitcoin2050_utxo_store::{OutPoint as SetOutPoint, UtxoStore};
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::prepared_set::PreparedSet;

use crate::clock::Instant;
use crate::paged_state::tip_of;
use crate::rpc::coin_stats::CoinSetWalk;
use crate::services::requests::{
    AtTip, CoinLookup, CoinRecord, CoinSearch, CoinSetHashType, CoinSetSnapshot, CoinSetSource,
    CoinSetStatistics, CoinSetUnavailable, CoinsLane, FoundCoins, LocalRequest, LocalRequests,
    answer_caller,
};
use crate::state::UtxoState;

/// How long the first download waits for blocks before it looks again for a question.
pub(crate) const TIME_BETWEEN_LOOKS: Duration = Duration::from_millis(20);

/// The questions about the coins that the first download answers.
pub(crate) struct CoinQuestions {
    lane: CoinsLane,
    /// The block that the set stands after before the first batch.
    base: ChainTip,
}

impl CoinQuestions {
    /// Those of `lane`, the set standing after `base`.
    pub(crate) fn new(lane: CoinsLane, base: ChainTip) -> CoinQuestions {
        CoinQuestions { lane, base }
    }

    pub(crate) fn base(&self) -> ChainTip {
        self.base
    }

    pub(crate) fn next_waiting(&self) -> Option<LocalRequest> {
        self.lane.next_waiting()
    }

    /// No other question comes; those that wait are still to be taken.
    pub(crate) fn close(&self) {
        self.lane.close();
    }
}

/// Coins that nothing changes meanwhile.
trait StillCoins: Send {
    /// Answers every question of `lane`, until it is closed.
    fn answer_every(&self, lane: &CoinsLane);
}

/// The coins of `set`, which stands after `tip`.
struct CoinsAfter<Set> {
    set: Set,
    tip: ChainTip,
}

impl<Set: UtxoState> StillCoins for CoinsAfter<&mut Set> {
    fn answer_every(&self, lane: &CoinsLane) {
        answer_every_question(&*self.set, self.tip, lane);
    }
}

impl StillCoins for CoinsAfter<PreparedSet> {
    fn answer_every(&self, lane: &CoinsLane) {
        answer_every_question(&self.set, self.tip, lane);
    }
}

fn answer_every_question<Set: UtxoState>(set: &Set, tip: ChainTip, lane: &CoinsLane) {
    while let Some(question) = lane.wait_for_one() {
        if let Some(about_the_set) = answer_about_coins(set, tip, question) {
            about_the_set.answer(set, tip);
        }
    }
}

/// What is asked of the coins while something else is done, and the coins that answer.
pub(crate) struct AnswersMeanwhile<'set> {
    requests: LocalRequests,
    coins: Box<dyn StillCoins + 'set>,
}

impl<'set> AnswersMeanwhile<'set> {
    /// From `set`, which stands after `tip`.
    pub(crate) fn from_set<Set: UtxoState>(
        requests: LocalRequests,
        set: &'set mut Set,
        tip: ChainTip,
    ) -> AnswersMeanwhile<'set> {
        let coins = Box::new(CoinsAfter { set, tip });
        AnswersMeanwhile { requests, coins }
    }

    /// For a node that has no coin after `tip`.
    pub(crate) fn without_a_coin(
        requests: LocalRequests,
        tip: ChainTip,
    ) -> AnswersMeanwhile<'static> {
        let set = PreparedSet::with_capacity(0);
        let coins = Box::new(CoinsAfter { set, tip });
        AnswersMeanwhile { requests, coins }
    }
}

/// Closes the lane of the coins when it goes, whatever ends the work beside it.
struct LaneOpenMeanwhile<'requests>(&'requests LocalRequests);

impl Drop for LaneOpenMeanwhile<'_> {
    fn drop(&mut self) {
        self.0.close_coins_lane();
    }
}

/// Runs `work` while a thread of its own gives `answers`.
pub(crate) fn answering_meanwhile<Output>(
    answers: Option<AnswersMeanwhile<'_>>,
    work: impl FnOnce() -> Output,
) -> Output {
    let Some(AnswersMeanwhile { requests, coins }) = answers else {
        return work();
    };
    let Some(lane) = requests.open_coins_lane() else {
        return work();
    };
    thread::scope(|scope| {
        let _open = LaneOpenMeanwhile(&requests);
        let started = thread::Builder::new()
            .name("b2050-coins".to_owned())
            .spawn_scoped(scope, move || coins.answer_every(&lane));
        if let Err(error) = started {
            // The questions are then refused, as before the node had a chain.
            crate::log_warning!("nobody answers about the coins while the headers come: {error}");
        }
        work()
    })
}

/// A question about the whole set, which is read from the disk when it is there: the state is
/// written first.
pub(crate) enum WholeSetQuestion {
    /// `gettxoutsetinfo`.
    Statistics {
        hash_type: CoinSetHashType,
        reply: Sender<Result<CoinSetSource, CoinSetUnavailable>>,
    },
    /// `scantxoutset`.
    OfScripts {
        scripts: Arc<HashSet<Vec<u8>>>,
        reply: Sender<Result<CoinSearch, CoinSetUnavailable>>,
    },
}

impl WholeSetQuestion {
    /// Answers from `set`, which stands after `tip` and is written when it is one of the disk.
    pub(crate) fn answer<Set: UtxoState>(self, set: &Set, tip: ChainTip) {
        match self {
            WholeSetQuestion::Statistics { hash_type, reply } => {
                let source = if set.walks_from_snapshots() {
                    snapshot_of(set).map(CoinSetSource::Snapshot)
                } else {
                    statistics_of(set, tip, hash_type).map(CoinSetSource::Statistics)
                };
                answer_caller(&reply, source);
            }
            WholeSetQuestion::OfScripts { scripts, reply } => {
                let search = if set.walks_from_snapshots() {
                    snapshot_of(set).map(CoinSearch::Snapshot)
                } else {
                    coins_of_scripts(set, tip, &scripts).map(CoinSearch::Found)
                };
                answer_caller(&reply, search);
            }
        }
    }

    /// Says why the set cannot be read.
    pub(crate) fn refuse(self, reason: &str) {
        let unavailable = unavailable(reason);
        match self {
            WholeSetQuestion::Statistics { reply, .. } => answer_caller(&reply, Err(unavailable)),
            WholeSetQuestion::OfScripts { reply, .. } => answer_caller(&reply, Err(unavailable)),
        }
    }
}

/// Answers `question` from `set`, which stands after `tip`; one about the whole set is given back.
/// Any other request is none of the coins', and is never sent there.
pub(crate) fn answer_about_coins<Set: UtxoStore>(
    set: &Set,
    tip: ChainTip,
    question: LocalRequest,
) -> Option<WholeSetQuestion> {
    match question {
        LocalRequest::Coin { outpoint, reply } => {
            answer_caller(&reply, Some(at_block(tip, coin_at(set, &outpoint))));
            None
        }
        LocalRequest::CoinLookup(CoinLookup::Several { outpoints, reply }) => {
            answer_caller(&reply, coins_at(set, &outpoints));
            None
        }
        LocalRequest::CoinLookup(CoinLookup::SeveralAtTip { outpoints, reply }) => {
            answer_caller(&reply, Some(at_block(tip, coins_at(set, &outpoints))));
            None
        }
        LocalRequest::CoinLookup(CoinLookup::OfScripts { scripts, reply }) => {
            Some(WholeSetQuestion::OfScripts { scripts, reply })
        }
        LocalRequest::CoinSetStatistics { hash_type, reply } => {
            Some(WholeSetQuestion::Statistics { hash_type, reply })
        }
        _of_the_node => None,
    }
}

/// Why the whole set cannot be read when there is none.
pub(crate) const NO_COINS_YET: &str = "the chain state is not ready";

/// Answers `question` when there is no set to look into.
pub(crate) fn refuse_without_coins(question: LocalRequest) {
    match question {
        LocalRequest::Coin { reply, .. } => answer_caller(&reply, None),
        LocalRequest::CoinLookup(CoinLookup::SeveralAtTip { reply, .. }) => {
            answer_caller(&reply, None);
        }
        LocalRequest::CoinLookup(CoinLookup::Several { outpoints, reply }) => {
            answer_caller(&reply, outpoints.iter().map(|_unknown| None).collect());
        }
        LocalRequest::CoinLookup(CoinLookup::OfScripts { reply, .. }) => {
            answer_caller(&reply, Err(unavailable(NO_COINS_YET)));
        }
        LocalRequest::CoinSetStatistics { reply, .. } => {
            answer_caller(&reply, Err(unavailable(NO_COINS_YET)));
        }
        _of_the_node => {}
    }
}

/// `found`, with the block that the set stands after.
fn at_block<Found>(tip: ChainTip, found: Found) -> AtTip<Found> {
    AtTip {
        height: tip.height,
        block_hash: tip.block_hash,
        found,
    }
}

/// The coin of `set` at `outpoint`, if nobody spent it.
pub(crate) fn coin_at<Set: UtxoStore>(set: &Set, outpoint: &OutPoint) -> Option<CoinRecord> {
    let set_outpoint = SetOutPoint {
        txid: *outpoint.txid.as_hash().as_bytes(),
        output_index: outpoint.output_index,
    };
    let coin = set.coin(&set_outpoint).ok()??;
    Some(CoinRecord {
        amount_sats: coin.amount_sats,
        script_pubkey: coin.script_pubkey.into(),
        height: coin.height,
        is_coinbase: coin.is_coinbase,
    })
}

/// The coins of `set` at `outpoints`, each in its place.
pub(crate) fn coins_at<Set: UtxoStore>(
    set: &Set,
    outpoints: &[OutPoint],
) -> Vec<Option<CoinRecord>> {
    let coins = outpoints.iter().map(|outpoint| coin_at(set, outpoint));
    coins.collect()
}

fn unavailable(reason: &str) -> CoinSetUnavailable {
    CoinSetUnavailable {
        reason: reason.to_owned(),
    }
}

/// A snapshot of the state as last written, with the block it stands on: its height and hash
/// are the snapshot's own, so that a block connected meanwhile changes neither.
pub(crate) fn snapshot_of<Set: UtxoState>(
    set: &Set,
) -> Result<CoinSetSnapshot, CoinSetUnavailable> {
    let coins = set
        .coin_walk_snapshot()
        .ok_or_else(|| unavailable("the state has no snapshot"))?
        .map_err(|error| unavailable(&error.to_string()))?;
    let stands_on = tip_of(coins.commit().tag);
    Ok(CoinSetSnapshot {
        coins,
        height: stands_on.height,
        best_block: stands_on.block_hash,
    })
}

/// The statistics of a set held whole in memory under `hash_type`, its coins walked once in key
/// order and hashed as they come, without holding them.
pub(crate) fn statistics_of<Set: UtxoState>(
    set: &Set,
    tip: ChainTip,
    hash_type: CoinSetHashType,
) -> Result<CoinSetStatistics, CoinSetUnavailable> {
    let walk_start = Instant::now();
    let mut walk = CoinSetWalk::new(hash_type);
    set.for_each_coin(&mut |outpoint, coin| walk.add(outpoint, coin))
        .map_err(|error| unavailable(&error.to_string()))?;
    let statistics = walk
        .finish(tip.height, tip.block_hash)
        .map_err(|error| unavailable(&error.to_string()))?;
    crate::log_info!(
        "gettxoutsetinfo: {:?} of {} coins at height {} in {:.1} s",
        hash_type,
        statistics.output_count,
        tip.height,
        walk_start.elapsed().as_secs_f64()
    );
    Ok(statistics)
}

/// The coins of `scripts` in a set held whole in memory, the small one of a test chain.
pub(crate) fn coins_of_scripts<Set: UtxoState>(
    set: &Set,
    tip: ChainTip,
    scripts: &HashSet<Vec<u8>>,
) -> Result<FoundCoins, CoinSetUnavailable> {
    let mut found = FoundCoins {
        height: tip.height,
        best_block: tip.block_hash,
        walked_count: 0,
        coins: Vec::new(),
    };
    set.for_each_coin(&mut |outpoint, coin| {
        found.walked_count = found.walked_count.saturating_add(1);
        if scripts.contains(&coin.script_pubkey[..]) {
            found.coins.push((*outpoint, coin.clone()));
        }
    })
    .map_err(|error| unavailable(&error.to_string()))?;
    Ok(found)
}
