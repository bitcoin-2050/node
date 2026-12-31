//! A block that a miner gives: announced at once when the node has nothing left to check of what the peers are told, then
//! judged; and what the journal says of it, for a block told a few milliseconds late may lose against another of the same
//! height.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050_primitives::BlockHash;

use super::mining::submission_result;
use super::warmup_of;
use crate::clock::Instant;
use crate::logging::{LogCategory, iso8601_with_micros};
use crate::rpc::json::Json;
use crate::rpc::protocol::RpcError;
use crate::rpc::table::CallScope;
use crate::services::requests::{LocalRequest, RequestFailure, SubmitVerdict};
use crate::solution_relay::{
    FoundHere, NotAnnounced, WaitingBlock, announce, announce_those_that_waited, keep_for_the_peers,
};

/// Gives the node the block `found`, by a call that came at `came_at`: what `submitblock` answers (BIP22).
pub(super) fn give_block(
    scope: &CallScope<'_>,
    came_at: Instant,
    found: FoundHere,
) -> Result<Json, RpcError> {
    let chain = &scope.context.chain;
    let mempool = scope
        .context
        .mempool
        .as_ref()
        .map(|client| client.shared().clone());
    let (block_hash, parent) = {
        let header = found.header();
        (header.block_hash(), header.previous_block_hash)
    };
    let mut announced = announce(chain, mempool.as_ref(), &found);
    let is_waiting = matches!(announced, Err(NotAnnounced::NotOnTheTip));
    if is_waiting {
        chain.ready_peers().let_wait(WaitingBlock {
            found: found.clone(),
            came_at,
        });
        // The one under it may have become the tip just before: whoever made it so found nothing that waited.
        let is_the_tip_now = chain.tip().is_some_and(|tip| tip.block_hash == parent);
        if is_the_tip_now {
            let mut told = announce_those_that_waited(chain, &parent, mempool.as_ref());
            told.retain(|told| told.block_hash == block_hash);
            announced = told.pop().ok_or(NotAnnounced::NotOnTheTip);
        }
    }
    let first_word = match &announced {
        Ok(announced) => FirstWord::AtOnce(announced.told_text(came_at.elapsed())),
        Err(NotAnnounced::NotOnTheTip) if chain.is_being_checked(&parent) => {
            FirstWord::OnceTheParentIsChecked
        }
        Err(reason) => FirstWord::ByTheFollower(*reason),
    };
    if let Err(reason) = &announced {
        // Said now: the verdict may wait for the block under it.
        crate::log_debug!(
            LogCategory::Net,
            "block {block_hash}, found here, is checked before its relay: {reason}"
        );
    }
    let copy = found.into_copy();
    let announced = announced.ok();
    if let Some(announced) = &announced {
        keep_for_the_peers(chain, &copy, &announced.short_form);
    }
    let verdict = scope
        .context
        .requests
        .ask(|reply| LocalRequest::SubmitBlock {
            copy,
            announced,
            reply,
        });
    let story = FoundBlock {
        block_hash,
        came_at,
        first_word,
    };
    story.tell(&verdict);
    Ok(submission_result(verdict.map_err(warmup_of)?))
}

/// When the peers were first told of a block found here.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FirstWord {
    /// By the thread that received it, before its whole check.
    /// [`AnnouncedBlock::told_text`](crate::solution_relay::AnnouncedBlock::told_text) says to how many, and when.
    AtOnce(String),
    /// By the follower, as soon as the block under it is the tip ([`announce_those_that_waited`]).
    OnceTheParentIsChecked,
    /// By the follower, once it had checked what it checks before it tells: why not sooner.
    ByTheFollower(NotAnnounced),
}

/// The story of a block found here, from the call that gives it.
#[derive(Debug)]
struct FoundBlock {
    block_hash: BlockHash,
    came_at: Instant,
    first_word: FirstWord,
}

impl FoundBlock {
    /// Writes the one line of this block in the journal. A block the node already had was told the first time.
    fn tell(self, verdict: &Result<SubmitVerdict, RequestFailure>) {
        let judged_after = self.came_at.elapsed();
        let came_at = since_the_epoch().saturating_sub(judged_after);
        if let Some(line) = self.line(came_at, judged_after, verdict) {
            crate::log_info!("{line}");
        }
    }

    fn line(
        self,
        came_at: Duration,
        judged_after: Duration,
        verdict: &Result<SubmitVerdict, RequestFailure>,
    ) -> Option<String> {
        let judged = match verdict {
            Ok(SubmitVerdict::Duplicate | SubmitVerdict::DuplicateInvalid) => return None,
            Ok(SubmitVerdict::Accepted) => "accepted".to_owned(),
            Ok(SubmitVerdict::Inconclusive | SubmitVerdict::GoodBesideTheChain) => {
                "kept beside the chain".to_owned()
            }
            Ok(SubmitVerdict::Rejected { reason }) => format!("refused ({reason})"),
            Err(failure) => format!("not judged ({failure})"),
        };
        let told = match self.first_word {
            FirstWord::AtOnce(told) => told,
            FirstWord::OnceTheParentIsChecked => {
                "not told at once (the block under it is still being checked)".to_owned()
            }
            FirstWord::ByTheFollower(reason) => format!("not told at once ({reason})"),
        };
        Some(format!(
            "Block found here {}: received at {}, {told}, {judged} after {}",
            self.block_hash,
            iso8601_with_micros(came_at),
            milliseconds_text(judged_after)
        ))
    }
}

fn milliseconds_text(duration: Duration) -> String {
    const MILLISECONDS_PER_SECOND: f64 = 1_000.0;
    format!("{:.3} ms", duration.as_secs_f64() * MILLISECONDS_PER_SECOND)
}

fn since_the_epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::*;

    const CAME_AT: Duration = Duration::from_micros(1_798_527_274_991_382);
    const JUDGED_AFTER: Duration = Duration::from_micros(11_302);

    /// The line of a block told as `first_word` says and judged as `verdict` says, after its hash.
    fn told(
        first_word: FirstWord,
        verdict: &Result<SubmitVerdict, RequestFailure>,
    ) -> Option<String> {
        let found = FoundBlock {
            block_hash: BlockHash::from_hash(Hash256::from_bytes([0; 32])),
            came_at: Instant::now(),
            first_word,
        };
        let line = found.line(CAME_AT, JUDGED_AFTER, verdict)?;
        Some(line.split_once(": ").unwrap().1.to_owned())
    }

    fn to_eight_peers() -> FirstWord {
        FirstWord::AtOnce("told to 8 peers after 0.121 ms".to_owned())
    }

    #[test]
    fn passing_a_block_told_at_once_says_to_how_many_and_when() {
        assert_eq!(
            told(to_eight_peers(), &Ok(SubmitVerdict::Accepted)).unwrap(),
            "received at 2026-12-29T06:54:34.991382Z, told to 8 peers after 0.121 ms, accepted after 11.302 ms"
        );
    }

    #[test]
    fn breaking_a_block_not_told_at_once_says_why() {
        let nobody_ready = FirstWord::ByTheFollower(NotAnnounced::NoPeerReady);
        assert_eq!(
            told(nobody_ready, &Ok(SubmitVerdict::Accepted)).unwrap(),
            "received at 2026-12-29T06:54:34.991382Z, not told at once (the node does not know yet whom to tell), accepted after 11.302 ms"
        );
    }

    #[test]
    fn breaking_a_block_refused_or_never_judged_says_why() {
        let refused = told(
            to_eight_peers(),
            &Ok(SubmitVerdict::rejected_for("high-hash")),
        )
        .unwrap();
        let stopped = told(to_eight_peers(), &Err(RequestFailure::ShutDown)).unwrap();

        assert!(refused.ends_with("refused (high-hash) after 11.302 ms"));
        assert!(stopped.contains("not judged ("));
    }

    /// A pool gives a block again until it is in the chain: that is no other block.
    #[test]
    fn neutral_a_block_given_again_is_not_told_again() {
        assert_eq!(told(to_eight_peers(), &Ok(SubmitVerdict::Duplicate)), None);
        assert_eq!(
            told(to_eight_peers(), &Ok(SubmitVerdict::DuplicateInvalid)),
            None
        );
    }
}
