//! How long a peer may take to give a block it was asked for.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use crate::clock::Instant;
use crate::peer_pool::PeerId;

/// The time for a block: one block interval.
const LONGEST_WAIT_ALONE: Duration = Duration::from_mins(10);
/// What each other peer that gives blocks adds to it.
const LONGER_WAIT_PER_OTHER_PEER: Duration = Duration::from_mins(5);
/// The slowest a peer may send and still be sending a block: some bytes a minute, a `ping` or a few
/// `inv`, hold no block for ten minutes.
const SLOWEST_RATE_BYTES_PER_SECOND: u64 = 1_000;
/// The samples of a peer's bytes over the silence it is allowed.
const SAMPLES_PER_SILENCE: u32 = 6;

/// When a peer that owes a block is late.
pub trait LatenessRule: Copy {
    /// Whether `peer`, which has owed its oldest block for `waited`, is late.
    fn is_late(&self, peer: PeerId, waited: Duration) -> bool;
}

/// The same time for every peer.
impl LatenessRule for Duration {
    fn is_late(&self, _peer: PeerId, waited: Duration) -> bool {
        waited > *self
    }
}

/// The bytes a peer had sent at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sample {
    taken_at: Instant,
    received_bytes: u64,
}

/// What one peer sent lately.
#[derive(Debug, Default)]
struct PeerReceptions {
    /// The oldest first: the first one is at least as old as the silence allowed, once the peer was
    /// watched that long.
    samples: VecDeque<Sample>,
    /// When it last gave the oldest block it owed.
    last_block_at: Option<Instant>,
}

/// What each peer sent lately.
#[derive(Debug, Default)]
pub struct ReceptionWatch {
    by_peer: HashMap<PeerId, PeerReceptions>,
}

impl ReceptionWatch {
    /// Notes the bytes each of `peers` had sent at `now`, a peer allowed `silence`; those not among
    /// them are forgotten.
    pub fn observe(
        &mut self,
        peers: impl Iterator<Item = (PeerId, u64)>,
        silence: Duration,
        now: Instant,
    ) {
        let mut watched = HashMap::new();
        for (peer, received_bytes) in peers {
            let mut receptions = self.by_peer.remove(&peer).unwrap_or_default();
            let sample = Sample {
                taken_at: now,
                received_bytes,
            };
            note_sample(&mut receptions.samples, sample, silence);
            watched.insert(peer, receptions);
        }
        self.by_peer = watched;
    }

    /// `peer` gave at `now` the oldest block it owed: its time starts again.
    pub fn note_block_given(&mut self, peer: PeerId, now: Instant) {
        self.by_peer.entry(peer).or_default().last_block_at = Some(now);
    }

    /// The bytes `peer` sent since its oldest sample.
    fn received_lately(&self, peer: PeerId) -> u64 {
        let Some(receptions) = self.by_peer.get(&peer) else {
            return 0;
        };
        let samples = &receptions.samples;
        let (Some(oldest), Some(newest)) = (samples.front(), samples.back()) else {
            return 0;
        };
        newest.received_bytes.saturating_sub(oldest.received_bytes)
    }

    /// Whether `peer` gave a block since it is connected.
    #[must_use]
    pub fn has_given_a_block(&self, peer: PeerId) -> bool {
        let receptions = self.by_peer.get(&peer);
        receptions.is_some_and(|receptions| receptions.last_block_at.is_some())
    }

    /// How long since `peer` gave the oldest block it owed; `None` before the first.
    fn since_last_block(&self, peer: PeerId, now: Instant) -> Option<Duration> {
        let last_block_at = self.by_peer.get(&peer)?.last_block_at?;
        Some(now.saturating_duration_since(last_block_at))
    }
}

/// Adds `sample` to those of a peer: in place of the last one while it is recent, so that they stay
/// few, and without those no longer needed to go back over `silence`.
fn note_sample(samples: &mut VecDeque<Sample>, sample: Sample, silence: Duration) {
    let interval = silence / SAMPLES_PER_SILENCE;
    let is_last_recent = samples.len() > 1
        && samples
            .iter()
            .rev()
            .nth(1)
            .is_some_and(|before| sample.taken_at.duration_since(before.taken_at) < interval);
    if is_last_recent {
        samples.pop_back();
    }
    samples.push_back(sample);
    while samples
        .get(1)
        .is_some_and(|second| sample.taken_at.duration_since(second.taken_at) >= silence)
    {
        samples.pop_front();
    }
}

/// The rule of the module, at one moment.
#[derive(Debug, Clone, Copy)]
pub struct BlockPatience<'watch> {
    /// What each peer sent lately.
    pub receptions: &'watch ReceptionWatch,
    /// How long a peer may send nothing.
    pub silence: Duration,
    /// The peers that owe blocks at this moment.
    pub downloading_peer_count: usize,
    /// This moment.
    pub now: Instant,
}

impl BlockPatience<'_> {
    fn longest_wait(&self) -> Duration {
        let other_peers = self.downloading_peer_count.saturating_sub(1);
        let other_peers = u32::try_from(other_peers).unwrap_or(u32::MAX);
        LONGEST_WAIT_ALONE.saturating_add(LONGER_WAIT_PER_OTHER_PEER.saturating_mul(other_peers))
    }

    /// Whether `peer` sent, over the silence it is allowed, as much as the slowest peer that is
    /// still sending a block.
    fn is_still_sending(&self, peer: PeerId) -> bool {
        let silence_ms = u64::try_from(self.silence.as_millis()).unwrap_or(u64::MAX);
        let least_bytes = SLOWEST_RATE_BYTES_PER_SECOND.saturating_mul(silence_ms) / 1_000;
        self.receptions.received_lately(peer) >= least_bytes
    }
}

impl LatenessRule for BlockPatience<'_> {
    fn is_late(&self, peer: PeerId, waited: Duration) -> bool {
        let since_last_block = self.receptions.since_last_block(peer, self.now);
        let waited = since_last_block.map_or(waited, |since| since.min(waited));
        if waited <= self.silence {
            return false;
        }
        waited > self.longest_wait() || !self.is_still_sending(peer)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{BlockPatience, LatenessRule, ReceptionWatch};
    use crate::clock::Instant;
    use crate::peer_pool::PeerId;

    const SILENCE: Duration = Duration::from_mins(1);
    /// A slow line: a block of 950 kB takes 79 seconds.
    const SLOW_LINE_BYTES_PER_SECOND: u64 = 12_000;

    fn peer() -> PeerId {
        PeerId::for_tests(1)
    }

    /// What was seen of a peer that sent `bytes_per_second` for `watched`, looked at ten times a
    /// second.
    fn watch_of(bytes_per_second: u64, watched: Duration) -> ReceptionWatch {
        let start = Instant::now();
        let mut watch = ReceptionWatch::default();
        let mut elapsed = Duration::ZERO;
        while elapsed <= watched {
            let sent = u64::try_from(elapsed.as_millis()).unwrap() * bytes_per_second / 1_000;
            watch.observe([(peer(), sent)].into_iter(), SILENCE, start + elapsed);
            elapsed += Duration::from_millis(100);
        }
        watch
    }

    fn patience(watch: &ReceptionWatch, downloading_peer_count: usize) -> BlockPatience<'_> {
        BlockPatience {
            receptions: watch,
            silence: SILENCE,
            downloading_peer_count,
            now: Instant::now(),
        }
    }

    /// A block that takes more than a minute on a slow line is waited for.
    #[test]
    fn passing_a_peer_whose_bytes_keep_coming_is_waited_for() {
        let watch = watch_of(SLOW_LINE_BYTES_PER_SECOND, Duration::from_mins(3));

        assert!(!patience(&watch, 1).is_late(peer(), Duration::from_mins(3)));
    }

    #[test]
    fn breaking_a_silent_peer_is_late_after_a_minute() {
        let watch = watch_of(0, Duration::from_mins(2));

        assert!(!patience(&watch, 1).is_late(peer(), SILENCE));
        assert!(patience(&watch, 1).is_late(peer(), Duration::from_secs(61)));
    }

    /// A few bytes a minute buy no time.
    #[test]
    fn breaking_a_peer_that_drips_is_late_after_a_minute() {
        let watch = watch_of(100, Duration::from_mins(2));

        assert!(patience(&watch, 1).is_late(peer(), Duration::from_secs(61)));
    }

    /// A peer that sent fast once, then nothing, is silent.
    #[test]
    fn inverse_what_a_peer_sent_before_the_silence_does_not_count() {
        let start = Instant::now();
        let mut watch = ReceptionWatch::default();
        for second in 0..200_u64 {
            let sent = second.min(100) * SLOW_LINE_BYTES_PER_SECOND;
            let now = start + Duration::from_secs(second);
            watch.observe([(peer(), sent)].into_iter(), SILENCE, now);
        }

        assert!(patience(&watch, 1).is_late(peer(), Duration::from_mins(3)));
    }

    /// The bound: ten minutes, five more for each other peer that gives blocks.
    #[test]
    fn neutral_the_deadline_ends_the_wait_whatever_comes() {
        let watch = watch_of(SLOW_LINE_BYTES_PER_SECOND, Duration::from_mins(2));

        assert!(!patience(&watch, 1).is_late(peer(), Duration::from_mins(10)));
        assert!(patience(&watch, 1).is_late(peer(), Duration::from_secs(601)));
        assert!(!patience(&watch, 3).is_late(peer(), Duration::from_mins(20)));
        assert!(patience(&watch, 3).is_late(peer(), Duration::from_secs(1_201)));
    }

    /// Sixteen blocks asked at once come one after the other: each one given starts the time of the
    /// next, however long ago it was asked for.
    #[test]
    fn inverse_a_block_given_starts_the_time_of_the_next() {
        let mut watch = watch_of(SLOW_LINE_BYTES_PER_SECOND, Duration::from_mins(3));
        let asked_since = Duration::from_mins(25);
        let is_late_before = patience(&watch, 1).is_late(peer(), asked_since);

        watch.note_block_given(peer(), Instant::now());

        assert!(is_late_before);
        assert!(!patience(&watch, 1).is_late(peer(), asked_since));
    }

    /// However often a peer is looked at, its samples stay few; one that left is forgotten.
    #[test]
    fn derived_the_samples_stay_few() {
        let mut watch = watch_of(SLOW_LINE_BYTES_PER_SECOND, Duration::from_mins(5));

        let kept = watch.by_peer.get(&peer()).unwrap().samples.len();
        assert!((7..=9).contains(&kept), "{kept} samples");
        watch.observe(std::iter::empty(), SILENCE, Instant::now());
        assert!(watch.by_peer.is_empty());
    }
}
