//! Which peer to leave because it sends much slower than the others.
//!
//! A slow peer costs time only while the validation waits for blocks: it is then left sooner, and the
//! next one is judged without delay as long as the changes bring more bytes. On a line that is full
//! whoever sends, they bring none, and the judgements space out.

use std::collections::HashMap;
use std::time::Duration;

use crate::clock::Instant;
use crate::peer_pool::{ConnectionKind, PeerId};

/// How long each rate is measured over.
pub const RATE_SAMPLE_PERIOD: Duration = Duration::from_secs(10);
/// The fewest peers judged: of two, nothing says which one is the exception.
pub const MINIMUM_SAMPLED_PEERS: usize = 3;
/// A peer is left under the mean divided by this. Of ten peers taken at random, a few give most of the
/// bytes: their spread is wider than their mean, and says nothing of who is slow.
const LEAST_SHARE_DIVISOR: u128 = 4;
/// The same while the validation waits for blocks.
const LEAST_SHARE_DIVISOR_WHEN_SHORT: u128 = 2;
/// The longest period after departures, in base periods: peers change one at a time, and every one has
/// the time to show what it gives.
const MAX_PERIOD_MULTIPLE: u32 = 4;
/// The same while the validation waits for blocks and the departures bring nothing.
const MAX_PERIOD_MULTIPLE_WHEN_SHORT: u32 = 32;
/// The blocks are short when the validation waited for them this part of a period, or more: a tenth.
const SHORT_WAIT_DIVISOR: u32 = 10;
/// The departures bring something when the whole download goes past its best rate so far by more than
/// this part of it: a fiftieth.
const LEAST_GROWTH_DIVISOR: u64 = 50;
/// The departures in a row that bring nothing from which the periods grow longer: a new peer has not
/// always shown what it gives by the next one.
const FRUITLESS_DEPARTURES_ALLOWED: u32 = 2;

/// A peer whose rate lagged the others' over the last sample period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaggingPeer {
    pub peer: PeerId,
    /// The bytes it sent a second over the period.
    pub rate_bytes_per_second: u64,
    /// The mean of the peers judged.
    pub mean_bytes_per_second: u64,
}

/// A peer that owes blocks, and the bytes it has sent since it connected: those of a block still on
/// its way count, so that a slow line, where a block takes longer than a period, blames nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkingPeer {
    pub peer: PeerId,
    pub received_bytes: u64,
}

/// How far the whole download is, whoever gave the blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WholeDownload {
    /// The bytes received from every peer, those that left included.
    pub received_bytes: u64,
    /// How long the validation has waited for blocks.
    pub validation_waited: Duration,
}

/// Whether the validation has the blocks it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockSupply {
    Enough,
    /// It waits for them: the download sets the pace.
    Short,
}

/// What the whole download did over a period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeriodSummary {
    rate_bytes_per_second: u64,
    supply: BlockSupply,
}

/// Whether a connection of `kind` is judged by its rate: an automatic full-relay one only.
#[must_use]
pub const fn is_judged_by_rate(kind: ConnectionKind) -> bool {
    match kind {
        ConnectionKind::OutboundFullRelay => true,
        ConnectionKind::BlockRelayOnly | ConnectionKind::Manual | ConnectionKind::Inbound => false,
    }
}

/// What becomes of the slowest peer while the validation has the blocks it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhileSupplied {
    /// It is left when it is far behind the others.
    LeavesIfFarBehind,
    /// It stays: at the tip, a peer is worth more than the blocks it gives.
    Stays,
}

/// What each peer sent in the current sample period.
#[derive(Debug, Clone)]
pub struct DownloadRates {
    period_started_at: Instant,
    base_period: Duration,
    period: Duration,
    /// The bytes that the peers judged had sent when the period started: those that owed blocks then,
    /// and at every look since.
    received_at_start: HashMap<PeerId, u64>,
    /// The whole download when the period started, and at the last look.
    whole_at_start: WholeDownload,
    whole: WholeDownload,
    /// The best rate of the whole download over a period that ended with a departure.
    best_rate_at_departure: u64,
    /// The departures since then.
    fruitless_departures: u32,
    while_supplied: WhileSupplied,
}

impl DownloadRates {
    /// A first period of [`RATE_SAMPLE_PERIOD`] starting at `now`, no peer working yet.
    #[must_use]
    pub fn starting_at(now: Instant) -> DownloadRates {
        DownloadRates::with_sample_period(now, RATE_SAMPLE_PERIOD)
    }

    /// A first period of `base_period` starting at `now`.
    #[must_use]
    pub fn with_sample_period(now: Instant, base_period: Duration) -> DownloadRates {
        DownloadRates {
            period_started_at: now,
            base_period,
            period: base_period,
            received_at_start: HashMap::new(),
            whole_at_start: WholeDownload::default(),
            whole: WholeDownload::default(),
            best_rate_at_departure: 0,
            fruitless_departures: 0,
            while_supplied: WhileSupplied::LeavesIfFarBehind,
        }
    }

    /// The same, nobody being left while the validation has its blocks.
    #[must_use]
    pub fn sparing_all_while_supplied(self) -> DownloadRates {
        DownloadRates {
            while_supplied: WhileSupplied::Stays,
            ..self
        }
    }

    /// Notes how far the whole download is, before a look at its peers.
    pub fn note_whole_download(&mut self, whole: WholeDownload) {
        self.whole = whole;
    }

    /// The length of the current period.
    #[must_use]
    pub fn current_period(&self) -> Duration {
        self.period
    }

    /// Forgets `peer`: it left, and is judged no more.
    pub fn forget(&mut self, peer: PeerId) {
        self.received_at_start.remove(&peer);
    }

    /// The slowest of `working_peers`, those that owe blocks now, if it lags the others and the current
    /// period has passed. Asked at each turn of the download: a peer that owed nothing at one of them
    /// had no reason to send, and is not judged on the period.
    pub fn lagging_peer(
        &mut self,
        now: Instant,
        working_peers: &[WorkingPeer],
    ) -> Option<LaggingPeer> {
        let is_working = |peer: &PeerId| working_peers.iter().any(|working| working.peer == *peer);
        self.received_at_start.retain(|peer, _| is_working(peer));
        let elapsed = now.saturating_duration_since(self.period_started_at);
        if elapsed < self.period {
            return None;
        }
        let rates = self.sampled_rates(elapsed, working_peers);
        let summary = self.summary_of_period(elapsed);
        let is_spared =
            summary.supply == BlockSupply::Enough && self.while_supplied == WhileSupplied::Stays;
        let lagging = slowest_lagging(&rates, summary.supply).filter(|_| !is_spared);
        self.period = if lagging.is_some() {
            self.period_after_departure(summary)
        } else {
            self.base_period
        };
        self.start_period(now, working_peers);
        lagging
    }

    /// What the whole download did over the period, `elapsed` long.
    fn summary_of_period(&self, elapsed: Duration) -> PeriodSummary {
        let received_before = self.whole_at_start.received_bytes;
        let received = self.whole.received_bytes.saturating_sub(received_before);
        let waited_before = self.whole_at_start.validation_waited;
        let waited = self.whole.validation_waited.saturating_sub(waited_before);
        let supply = if waited >= elapsed / SHORT_WAIT_DIVISOR {
            BlockSupply::Short
        } else {
            BlockSupply::Enough
        };
        PeriodSummary {
            rate_bytes_per_second: received / elapsed.as_secs().max(1),
            supply,
        }
    }

    /// The rate of each peer judged, in bytes a second over `elapsed`.
    fn sampled_rates(
        &self,
        elapsed: Duration,
        working_peers: &[WorkingPeer],
    ) -> Vec<(PeerId, u64)> {
        let elapsed_seconds = elapsed.as_secs().max(1);
        let mut rates = Vec::with_capacity(working_peers.len());
        for working in working_peers {
            let Some(received_before) = self.received_at_start.get(&working.peer) else {
                continue;
            };
            let received = working.received_bytes.saturating_sub(*received_before);
            rates.push((working.peer, received / elapsed_seconds));
        }
        rates
    }

    /// The period that follows a departure: twice the last one, up to the longest. While blocks are
    /// short, it is the base period as long as the departures bring more bytes.
    fn period_after_departure(&mut self, summary: PeriodSummary) -> Duration {
        self.note_departure(summary.rate_bytes_per_second);
        let is_fruitful = self.fruitless_departures < FRUITLESS_DEPARTURES_ALLOWED;
        let longest_multiple = match summary.supply {
            BlockSupply::Short if is_fruitful => return self.base_period,
            BlockSupply::Short => MAX_PERIOD_MULTIPLE_WHEN_SHORT,
            BlockSupply::Enough => MAX_PERIOD_MULTIPLE,
        };
        let longest = self.base_period.saturating_mul(longest_multiple);
        self.period.saturating_mul(2).min(longest)
    }

    /// Notes a departure at the end of a period when the whole download went at `rate`.
    fn note_departure(&mut self, rate: u64) {
        let best = self.best_rate_at_departure;
        let least_growth = best / LEAST_GROWTH_DIVISOR;
        if rate > best.saturating_add(least_growth) {
            self.fruitless_departures = 0;
        } else {
            self.fruitless_departures = self.fruitless_departures.saturating_add(1);
        }
        self.best_rate_at_departure = best.max(rate);
    }

    /// Starts the current period at `now`.
    fn start_period(&mut self, now: Instant, working_peers: &[WorkingPeer]) {
        self.period_started_at = now;
        self.whole_at_start = self.whole;
        self.received_at_start.clear();
        for working in working_peers {
            self.received_at_start
                .insert(working.peer, working.received_bytes);
        }
    }
}

/// The slowest peer of `rates`, if it gives less than its least share of their mean, larger while blocks
/// are short; none when fewer than [`MINIMUM_SAMPLED_PEERS`] were judged.
fn slowest_lagging(rates: &[(PeerId, u64)], supply: BlockSupply) -> Option<LaggingPeer> {
    if rates.len() < MINIMUM_SAMPLED_PEERS {
        return None;
    }
    let peer_count = u128::try_from(rates.len()).unwrap_or(u128::MAX);
    let whole_rate: u128 = rates.iter().map(|(_peer, rate)| u128::from(*rate)).sum();
    let (peer, rate) = rates.iter().copied().min_by_key(|(_peer, rate)| *rate)?;
    let share_divisor = match supply {
        BlockSupply::Enough => LEAST_SHARE_DIVISOR,
        BlockSupply::Short => LEAST_SHARE_DIVISOR_WHEN_SHORT,
    };
    // Exact in integers: `rate < whole / count / divisor`.
    let scaled_rate = u128::from(rate)
        .saturating_mul(peer_count)
        .saturating_mul(share_divisor);
    if scaled_rate >= whole_rate {
        return None;
    }
    let mean = whole_rate.checked_div(peer_count).unwrap_or(0);
    Some(LaggingPeer {
        peer,
        rate_bytes_per_second: rate,
        mean_bytes_per_second: u64::try_from(mean).unwrap_or(u64::MAX),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        BlockSupply, DownloadRates, LaggingPeer, MINIMUM_SAMPLED_PEERS, RATE_SAMPLE_PERIOD,
        WholeDownload, WorkingPeer, is_judged_by_rate, slowest_lagging,
    };
    use crate::clock::Instant;
    use crate::peer_pool::{ConnectionKind, PeerId};

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// Peers numbered from 1, each having sent `received_bytes` so far.
    fn working(received_bytes: &[u64]) -> Vec<WorkingPeer> {
        received_bytes
            .iter()
            .zip(1..)
            .map(|(received_bytes, number)| WorkingPeer {
                peer: peer(number),
                received_bytes: *received_bytes,
            })
            .collect()
    }

    /// Rates measured over one period for peers numbered from 1, each `rate` bytes a second, all
    /// working at both ends of the period.
    fn lagging_after_one_period(rates: &[u64]) -> Option<LaggingPeer> {
        let start = Instant::now();
        let mut download = DownloadRates::starting_at(start);
        let nothing_yet = vec![0; rates.len()];
        download.lagging_peer(start + RATE_SAMPLE_PERIOD, &working(&nothing_yet));
        let sent: Vec<u64> = rates
            .iter()
            .map(|rate| rate * RATE_SAMPLE_PERIOD.as_secs())
            .collect();
        download.lagging_peer(start + 2 * RATE_SAMPLE_PERIOD, &working(&sent))
    }

    fn left_peer(rates: &[u64]) -> Option<PeerId> {
        lagging_after_one_period(rates).map(|lagging| lagging.peer)
    }

    #[test]
    fn passing_a_peer_far_below_the_others_is_left() {
        let lagging =
            lagging_after_one_period(&[200_000, 210_000, 190_000, 205_000, 195_000, 20_000]);

        assert_eq!(
            lagging,
            Some(LaggingPeer {
                peer: peer(6),
                rate_bytes_per_second: 20_000,
                mean_bytes_per_second: 170_000,
            })
        );
    }

    /// The rates of a real download, in kilobytes a second: they spread wider than their mean, and the
    /// last peer kept fifteen blocks for seven minutes.
    #[test]
    fn breaking_the_slowest_of_very_unequal_peers_is_left() {
        let measured = [
            13_840, 9_860, 6_020, 5_800, 3_820, 2_400, 1_790, 1_400, 830, 10,
        ];
        let in_bytes: Vec<u64> = measured.iter().map(|rate| rate * 1_000).collect();

        assert_eq!(left_peer(&in_bytes), Some(peer(10)));
    }

    /// A peer that sends nothing at all is the slowest of all.
    #[test]
    fn breaking_a_peer_that_sends_nothing_is_left() {
        assert_eq!(left_peer(&[200_000, 210_000, 0]), Some(peer(3)));
    }

    #[test]
    fn breaking_fewer_than_three_peers_judged_leave_nobody() {
        assert_eq!(MINIMUM_SAMPLED_PEERS, 3);
        assert_eq!(left_peer(&[1_000_000, 10]), None);
        assert_eq!(left_peer(&[1_000_000, 1_000_000, 10]), Some(peer(3)));
    }

    /// A period not over judges nobody, even a peer far behind; once over, it is judged.
    #[test]
    fn breaking_a_period_not_over_judges_nobody() {
        let start = Instant::now();
        let mut download = DownloadRates::starting_at(start);
        download.lagging_peer(start + RATE_SAMPLE_PERIOD, &working(&[0; 4]));
        let sent = working(&[2_000_000, 2_000_000, 2_000_000, 1_000]);

        let too_early = download.lagging_peer(start + Duration::from_secs(15), &sent);
        let once_over = download.lagging_peer(start + 2 * RATE_SAMPLE_PERIOD, &sent);

        assert_eq!(too_early, None);
        assert_eq!(once_over.map(|lagging| lagging.peer), Some(peer(4)));
    }

    /// Our own link saturated, or cut: every peer gives about the same, and none is left.
    #[test]
    fn neutral_a_saturated_or_silent_link_leaves_no_peer() {
        let mut saturated = vec![200_000; 9];
        saturated.push(60_000);

        assert_eq!(left_peer(&saturated), None);
        assert_eq!(left_peer(&[0; 10]), None);
    }

    /// A peer that owed no block at one moment of the period had no reason to send: here the far one,
    /// which is left when it owed some all along.
    #[test]
    fn neutral_a_peer_idle_during_the_period_is_not_judged() {
        let start = Instant::now();
        let sent = working(&[2_000_000, 2_000_000, 2_000_000, 1_000]);
        let halfway = start + RATE_SAMPLE_PERIOD + RATE_SAMPLE_PERIOD / 2;
        let end = start + 2 * RATE_SAMPLE_PERIOD;
        let mut download = DownloadRates::starting_at(start);
        download.lagging_peer(start + RATE_SAMPLE_PERIOD, &working(&[0; 4]));
        let mut all_along = download.clone();

        download.lagging_peer(halfway, &sent[..3]);
        all_along.lagging_peer(halfway, &sent);

        assert_eq!(download.lagging_peer(end, &sent), None);
        let left = all_along.lagging_peer(end, &sent);
        assert_eq!(left.map(|lagging| lagging.peer), Some(peer(4)));
    }

    /// A peer exactly at a quarter of the mean is kept.
    #[test]
    fn neutral_a_rate_exactly_at_the_least_share_is_kept() {
        let numbered = |rates: [u64; 4]| -> Vec<(PeerId, u64)> {
            rates
                .into_iter()
                .zip(1..)
                .map(|(rate, number)| (peer(number), rate))
                .collect()
        };

        assert_eq!(
            slowest_lagging(&numbered([1_000, 5_000, 5_000, 5_000]), BlockSupply::Enough),
            None
        );
        let below = numbered([999, 5_000, 5_000, 5_000]);
        assert!(slowest_lagging(&below, BlockSupply::Enough).is_some());
    }

    /// Forgetting a peer takes it out of the judgement, where the same peer kept would be left.
    #[test]
    fn inverse_a_peer_forgotten_is_not_judged() {
        let start = Instant::now();
        let mut kept = DownloadRates::starting_at(start);
        kept.lagging_peer(start + RATE_SAMPLE_PERIOD, &working(&[0; 4]));
        let mut forgotten = kept.clone();
        forgotten.forget(peer(4));
        let sent = working(&[2_000_000, 2_000_000, 2_000_000, 1_000]);
        let end = start + 2 * RATE_SAMPLE_PERIOD;

        let left = kept.lagging_peer(end, &sent);

        assert_eq!(left.map(|lagging| lagging.peer), Some(peer(4)));
        assert_eq!(forgotten.lagging_peer(end, &sent), None);
    }

    /// After a departure the next period lasts twice as long, up to four periods; a period without
    /// departure brings the base period back.
    #[test]
    fn inverse_the_period_doubles_after_a_departure_and_returns_after_a_calm_one() {
        let start = Instant::now();
        let mut download = DownloadRates::starting_at(start);
        let mut now = start + RATE_SAMPLE_PERIOD;
        let mut sent = [0_u64; 4];
        download.lagging_peer(now, &working(&sent));
        let mut periods = Vec::new();
        for _ in 0..4 {
            for received in &mut sent[..3] {
                *received += 20_000_000;
            }
            now += download.current_period();
            download.lagging_peer(now, &working(&sent));
            periods.push(download.current_period());
        }
        now += download.current_period();
        download.lagging_peer(now, &working(&sent));

        let doubled: Vec<Duration> = [2, 4, 4, 4]
            .iter()
            .map(|multiple| RATE_SAMPLE_PERIOD * *multiple)
            .collect();
        assert_eq!(periods, doubled);
        assert_eq!(download.current_period(), RATE_SAMPLE_PERIOD);
    }

    /// A download judged period after period, the validation waiting for blocks this part of each: the
    /// length of each period, and the peer left at its end.
    struct JudgedDownload {
        download: DownloadRates,
        now: Instant,
        sent: Vec<u64>,
        whole: WholeDownload,
    }

    impl JudgedDownload {
        fn with_peers(peer_count: usize) -> JudgedDownload {
            let start = Instant::now();
            let mut judged = JudgedDownload {
                download: DownloadRates::starting_at(start),
                now: start + RATE_SAMPLE_PERIOD,
                sent: vec![0; peer_count],
                whole: WholeDownload::default(),
            };
            judged
                .download
                .lagging_peer(judged.now, &working(&judged.sent));
            judged
        }

        /// One period, each peer sending `rates` bytes a second and the validation waiting one second in
        /// `one_in`; `None` when it never waits.
        fn after_a_period(&mut self, rates: &[u64], one_in: Option<u32>) -> Option<PeerId> {
            let period = self.download.current_period();
            self.now += period;
            for (sent, rate) in self.sent.iter_mut().zip(rates) {
                *sent += rate * period.as_secs();
                self.whole.received_bytes += rate * period.as_secs();
            }
            if let Some(one_in) = one_in {
                self.whole.validation_waited += period / one_in;
            }
            self.download.note_whole_download(self.whole);
            let left = self.download.lagging_peer(self.now, &working(&self.sent));
            left.map(|lagging| lagging.peer)
        }

        /// The length of the period that starts, in base periods.
        fn periods_ahead(&self) -> u128 {
            self.download.current_period().as_millis() / RATE_SAMPLE_PERIOD.as_millis()
        }
    }

    /// Between a quarter and a half of the mean: a peer that costs time only when blocks are short.
    const BELOW_HALF: [u64; 4] = [2_000_000, 5_000_000, 5_000_000, 5_000_000];

    #[test]
    fn passing_a_peer_under_half_the_mean_is_left_while_the_validation_waits() {
        let mut judged = JudgedDownload::with_peers(4);

        assert_eq!(judged.after_a_period(&BELOW_HALF, Some(10)), Some(peer(1)));
    }

    /// As long as the changes bring more bytes, the next peer is judged after a base period.
    #[test]
    fn passing_departures_that_bring_bytes_follow_one_another_without_delay() {
        let mut judged = JudgedDownload::with_peers(4);
        let mut periods = Vec::new();

        for step in 1..=6_u64 {
            let rates = [
                1_000_000,
                5_000_000 * step,
                5_000_000 * step,
                5_000_000 * step,
            ];
            assert_eq!(judged.after_a_period(&rates, Some(2)), Some(peer(1)));
            periods.push(judged.periods_ahead());
        }

        assert_eq!(periods, [1; 6]);
    }

    /// A line full whoever sends: far peers get less than the near ones, and leaving them brings
    /// nothing. The judgements space out, up to five minutes.
    #[test]
    fn breaking_departures_that_bring_nothing_space_out() {
        let mut judged = JudgedDownload::with_peers(4);
        let mut periods = Vec::new();

        for _ in 0..8 {
            assert_eq!(judged.after_a_period(&BELOW_HALF, Some(1)), Some(peer(1)));
            periods.push(judged.periods_ahead());
        }

        assert_eq!(periods, [1, 1, 2, 4, 8, 16, 32, 32]);
    }

    /// The validation sets the pace: the same peer costs nothing, and stays.
    #[test]
    fn neutral_a_peer_under_half_the_mean_stays_while_the_validation_has_its_blocks() {
        let mut judged = JudgedDownload::with_peers(4);

        assert_eq!(judged.after_a_period(&BELOW_HALF, None), None);
        assert_eq!(judged.after_a_period(&BELOW_HALF, Some(11)), None);
    }

    /// Our own line cut, or shared evenly: the validation waits, and nobody is to blame.
    #[test]
    fn neutral_an_even_or_silent_line_leaves_nobody_while_the_validation_waits() {
        let mut judged = JudgedDownload::with_peers(4);

        assert_eq!(judged.after_a_period(&[300_000; 4], Some(1)), None);
        assert_eq!(judged.after_a_period(&[0; 4], Some(1)), None);
    }

    /// Once blocks are no longer short, the longest period is the usual one again.
    #[test]
    fn inverse_the_longest_period_comes_back_with_the_blocks() {
        let mut judged = JudgedDownload::with_peers(4);
        for _ in 0..8 {
            judged.after_a_period(&BELOW_HALF, Some(1));
        }
        let while_short = judged.periods_ahead();
        let far_below = [10_000, 5_000_000, 5_000_000, 5_000_000];

        assert_eq!(judged.after_a_period(&far_below, None), Some(peer(1)));

        assert_eq!([while_short, judged.periods_ahead()], [32, 4]);
    }

    /// Exactly a tenth of the period waited is short, exactly half the mean is kept.
    #[test]
    fn derived_the_bounds_of_the_rule_are_those_written() {
        let numbered = |rates: [u64; 3]| -> Vec<(PeerId, u64)> {
            rates
                .into_iter()
                .zip(1..)
                .map(|(rate, number)| (peer(number), rate))
                .collect()
        };

        assert_eq!(
            slowest_lagging(&numbered([2_000, 5_000, 5_000]), BlockSupply::Short),
            None
        );
        let below = slowest_lagging(&numbered([1_999, 5_000, 5_000]), BlockSupply::Short);
        assert_eq!(below.map(|lagging| lagging.peer), Some(peer(1)));
        let mut judged = JudgedDownload::with_peers(4);
        assert_eq!(judged.after_a_period(&BELOW_HALF, Some(10)), Some(peer(1)));
    }

    /// Only automatic full-relay connections are judged by their rate.
    #[test]
    fn derived_block_relay_only_and_manual_peers_are_never_judged() {
        assert!(is_judged_by_rate(ConnectionKind::OutboundFullRelay));
        assert!(!is_judged_by_rate(ConnectionKind::BlockRelayOnly));
        assert!(!is_judged_by_rate(ConnectionKind::Manual));
        assert!(!is_judged_by_rate(ConnectionKind::Inbound));
    }

    /// Of two peers equally slow, one alone is left: one departure a period.
    #[test]
    fn derived_of_two_equally_slow_peers_the_first_is_left() {
        let mut rates = vec![10_000, 10_000];
        rates.extend([100_000; 6]);

        assert_eq!(left_peer(&rates), Some(peer(1)));
    }
}
