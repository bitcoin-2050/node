//! The most the node sends in a day (`-maxuploadtarget`): past it, the old blocks are for others to
//! serve. The new ones always leave: the node keeps its part of the relay.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// How long a count lasts, in seconds: a day.
pub const TIMEFRAME_SECONDS: u64 = 24 * 60 * 60;
/// Between two blocks, on average.
const BLOCK_INTERVAL_SECONDS: u64 = 10 * 60;
/// The most a block takes on the wire.
const MOST_BLOCK_BYTES: u64 = 4_000_000;

/// The limit, and what was sent since the count began.
#[derive(Debug, Default)]
pub struct UploadTarget {
    /// 0 for none.
    limit_bytes: AtomicU64,
    cycle: Mutex<Cycle>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Cycle {
    /// 0 before the first byte.
    started_at: u64,
    sent_bytes: u64,
}

/// What `getnettotals` says of the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadStanding {
    pub limit_bytes: u64,
    pub is_reached: bool,
    pub serves_old_blocks: bool,
    pub bytes_left: u64,
    pub seconds_left: u64,
}

impl UploadTarget {
    /// Sends `limit_bytes` a day at most from now on, 0 for no limit.
    pub fn set_limit(&self, limit_bytes: u64) {
        self.limit_bytes.store(limit_bytes, Ordering::Relaxed);
    }

    fn lock(&self) -> MutexGuard<'_, Cycle> {
        self.cycle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `size_bytes` were sent at `now`, in seconds.
    pub fn count_sent(&self, size_bytes: u64, now: u64) {
        if self.limit_bytes.load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut cycle = self.lock();
        if cycle.started_at.saturating_add(TIMEFRAME_SECONDS) < now {
            *cycle = Cycle {
                started_at: now,
                sent_bytes: 0,
            };
        }
        cycle.sent_bytes = cycle.sent_bytes.saturating_add(size_bytes);
    }

    /// Whether an old block may still leave at `now`: enough is kept for each block to come until the
    /// end of the day to be relayed once.
    #[must_use]
    pub fn serves_old_blocks(&self, now: u64) -> bool {
        // Read before the lock: without a limit, a block served waits for nobody.
        self.limit_bytes.load(Ordering::Relaxed) == 0 || self.standing(now).serves_old_blocks
    }

    #[must_use]
    pub fn standing(&self, now: u64) -> UploadStanding {
        let limit_bytes = self.limit_bytes.load(Ordering::Relaxed);
        if limit_bytes == 0 {
            return UploadStanding {
                limit_bytes,
                is_reached: false,
                serves_old_blocks: true,
                bytes_left: 0,
                seconds_left: 0,
            };
        }
        let cycle = *self.lock();
        let seconds_left = if cycle.started_at == 0 {
            TIMEFRAME_SECONDS
        } else {
            let end = cycle.started_at.saturating_add(TIMEFRAME_SECONDS);
            end.saturating_sub(now)
        };
        let blocks_to_come = seconds_left / BLOCK_INTERVAL_SECONDS;
        let kept_for_them = blocks_to_come.saturating_mul(MOST_BLOCK_BYTES);
        let left_for_old_blocks = limit_bytes.saturating_sub(kept_for_them);
        UploadStanding {
            limit_bytes,
            is_reached: cycle.sent_bytes >= limit_bytes,
            serves_old_blocks: cycle.sent_bytes < left_for_old_blocks,
            bytes_left: limit_bytes.saturating_sub(cycle.sent_bytes),
            seconds_left,
        }
    }
}

/// The bytes that `text` says, a number and its unit: `k`, `m`, `g` or `t` by thousands, `K`, `M`, `G`
/// or `T` by 1,024; mebibytes without one. `None` when it does not read, or is too large.
#[must_use]
pub fn bytes_of(text: &str) -> Option<u64> {
    const KIBIBYTE: u64 = 1_024;
    const KILOBYTE: u64 = 1_000;
    let (number, unit_bytes) = match text.strip_suffix(|letter: char| letter.is_ascii_alphabetic())
    {
        None => (text, KIBIBYTE.pow(2)),
        Some(number) => {
            let unit_bytes = match text.chars().next_back()? {
                'k' => KILOBYTE,
                'K' => KIBIBYTE,
                'm' => KILOBYTE.pow(2),
                'M' => KIBIBYTE.pow(2),
                'g' => KILOBYTE.pow(3),
                'G' => KIBIBYTE.pow(3),
                't' => KILOBYTE.pow(4),
                'T' => KIBIBYTE.pow(4),
                _ => return None,
            };
            (number, unit_bytes)
        }
    };
    let is_a_number = !number.is_empty() && number.bytes().all(|digit| digit.is_ascii_digit());
    if !is_a_number {
        return None;
    }
    number.parse::<u64>().ok()?.checked_mul(unit_bytes)
}

#[cfg(test)]
mod tests {
    use super::{TIMEFRAME_SECONDS, UploadTarget, bytes_of};

    const START: u64 = 1_900_000_000;
    const GIGABYTE: u64 = 1_000_000_000;

    #[test]
    fn passing_the_old_blocks_stop_before_the_limit_and_the_count_starts_again() {
        let target = UploadTarget::default();
        target.set_limit(GIGABYTE);
        target.count_sent(1, START);
        assert!(target.serves_old_blocks(START));

        // 144 blocks to come keep 576 megabytes.
        target.count_sent(430_000_000, START + 1);
        assert!(!target.serves_old_blocks(START + 1));
        assert!(!target.standing(START + 1).is_reached);
        target.count_sent(600_000_000, START + 2);
        assert!(target.standing(START + 2).is_reached);
        assert_eq!(target.standing(START + 2).bytes_left, 0);

        let tomorrow = START + TIMEFRAME_SECONDS + 1;
        target.count_sent(10, tomorrow);
        assert!(target.serves_old_blocks(tomorrow));
        assert_eq!(target.standing(tomorrow).bytes_left, GIGABYTE - 10);
    }

    /// A limit under what a day of blocks takes leaves nothing for the old ones.
    #[test]
    fn breaking_a_small_limit_serves_no_old_block() {
        let target = UploadTarget::default();
        target.set_limit(500_000_000);

        assert!(!target.serves_old_blocks(START));
        assert!(!target.standing(START).is_reached);
    }

    #[test]
    fn neutral_without_a_limit_nothing_is_counted() {
        let target = UploadTarget::default();
        target.count_sent(u64::MAX, START);

        let standing = target.standing(START);

        assert!(standing.serves_old_blocks);
        assert!(!standing.is_reached);
        assert_eq!((standing.bytes_left, standing.seconds_left), (0, 0));
    }

    #[test]
    fn passing_the_units_are_those_of_the_operator() {
        let cases = [
            ("0", 0),
            ("5", 5 << 20),
            ("5k", 5_000),
            ("5K", 5 << 10),
            ("5m", 5_000_000),
            ("5M", 5 << 20),
            ("5g", 5_000_000_000),
            ("5G", 5 << 30),
            ("1t", 1_000_000_000_000),
            ("1T", 1 << 40),
        ];
        for (text, bytes) in cases {
            assert_eq!(bytes_of(text), Some(bytes), "{text}");
        }
    }

    #[test]
    fn breaking_a_size_that_is_none_does_not_read() {
        for text in [
            "",
            "M",
            "-1",
            "+1",
            "1.5G",
            "5 M",
            "5MB",
            "99999999999999999999",
            "20000000T",
        ] {
            assert_eq!(bytes_of(text), None, "{text}");
        }
    }
}
