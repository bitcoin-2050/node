//! `UpdateTip` line in the node's log, for each new tip, connected or reached by a disconnection.

use bitcoin2050_primitives::BlockHash;

use crate::chainstate_share::ChainstateRole;
use crate::logging::iso8601_date_time;

/// The background chainstate writes its tip line at the heights that are a multiple of this, and at
/// no other.
pub const BACKGROUND_LOG_INTERVAL: u32 = 2_000;

/// What starts the background chainstate's tip line.
pub const BACKGROUND_VALIDATION_PREFIX: &str = "[background validation] ";

/// A new tip, as its line says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewTip {
    pub height: u32,
    /// Its hash.
    pub block_hash: BlockHash,
    /// Its header's version.
    pub version: i32,
    /// Its header's time, in seconds since 1970.
    pub block_time: u32,
    pub transaction_count: usize,
}

/// The line, without the log's prefix.
#[must_use]
pub fn update_tip_text(tip: &NewTip) -> String {
    let version_bits = u32::from_ne_bytes(tip.version.to_ne_bytes());
    format!(
        "UpdateTip: new best={} height={} version=0x{version_bits:08x} date='{}' tx_in_block={}",
        tip.block_hash,
        tip.height,
        iso8601_date_time(u64::from(tip.block_time)),
        tip.transaction_count
    )
}

/// Writes the line to the node's log.
pub fn log_update_tip(tip: &NewTip) {
    crate::log_info_unlimited!("{}", update_tip_text(tip));
}

/// The line the chainstate of `role` writes for its new tip `tip`, if any: every tip of the active
/// chainstate, as it is.
#[must_use]
pub fn update_tip_text_of(tip: &NewTip, role: ChainstateRole) -> Option<String> {
    match role {
        ChainstateRole::Active => Some(update_tip_text(tip)),
        ChainstateRole::Background => {
            if !tip.height.is_multiple_of(BACKGROUND_LOG_INTERVAL) {
                return None;
            }
            Some(format!(
                "{BACKGROUND_VALIDATION_PREFIX}{}",
                update_tip_text(tip)
            ))
        }
    }
}

/// Writes the line of `role`'s chainstate for its new tip `tip`, if it has one.
pub fn log_update_tip_of(tip: &NewTip, role: ChainstateRole) {
    if let Some(line) = update_tip_text_of(tip, role) {
        crate::log_info_unlimited!("{line}");
    }
}

#[cfg(test)]
mod tests {

    use super::{
        BACKGROUND_LOG_INTERVAL, BACKGROUND_VALIDATION_PREFIX, NewTip, update_tip_text,
        update_tip_text_of,
    };
    use crate::chainstate_share::ChainstateRole;

    fn tip(version: i32) -> NewTip {
        NewTip {
            height: 980_470,
            block_hash: "000000000000000000000b5122475ef8f8257640b97faae6a43dae2646be11eb"
                .parse()
                .unwrap(),
            version,
            block_time: 1_797_460_959,
            transaction_count: 4_680,
        }
    }

    /// The line for this block: `new best=…11eb height=980470 version=0x20034000 …
    /// date='2026-12-16T22:42:39Z'`.
    #[test]
    fn passing_the_line_has_the_wording() {
        assert_eq!(
            update_tip_text(&tip(0x2003_4000)),
            "UpdateTip: new best=000000000000000000000b5122475ef8f8257640b97faae6a43dae2646be11eb height=980470 version=0x20034000 date='2026-12-16T22:42:39Z' tx_in_block=4680"
        );
    }

    #[test]
    fn breaking_a_negative_version_prints_its_bits() {
        let text = update_tip_text(&tip(-1));
        assert!(text.contains("version=0xffffffff"), "{text}");
    }

    #[test]
    fn neutral_the_transaction_count_keeps_its_own_name() {
        let text = update_tip_text(&tip(4));
        assert!(!text.contains(" tx="), "{text}");
        assert!(text.contains(" tx_in_block=4680"), "{text}");
    }

    #[test]
    fn inverse_the_fields_read_back_from_the_line() {
        let text = update_tip_text(&tip(0x2000_0000));
        let height: u32 = text
            .split(" height=")
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .and_then(|digits| digits.parse().ok())
            .unwrap();
        assert_eq!(height, 980_470);
    }

    #[test]
    fn derived_the_date_is_the_blocks_time_in_utc() {
        let mut early = tip(1);
        early.block_time = 0;
        assert!(update_tip_text(&early).contains("date='1970-01-01T00:00:00Z'"));
    }

    fn tip_at(height: u32) -> NewTip {
        NewTip {
            height,
            ..tip(0x2000_0000)
        }
    }

    /// A background block at a multiple of 2,000 gets the prefixed line.
    #[test]
    fn passing_a_background_tip_at_a_multiple_of_the_interval_gets_the_prefixed_line() {
        let line = update_tip_text_of(&tip_at(4_000), ChainstateRole::Background).unwrap();

        assert!(
            line.starts_with("[background validation] UpdateTip: new best="),
            "{line}"
        );
        assert!(line.contains(" height=4000 "), "{line}");
    }

    /// A background block at any other height gets no line.
    #[test]
    fn breaking_a_background_tip_off_the_interval_gets_no_line() {
        for height in [1, 1_999, 2_001, 4_001, 980_470] {
            assert_eq!(
                update_tip_text_of(&tip_at(height), ChainstateRole::Background),
                None,
                "height {height}"
            );
        }
    }

    /// The active chainstate's line is the one it always wrote, at every height, the multiples of
    /// the interval included.
    #[test]
    fn neutral_the_active_chainstates_line_is_unchanged_at_every_height() {
        for height in [1, 2_000, 4_001, 980_470] {
            let tip = tip_at(height);
            assert_eq!(
                update_tip_text_of(&tip, ChainstateRole::Active),
                Some(update_tip_text(&tip)),
                "height {height}"
            );
        }
    }

    /// The same tip written by the background chainstate is the active chainstate's line behind the
    /// prefix: taking the prefix off gives it back.
    #[test]
    fn inverse_the_background_line_without_its_prefix_is_the_active_line() {
        let tip = tip_at(6_000);
        let background = update_tip_text_of(&tip, ChainstateRole::Background).unwrap();
        let active = update_tip_text_of(&tip, ChainstateRole::Active).unwrap();

        assert_eq!(
            background.strip_prefix(BACKGROUND_VALIDATION_PREFIX),
            Some(active.as_str())
        );
    }

    /// Over a history of 10,000 blocks the background chainstate writes one line every 2,000, at
    /// 2,000, 4,000,... 10,000, and the active one a line for each.
    #[test]
    fn derived_the_background_writes_one_line_per_interval() {
        let mut background_heights = Vec::new();
        let mut active_line_count = 0_usize;
        for height in 1..=10_000 {
            if update_tip_text_of(&tip_at(height), ChainstateRole::Background).is_some() {
                background_heights.push(height);
            }
            if update_tip_text_of(&tip_at(height), ChainstateRole::Active).is_some() {
                active_line_count += 1;
            }
        }

        assert_eq!(background_heights, vec![2_000, 4_000, 6_000, 8_000, 10_000]);
        assert_eq!(active_line_count, 10_000);
        assert_eq!(BACKGROUND_LOG_INTERVAL, 2_000);
    }
}
