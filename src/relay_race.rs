//! The relay race between two nodes, as an ordinary peer sees it: which one tells it of each new
//! block first, and by how much.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use bitcoin2050_primitives::BlockHash;

/// The fields of a line, in order.
const FIELD_COUNT: usize = 4;
/// The separator of a line's fields.
const FIELD_SEPARATOR: char = '\t';
/// The first character of a comment line, which the reader skips.
const COMMENT_PREFIX: char = '#';
/// The header line the probe writes first.
pub const HEADER_LINE: &str = "# node\treceived_us\tmessage\tblock_hash";
/// The first sightings remembered at once: one per new block per node, six blocks an hour on the
/// mainnet.
pub const MAX_REMEMBERED_SIGHTINGS: usize = 100_000;
/// The quantiles reported, in percent.
pub const REPORTED_PERCENTILES: [u8; 5] = [10, 25, 50, 75, 90];
/// A whole distribution, in percent.
const FULL_PERCENT: u64 = 100;

/// The message that told the probe of a new block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnnouncementKind {
    /// A `cmpctblock` pushed in high-bandwidth mode (BIP152).
    CompactBlock,
    /// A `headers` announcement (BIP130).
    Headers,
    /// An `inv` of the block.
    Inventory,
}

impl AnnouncementKind {
    /// The message's type name, as the line writes it.
    #[must_use]
    pub const fn command(self) -> &'static str {
        match self {
            AnnouncementKind::CompactBlock => "cmpctblock",
            AnnouncementKind::Headers => "headers",
            AnnouncementKind::Inventory => "inv",
        }
    }

    /// The kind of the type name `command`.
    #[must_use]
    pub fn from_command(command: &str) -> Option<AnnouncementKind> {
        match command {
            "cmpctblock" => Some(AnnouncementKind::CompactBlock),
            "headers" => Some(AnnouncementKind::Headers),
            "inv" => Some(AnnouncementKind::Inventory),
            _ => None,
        }
    }
}

/// One node's first announcement of one block to the probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    /// The node's label, given to the probe.
    pub node: String,
    /// When the probe received it, in microseconds on its monotonic clock.
    pub received_us: u64,
    /// The message that carried it.
    pub kind: AnnouncementKind,
    /// The block.
    pub block_hash: BlockHash,
}

/// Why a line does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineError {
    /// Not four tab-separated fields.
    FieldCount {
        /// The fields found.
        found: usize,
    },
    /// No label, or a label holding a tab or a line break.
    InvalidLabel,
    /// The time is not a whole number of microseconds.
    InvalidTime {
        /// The field as written.
        field: String,
    },
    /// The message is not one the probe writes.
    UnknownMessage {
        /// The field as written.
        field: String,
    },
    /// The block hash is not 64 hexadecimal digits.
    InvalidBlockHash {
        /// The field as written.
        field: String,
    },
}

impl fmt::Display for LineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LineError::FieldCount { found } => {
                write!(formatter, "{found} fields where {FIELD_COUNT} are expected")
            }
            LineError::InvalidLabel => formatter.write_str("the node's label is empty or invalid"),
            LineError::InvalidTime { field } => {
                write!(formatter, "time {field:?} is not microseconds")
            }
            LineError::UnknownMessage { field } => {
                write!(formatter, "message {field:?} is unknown")
            }
            LineError::InvalidBlockHash { field } => {
                write!(
                    formatter,
                    "block hash {field:?} is not 64 hexadecimal digits"
                )
            }
        }
    }
}

impl std::error::Error for LineError {}

/// Whether `label` can name a node in a line: not empty, no tab, no line break.
#[must_use]
pub fn is_valid_label(label: &str) -> bool {
    !label.is_empty() && !label.contains(FIELD_SEPARATOR) && !label.contains('\n')
}

impl Sighting {
    /// The line, without its line break.
    #[must_use]
    pub fn to_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}",
            self.node,
            self.received_us,
            self.kind.command(),
            self.block_hash
        )
    }

    /// Reads one line, its line break removed; `Ok(None)` for a comment or an empty line.
    ///
    /// # Errors
    ///
    /// [`LineError`]: the first field that does not read.
    pub fn parse_line(line: &str) -> Result<Option<Sighting>, LineError> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.starts_with(COMMENT_PREFIX) {
            return Ok(None);
        }
        let fields: Vec<&str> = trimmed.split(FIELD_SEPARATOR).collect();
        let [node, time, message, hash] = fields.as_slice() else {
            return Err(LineError::FieldCount {
                found: fields.len(),
            });
        };
        if !is_valid_label(node) {
            return Err(LineError::InvalidLabel);
        }
        let received_us = time
            .parse::<u64>()
            .map_err(|_not_a_number| LineError::InvalidTime {
                field: (*time).to_owned(),
            })?;
        let kind =
            AnnouncementKind::from_command(message).ok_or_else(|| LineError::UnknownMessage {
                field: (*message).to_owned(),
            })?;
        let block_hash =
            hash.parse::<BlockHash>()
                .map_err(|_not_a_hash| LineError::InvalidBlockHash {
                    field: (*hash).to_owned(),
                })?;
        Ok(Some(Sighting {
            node: (*node).to_owned(),
            received_us,
            kind,
            block_hash,
        }))
    }
}

/// The blocks each node announced already, so that only the first announcement of a block by a node
/// makes a line; at most [`MAX_REMEMBERED_SIGHTINGS`], the oldest forgotten first.
#[derive(Debug, Clone, Default)]
pub struct FirstSightings {
    seen: HashSet<(String, BlockHash)>,
    order: VecDeque<(String, BlockHash)>,
}

impl FirstSightings {
    /// Nothing seen yet.
    #[must_use]
    pub fn new() -> FirstSightings {
        FirstSightings::default()
    }

    /// Whether this is the first announcement of `block_hash` by `node`; remembers it.
    pub fn is_first(&mut self, node: &str, block_hash: BlockHash) -> bool {
        let key = (node.to_owned(), block_hash);
        if self.seen.contains(&key) {
            return false;
        }
        if self.order.len() >= MAX_REMEMBERED_SIGHTINGS
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(key.clone());
        self.order.push_back(key);
        true
    }

    /// How many first sightings are remembered.
    #[must_use]
    pub fn remembered_count(&self) -> usize {
        self.order.len()
    }
}

/// The race over many blocks, in microseconds: the other node's time minus ours, positive when ours
/// was first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaceSummary {
    /// Blocks both nodes announced.
    pub block_count: usize,
    /// Of those, the blocks ours announced first (a strictly positive lead).
    pub ours_first_count: usize,
    /// Blocks only ours announced.
    pub only_ours_count: usize,
    /// Blocks only the other announced.
    pub only_other_count: usize,
    /// The quantiles of [`REPORTED_PERCENTILES`], in that order, the median among them.
    pub quantiles_us: Vec<(u8, i64)>,
    /// The smallest lead.
    pub min_us: i64,
    /// The largest lead.
    pub max_us: i64,
    /// How often each message carried our first announcement.
    pub our_messages: Vec<(AnnouncementKind, usize)>,
    /// How often each message carried the other's first announcement.
    pub other_messages: Vec<(AnnouncementKind, usize)>,
}

/// The value at `percent` of `sorted_values` (increasing), by the nearest rank: the smallest value
/// with at least `percent` of the values at or below it. `None` for no value.
#[must_use]
pub fn nearest_rank_quantile(sorted_values: &[i64], percent: u8) -> Option<i64> {
    let value_count = u64::try_from(sorted_values.len()).ok()?;
    if value_count == 0 {
        return None;
    }
    let scaled = u64::from(percent).saturating_mul(value_count);
    let rank = scaled.div_ceil(FULL_PERCENT).max(1);
    let index = usize::try_from(rank.saturating_sub(1)).ok()?;
    sorted_values.get(index).copied()
}

/// The first sighting of each block by `node`, in the order of `sightings`.
fn first_times_of<'sightings>(
    sightings: &'sightings [Sighting],
    node: &str,
) -> HashMap<BlockHash, &'sightings Sighting> {
    let mut first_times = HashMap::new();
    for sighting in sightings {
        if sighting.node != node {
            continue;
        }
        first_times.entry(sighting.block_hash).or_insert(sighting);
    }
    first_times
}

/// How often each kind of message appears in `kinds`, in the order of the kinds.
fn message_counts(kinds: &[AnnouncementKind]) -> Vec<(AnnouncementKind, usize)> {
    let mut counts = Vec::new();
    for kind in [
        AnnouncementKind::CompactBlock,
        AnnouncementKind::Headers,
        AnnouncementKind::Inventory,
    ] {
        let count = kinds.iter().filter(|seen| **seen == kind).count();
        counts.push((kind, count));
    }
    counts
}

/// The race between `ours` and `other` over `sightings` (module documentation); `None` when no
/// block was announced by both.
#[must_use]
pub fn summarize(sightings: &[Sighting], ours: &str, other: &str) -> Option<RaceSummary> {
    let our_times = first_times_of(sightings, ours);
    let other_times = first_times_of(sightings, other);
    let mut leads_us = Vec::new();
    let mut our_kinds = Vec::new();
    let mut other_kinds = Vec::new();
    for (block_hash, our_sighting) in &our_times {
        let Some(other_sighting) = other_times.get(block_hash) else {
            continue;
        };
        let our_time = i64::try_from(our_sighting.received_us).ok()?;
        let other_time = i64::try_from(other_sighting.received_us).ok()?;
        leads_us.push(other_time.saturating_sub(our_time));
        our_kinds.push(our_sighting.kind);
        other_kinds.push(other_sighting.kind);
    }
    leads_us.sort_unstable();
    let min_us = *leads_us.first()?;
    let max_us = *leads_us.last()?;
    let mut quantiles_us = Vec::new();
    for percent in REPORTED_PERCENTILES {
        quantiles_us.push((percent, nearest_rank_quantile(&leads_us, percent)?));
    }
    let block_count = leads_us.len();
    Some(RaceSummary {
        block_count,
        ours_first_count: leads_us.iter().filter(|lead| **lead > 0).count(),
        only_ours_count: our_times.len().saturating_sub(block_count),
        only_other_count: other_times.len().saturating_sub(block_count),
        quantiles_us,
        min_us,
        max_us,
        our_messages: message_counts(&our_kinds),
        other_messages: message_counts(&other_kinds),
    })
}

/// The summary as the probe prints it, `ours` and `other` naming the nodes.
#[must_use]
pub fn summary_text(summary: &RaceSummary, ours: &str, other: &str) -> String {
    let counts_line = format!(
        "blocks announced by both: {}; {ours} first: {}; only {ours}: {}; only {other}: {}\n",
        summary.block_count,
        summary.ours_first_count,
        summary.only_ours_count,
        summary.only_other_count
    );
    let mut quantile_parts = Vec::with_capacity(summary.quantiles_us.len());
    for (percent, value_us) in &summary.quantiles_us {
        quantile_parts.push(format!("p{percent} {value_us}"));
    }
    let lead_line = format!(
        "lead of {ours} ({other}'s time minus {ours}'s), microseconds: min {}, {}, max {}\n",
        summary.min_us,
        quantile_parts.join(", "),
        summary.max_us
    );
    let our_line = messages_line(ours, &summary.our_messages);
    let other_line = messages_line(other, &summary.other_messages);
    [counts_line, lead_line, our_line, other_line].concat()
}

/// The line of how often each message carried `label`'s first announcements.
fn messages_line(label: &str, counts: &[(AnnouncementKind, usize)]) -> String {
    let mut parts = Vec::with_capacity(counts.len());
    for (kind, count) in counts {
        parts.push(format!("{} {count}", kind.command()));
    }
    format!("{label}'s first announcements: {}\n", parts.join(" "))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{
        AnnouncementKind, FirstSightings, HEADER_LINE, LineError, MAX_REMEMBERED_SIGHTINGS,
        Sighting, nearest_rank_quantile, summarize, summary_text,
    };

    fn block(number: u32) -> BlockHash {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&number.to_le_bytes());
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    fn sighting(node: &str, received_us: u64, number: u32) -> Sighting {
        Sighting {
            node: node.to_owned(),
            received_us,
            kind: AnnouncementKind::CompactBlock,
            block_hash: block(number),
        }
    }

    /// A line written reads back as the same sighting; comments and empty lines are skipped.
    #[test]
    fn passing_a_line_reads_back_as_its_sighting() {
        let written = Sighting {
            kind: AnnouncementKind::Headers,
            ..sighting("ours", 1_234_567, 9)
        };

        let line = written.to_line();

        assert_eq!(Sighting::parse_line(&line), Ok(Some(written)));
        assert_eq!(Sighting::parse_line(HEADER_LINE), Ok(None));
        assert_eq!(Sighting::parse_line(""), Ok(None));
    }

    /// Each malformed field is refused with its own reason.
    #[test]
    fn breaking_malformed_lines_are_refused_with_their_reason() {
        let hash = block(1).to_string();

        assert_eq!(
            Sighting::parse_line("ours\t12\tcmpctblock"),
            Err(LineError::FieldCount { found: 3 })
        );
        assert_eq!(
            Sighting::parse_line(&format!("\t12\tinv\t{hash}")),
            Err(LineError::InvalidLabel)
        );
        assert_eq!(
            Sighting::parse_line(&format!("ours\t-3\tinv\t{hash}")),
            Err(LineError::InvalidTime {
                field: "-3".to_owned()
            })
        );
        assert_eq!(
            Sighting::parse_line(&format!("ours\t3\tblock\t{hash}")),
            Err(LineError::UnknownMessage {
                field: "block".to_owned()
            })
        );
        assert_eq!(
            Sighting::parse_line("ours\t3\tinv\tzz"),
            Err(LineError::InvalidBlockHash {
                field: "zz".to_owned()
            })
        );
    }

    /// A block announced again by the same node makes no second line; another node's first
    /// announcement of it still does.
    #[test]
    fn neutral_a_repeated_announcement_is_not_a_first_sighting() {
        let mut first_sightings = FirstSightings::new();

        assert!(first_sightings.is_first("ours", block(1)));
        assert!(!first_sightings.is_first("ours", block(1)));
        assert!(first_sightings.is_first("theirs", block(1)));
        assert_eq!(first_sightings.remembered_count(), 2);
    }

    /// The lead is the other node's time minus ours: positive when ours was first, negative when
    /// the other was; blocks seen by one node only are counted apart.
    #[test]
    fn inverse_the_lead_changes_sign_with_the_first_node() {
        let sightings = vec![
            sighting("ours", 1_000, 1),
            sighting("theirs", 1_300, 1),
            sighting("theirs", 2_000, 2),
            sighting("ours", 2_500, 2),
            sighting("ours", 3_000, 3),
        ];

        let summary = summarize(&sightings, "ours", "theirs").unwrap();
        let mirrored = summarize(&sightings, "theirs", "ours").unwrap();

        assert_eq!(summary.block_count, 2);
        assert_eq!((summary.min_us, summary.max_us), (-500, 300));
        assert_eq!(summary.ours_first_count, 1);
        assert_eq!(summary.only_ours_count, 1);
        assert_eq!((mirrored.min_us, mirrored.max_us), (-300, 500));
        assert_eq!(mirrored.only_other_count, 1);
    }

    /// The nearest-rank quantiles of 1..=10 are the textbook ones, the median the fifth value;
    /// nothing has no quantile; the summary text names both nodes and each quantile.
    #[test]
    fn derived_quantiles_follow_the_nearest_rank_and_the_text_names_them() {
        let values: Vec<i64> = (1..=10).collect();

        assert_eq!(nearest_rank_quantile(&values, 50), Some(5));
        assert_eq!(nearest_rank_quantile(&values, 90), Some(9));
        assert_eq!(nearest_rank_quantile(&values, 10), Some(1));
        assert_eq!(nearest_rank_quantile(&values, 100), Some(10));
        assert_eq!(nearest_rank_quantile(&[], 50), None);
        let sightings = vec![sighting("ours", 10, 1), sighting("theirs", 25, 1)];
        let summary = summarize(&sightings, "ours", "theirs").unwrap();
        let text = summary_text(&summary, "ours", "theirs");
        assert!(text.contains("p50 15"));
        assert!(text.contains("ours's first announcements: cmpctblock 1 headers 0 inv 0"));
    }

    /// The memory of first sightings is bounded: past the bound the oldest is forgotten and would
    /// make a line again.
    #[test]
    fn derived_the_first_sightings_are_bounded() {
        let mut first_sightings = FirstSightings::new();
        let bound = u32::try_from(MAX_REMEMBERED_SIGHTINGS).unwrap();
        for number in 0..=bound {
            first_sightings.is_first("ours", block(number));
        }

        assert_eq!(first_sightings.remembered_count(), MAX_REMEMBERED_SIGHTINGS);
        assert!(first_sightings.is_first("ours", block(0)));
    }
}
