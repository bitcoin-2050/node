//! `getdeploymentinfo`, and the REST `deploymentinfo` path that serves it.

use bitcoin2050_block_template::versionbits::{
    Bip9Deployment, DeploymentStart, VERSION_BITS_TOP_BITS,
};
use bitcoin2050_primitives::{BlockHash, Hash256};

use super::require_tip;
use crate::chain::ChainName;
use crate::deployment_options::start_time_of;
use crate::mining::parameters::enabled_deployment_of;
use crate::rpc::answers::{Answer, list, map, number, object, text};
use crate::rpc::json::{Json, JsonObject, reversed_hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::DEPLOYMENT;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{ChainEntry, PublishedChain};

/// The top three bits a signalling version carries.
const VERSION_BITS_TOP_MASK: u32 = 0xe000_0000;
/// The script flags a block can carry, by name.
const CHECKLOCKTIMEVERIFY: &str = "CHECKLOCKTIMEVERIFY";
const CHECKSEQUENCEVERIFY: &str = "CHECKSEQUENCEVERIFY";
const DERSIG: &str = "DERSIG";
const NULLDUMMY: &str = "NULLDUMMY";
const P2SH: &str = "P2SH";
const TAPROOT: &str = "TAPROOT";
const WITNESS: &str = "WITNESS";
/// The mainnet blocks the node exempts from P2SH, then from taproot: the first gets no flag, the
/// second P2SH and WITNESS only.
const BIP16_EXCEPTION_BLOCK: &str =
    "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22";
const TAPROOT_EXCEPTION_BLOCK: &str =
    "0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad";

const GETDEPLOYMENTINFO_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "blockhash",
    ParamType::Hex,
    "The block after which the rules are looked at.",
)
.or_else_told("the last block")];

const GETDEPLOYMENTINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("hash", "Its own hash."),
        number("height", "Its height in the chain."),
        list(
            "script_flags",
            &[text("", "")],
            "The rules that the scripts of the block are judged by.",
        ),
        map(
            "deployments",
            &object("", &[&DEPLOYMENT], ""),
            "Each change of the rules, by its name.",
        ),
    ]],
    "",
)];

/// The deployment methods.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "getdeploymentinfo",
    category: Category::Blockchain,
    params: &GETDEPLOYMENTINFO_PARAMS,
    answers: GETDEPLOYMENTINFO_ANSWERS,
    summary: "Tells how far each change of the rules is.",
    handler: getdeploymentinfo,
}];

fn getdeploymentinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let tip = require_tip(scope.context)?;
    let entry = match scope.params.get(0) {
        None | Some(serde_json::Value::Null) => tip,
        Some(_) => {
            let hash_bytes = scope.params.hash(0, "blockhash")?;
            let block_hash = BlockHash::from_hash(Hash256::from_bytes(hash_bytes));
            scope.context.chain.entry_of(&block_hash).ok_or_else(|| {
                RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block not found")
            })?
        }
    };
    Ok(deployment_info_json(&scope.context.chain, &entry))
}

/// The answer of `getdeploymentinfo` at `entry`: its hash, height, script flags and deployments.
#[must_use]
pub fn deployment_info_json(chain: &PublishedChain, entry: &ChainEntry) -> Json {
    let mut info = JsonObject::new();
    let hash_text = reversed_hex_string(entry.block_hash.as_hash().as_bytes());
    info.push("hash", Json::String(hash_text));
    info.push("height", Json::unsigned(u64::from(entry.height)));
    let flags = block_script_flags(chain.chain(), entry)
        .into_iter()
        .map(Json::string)
        .collect();
    info.push("script_flags", Json::Array(flags));
    info.push("deployments", Json::Object(deployments_json(chain, entry)));
    Json::Object(info)
}

/// A buried deployment: its name and the height its rules start at.
struct BuriedDeployment {
    name: &'static str,
    height: u32,
}

/// The buried deployments, in order.
fn buried_deployments(chain: ChainName) -> [BuriedDeployment; 5] {
    let network = chain.parameters().consensus();
    let segwit_height = chain.parameters().segwit_height().value();
    [
        BuriedDeployment {
            name: "bip34",
            height: network.bip34_height().value(),
        },
        BuriedDeployment {
            name: "bip66",
            height: network.bip66_height().value(),
        },
        BuriedDeployment {
            name: "bip65",
            height: network.bip65_height().value(),
        },
        BuriedDeployment {
            name: "csv",
            height: network.csv_height().value(),
        },
        BuriedDeployment {
            name: "segwit",
            height: segwit_height,
        },
    ]
}

/// The deployments object: each buried one, then `testdummy` where it is enabled.
fn deployments_json(chain: &PublishedChain, entry: &ChainEntry) -> JsonObject {
    let mut deployments = JsonObject::new();
    for buried in buried_deployments(chain.chain()) {
        let mut description = JsonObject::new();
        description.push("type", Json::string("buried"));
        let is_active_after = entry.height.saturating_add(1) >= buried.height;
        description.push("active", Json::Bool(is_active_after));
        description.push("height", Json::unsigned(u64::from(buried.height)));
        deployments.push(buried.name, Json::Object(description));
    }
    if let Some(deployment) = enabled_deployment_of(chain.chain()) {
        let description = bip9_json(chain, entry, &deployment);
        deployments.push(deployment.name, Json::Object(description));
    }
    deployments
}

/// The script flags at `entry`, named in order.
fn block_script_flags(chain: ChainName, entry: &ChainEntry) -> Vec<&'static str> {
    let hash_text = entry.block_hash.as_hash().to_display_hex();
    let is_mainnet = chain == ChainName::Mainnet;
    let mut flags: Vec<&'static str> = match (is_mainnet, hash_text.as_str()) {
        (true, BIP16_EXCEPTION_BLOCK) => Vec::new(),
        (true, TAPROOT_EXCEPTION_BLOCK) => vec![P2SH, WITNESS],
        _ => vec![P2SH, WITNESS, TAPROOT],
    };
    let buried = buried_deployments(chain);
    let flag_of_deployment = [
        ("bip66", DERSIG),
        ("bip65", CHECKLOCKTIMEVERIFY),
        ("csv", CHECKSEQUENCEVERIFY),
        ("segwit", NULLDUMMY),
    ];
    for (name, flag) in flag_of_deployment {
        let is_active_at = buried
            .iter()
            .any(|deployment| deployment.name == name && entry.height >= deployment.height);
        if is_active_at {
            flags.push(flag);
        }
    }
    flags.sort_unstable();
    flags
}

/// A deployment's state for the block after a given one (`ThresholdState`), named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThresholdState {
    Defined,
    Started,
    LockedIn,
    Active,
    Failed,
}

impl ThresholdState {
    const fn name(self) -> &'static str {
        match self {
            ThresholdState::Defined => "defined",
            ThresholdState::Started => "started",
            ThresholdState::LockedIn => "locked_in",
            ThresholdState::Active => "active",
            ThresholdState::Failed => "failed",
        }
    }
}

/// A BIP9 deployment, described.
fn bip9_json(
    chain: &PublishedChain,
    entry: &ChainEntry,
    deployment: &Bip9Deployment,
) -> JsonObject {
    let parent = parent_of(chain, entry);
    let current_state = state_after(chain, parent.as_ref(), deployment);
    let next_state = state_after(chain, Some(entry), deployment);
    let since_height = state_since_height(chain, parent.as_ref(), deployment);
    let has_signal = matches!(
        current_state,
        ThresholdState::Started | ThresholdState::LockedIn
    );
    let mut bip9 = JsonObject::new();
    if has_signal {
        bip9.push("bit", Json::unsigned(u64::from(deployment.bit)));
    }
    bip9.push("start_time", Json::signed(start_time_of(deployment.start)));
    bip9.push("timeout", Json::signed(deployment.timeout_median_time));
    bip9.push(
        "min_activation_height",
        Json::unsigned(u64::from(deployment.min_activation_height)),
    );
    bip9.push("status", Json::string(current_state.name()));
    bip9.push("since", Json::unsigned(u64::from(since_height)));
    bip9.push("status_next", Json::string(next_state.name()));
    if has_signal {
        push_signal_statistics(&mut bip9, chain, entry, deployment, current_state);
    }
    let active_since = match (current_state, next_state) {
        (ThresholdState::Active, _) => Some(since_height),
        (_, ThresholdState::Active) => Some(entry.height.saturating_add(1)),
        _ => None,
    };
    let mut description = JsonObject::new();
    description.push("type", Json::string("bip9"));
    if let Some(height) = active_since {
        description.push("height", Json::unsigned(u64::from(height)));
    }
    let is_active = active_since.is_some_and(|height| height <= entry.height.saturating_add(1));
    description.push("active", Json::Bool(is_active));
    description.push("bip9", Json::Object(bip9));
    description
}

/// The statistics of the period `entry` is in, and its signalling blocks as `#` and `-`; locked in,
/// no threshold nor possibility.
fn push_signal_statistics(
    bip9: &mut JsonObject,
    chain: &PublishedChain,
    entry: &ChainEntry,
    deployment: &Bip9Deployment,
    current_state: ThresholdState,
) {
    let blocks_in_period = (entry.height % deployment.period_blocks).saturating_add(1);
    let mut signalling = vec![false; usize::try_from(blocks_in_period).unwrap_or(0)];
    let mut current = Some(*entry);
    for slot in signalling.iter_mut().rev() {
        let Some(block) = current else {
            break;
        };
        *slot = signals(&block, deployment);
        current = parent_of(chain, &block);
    }
    let count = signalling
        .iter()
        .filter(|is_signalling| **is_signalling)
        .count();
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    let mut statistics = JsonObject::new();
    statistics.push(
        "period",
        Json::unsigned(u64::from(deployment.period_blocks)),
    );
    statistics.push("elapsed", Json::unsigned(u64::from(blocks_in_period)));
    statistics.push("count", Json::unsigned(u64::from(count)));
    if current_state == ThresholdState::Started {
        let missed = blocks_in_period.saturating_sub(count);
        let spare = deployment
            .period_blocks
            .saturating_sub(deployment.threshold_blocks);
        statistics.push(
            "threshold",
            Json::unsigned(u64::from(deployment.threshold_blocks)),
        );
        statistics.push("possible", Json::Bool(spare >= missed));
    }
    bip9.push("statistics", Json::Object(statistics));
    let marks: String = signalling
        .iter()
        .map(|is_signalling| if *is_signalling { '#' } else { '-' })
        .collect();
    bip9.push("signalling", Json::String(marks));
}

/// Whether a block signals for `deployment`.
fn signals(entry: &ChainEntry, deployment: &Bip9Deployment) -> bool {
    let version_bits = entry.header.version.cast_unsigned();
    let top_bits = VERSION_BITS_TOP_BITS.cast_unsigned();
    let mask = deployment.mask().cast_unsigned();
    (version_bits & VERSION_BITS_TOP_MASK) == top_bits && (version_bits & mask) != 0
}

/// The block before `entry`, none for the genesis block.
fn parent_of(chain: &PublishedChain, entry: &ChainEntry) -> Option<ChainEntry> {
    let parent_height = entry.height.checked_sub(1)?;
    chain.ancestor_at(entry, parent_height)
}

/// The last block of the period before the one after `previous`: `previous` itself when it ends a
/// period.
fn period_end_at_or_before(
    chain: &PublishedChain,
    previous: &ChainEntry,
    period_blocks: u32,
) -> Option<ChainEntry> {
    let blocks_after_end = previous.height.saturating_add(1) % period_blocks;
    let end_height = previous.height.checked_sub(blocks_after_end)?;
    chain.ancestor_at(previous, end_height)
}

/// The state of the block after `previous`, walked from the genesis block's period, one period at a
/// time.
fn state_after(
    chain: &PublishedChain,
    previous: Option<&ChainEntry>,
    deployment: &Bip9Deployment,
) -> ThresholdState {
    let start_time = match deployment.start {
        DeploymentStart::AtMedianTime(start_time) => start_time,
        DeploymentStart::Never => return ThresholdState::Failed,
        DeploymentStart::BeforeTheFirstBlock => return ThresholdState::Active,
    };
    let mut period_ends = Vec::new();
    let mut current =
        previous.and_then(|block| period_end_at_or_before(chain, block, deployment.period_blocks));
    while let Some(period_end) = current {
        if i64::from(chain.median_time_past(&period_end)) < start_time {
            break;
        }
        current = period_end
            .height
            .checked_sub(deployment.period_blocks)
            .and_then(|height| chain.ancestor_at(&period_end, height));
        period_ends.push(period_end);
    }
    let mut state = ThresholdState::Defined;
    for period_end in period_ends.iter().rev() {
        state = next_threshold_state(chain, state, period_end, deployment, start_time);
    }
    state
}

/// One step of the state machine at the end of a period.
fn next_threshold_state(
    chain: &PublishedChain,
    state: ThresholdState,
    period_end: &ChainEntry,
    deployment: &Bip9Deployment,
    start_time: i64,
) -> ThresholdState {
    let median_time = i64::from(chain.median_time_past(period_end));
    match state {
        ThresholdState::Defined if median_time >= start_time => ThresholdState::Started,
        ThresholdState::Started => {
            let count = signalling_count_in_period(chain, period_end, deployment);
            if count >= deployment.threshold_blocks {
                return ThresholdState::LockedIn;
            }
            if median_time >= deployment.timeout_median_time {
                return ThresholdState::Failed;
            }
            ThresholdState::Started
        }
        ThresholdState::LockedIn
            if period_end.height.saturating_add(1) >= deployment.min_activation_height =>
        {
            ThresholdState::Active
        }
        ThresholdState::Defined
        | ThresholdState::LockedIn
        | ThresholdState::Active
        | ThresholdState::Failed => state,
    }
}

/// The signalling blocks of the period ending at `period_end`.
fn signalling_count_in_period(
    chain: &PublishedChain,
    period_end: &ChainEntry,
    deployment: &Bip9Deployment,
) -> u32 {
    let mut count: u32 = 0;
    let mut current = Some(*period_end);
    for _ in 0..deployment.period_blocks {
        let Some(block) = current else {
            break;
        };
        if signals(&block, deployment) {
            count = count.saturating_add(1);
        }
        current = parent_of(chain, &block);
    }
    count
}

/// The first height of the run of periods in the state of the block after `previous`; 0 when
/// defined.
fn state_since_height(
    chain: &PublishedChain,
    previous: Option<&ChainEntry>,
    deployment: &Bip9Deployment,
) -> u32 {
    let initial_state = state_after(chain, previous, deployment);
    let has_a_start_time = matches!(deployment.start, DeploymentStart::AtMedianTime(_));
    if initial_state == ThresholdState::Defined || !has_a_start_time {
        return 0;
    }
    let Some(previous) = previous else {
        return 0;
    };
    let Some(mut period_end) = period_end_at_or_before(chain, previous, deployment.period_blocks)
    else {
        return 0;
    };
    loop {
        let earlier = period_end
            .height
            .checked_sub(deployment.period_blocks)
            .and_then(|height| chain.ancestor_at(&period_end, height));
        let Some(earlier) = earlier else {
            break;
        };
        if state_after(chain, Some(&earlier), deployment) != initial_state {
            break;
        }
        period_end = earlier;
    }
    period_end.height.saturating_add(1)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_block_template::versionbits::REGTEST_TEST_DUMMY;
    use bitcoin2050_primitives::{BlockHeader, MerkleRoot};

    use super::*;
    use crate::chain_work::ChainWork;
    use crate::services::chain_view::ChainPlace;

    /// A version that signals `testdummy` (bit 28 under the top bits).
    const SIGNALLING_VERSION: i32 = 0x3000_0000;
    /// A version that signals nothing.
    const PLAIN_VERSION: i32 = 0x2000_0000;

    /// A regtest chain of `count` blocks, those from `first_signalling_height` on signalling, ten
    /// minutes apart.
    fn chain_of(count: u32, first_signalling_height: u32) -> PublishedChain {
        let mut entries = Vec::new();
        let mut previous = BlockHash::from_hash(Hash256::ZERO);
        for height in 0..count {
            let version = if height >= first_signalling_height {
                SIGNALLING_VERSION
            } else {
                PLAIN_VERSION
            };
            let header = BlockHeader {
                version,
                previous_block_hash: previous,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_296_688_602 + height * 600,
                bits: 0x207f_ffff,
                nonce: height,
            };
            previous = header.block_hash();
            entries.push(ChainEntry {
                block_hash: header.block_hash(),
                header,
                height,
                chain_work: ChainWork::from_u128(u128::from(height) + 1),
                transaction_count: 1,
                block_position: None,
                undo_position: None,
                place: ChainPlace::Active,
            });
        }
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&entries, Vec::new());
        chain
    }

    fn testdummy_at(chain: &PublishedChain, height: u32) -> JsonObject {
        let entry = chain.active_at(height).unwrap();
        bip9_json(chain, &entry, &REGTEST_TEST_DUMMY)
    }

    fn compact(object: JsonObject) -> String {
        Json::Object(object).to_compact_string()
    }

    /// Every block signalling: started after the first period, locked in after the second, active
    /// after the third.
    #[test]
    fn passing_a_signalling_chain_locks_in_then_activates() {
        let chain = chain_of(450, 0);
        assert!(
            compact(testdummy_at(&chain, 200))
                .contains(r#""status":"started","since":144,"status_next":"started""#)
        );
        assert!(compact(testdummy_at(&chain, 299)).contains(r#""status":"locked_in","since":288"#));
        let active = compact(testdummy_at(&chain, 440));
        assert!(
            active.starts_with(r#"{"type":"bip9","height":432,"active":true"#),
            "{active}"
        );
        assert!(
            active.contains(r#""status":"active","since":432"#),
            "{active}"
        );
    }

    /// Too few signals in a period: still started, and `possible` turns false once the blocks
    /// missed exceed the period's slack.
    #[test]
    fn breaking_too_few_signals_never_lock_in() {
        let chain = chain_of(400, 1_000);
        let late = compact(testdummy_at(&chain, 288 + 20));
        assert!(late.contains(r#""status":"started""#), "{late}");
        assert!(
            late.contains(r#""threshold":108,"possible":true"#),
            "{late}"
        );
        let hopeless = compact(testdummy_at(&chain, 288 + 40));
        assert!(
            hopeless.contains(r#""elapsed":41,"count":0,"threshold":108,"possible":false"#),
            "{hopeless}"
        );
    }

    /// Before the first period ends, `testdummy` is defined, with no statistics; the buried
    /// deployments are active one block before their height.
    #[test]
    fn neutral_the_first_period_is_defined_without_statistics() {
        let chain = chain_of(100, 0);
        let entry = chain.active_at(0).unwrap();
        let info = deployment_info_json(&chain, &entry).to_compact_string();
        assert!(
            info.contains(r#""bip34":{"type":"buried","active":true,"height":1}"#),
            "{info}"
        );
        let defined = compact(testdummy_at(&chain, 50));
        assert_eq!(
            defined,
            r#"{"type":"bip9","active":false,"bip9":{"start_time":0,"timeout":9223372036854775807,"min_activation_height":0,"status":"defined","since":0,"status_next":"defined"}}"#
        );
    }

    /// Locked in at the end of a period: `status_next` already says active, and the deployment's
    /// height is the next block's.
    #[test]
    fn inverse_the_last_locked_in_block_announces_the_activation() {
        let chain = chain_of(450, 0);
        let last_locked_in = compact(testdummy_at(&chain, 431));
        assert!(
            last_locked_in.starts_with(r#"{"type":"bip9","height":432,"active":true"#),
            "{last_locked_in}"
        );
        assert!(
            last_locked_in.contains(r#""status":"locked_in","since":288,"status_next":"active""#),
            "{last_locked_in}"
        );
    }

    /// The statistics count the period's signalling blocks and draw them; the script flags are
    /// named in the sorted order; only regtest lists `testdummy`.
    #[test]
    fn derived_statistics_flags_and_listed_deployments_are_as_expected() {
        let chain = chain_of(160, 150);
        let started = compact(testdummy_at(&chain, 155));
        assert!(started.contains(r#""elapsed":12,"count":6"#), "{started}");
        assert!(
            started.contains(r#""signalling":"------######""#),
            "{started}"
        );
        let entry = chain.active_at(10).unwrap();
        assert_eq!(
            block_script_flags(ChainName::Regtest, &entry),
            vec![
                CHECKLOCKTIMEVERIFY,
                CHECKSEQUENCEVERIFY,
                DERSIG,
                NULLDUMMY,
                P2SH,
                TAPROOT,
                WITNESS
            ]
        );
        assert_eq!(enabled_deployment_of(ChainName::Mainnet), None);
    }
}
