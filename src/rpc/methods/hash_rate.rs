//! `getnetworkhashps`: how many hashes a second the network makes, guessed from the blocks it finds.

use super::require_tip;
use crate::header_rules::network_parameters_of;
use crate::rpc::answers::number;
use crate::rpc::json::Json;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{ChainEntry, PublishedChain};

/// The blocks looked back at, unless the caller says how many.
pub(crate) const DEFAULT_LOOKUP_BLOCKS: u32 = 120;
/// What the caller writes for the blocks since the target last changed, or for the tip.
const SINCE_THE_LAST_CHANGE: i64 = -1;
const AT_THE_TIP: i64 = -1;

const GETNETWORKHASHPS_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "nblocks",
        ParamType::Number,
        "Over how many blocks; -1 for those since the difficulty last changed.",
    )
    .or_value("120"),
    ParamSpec::optional(
        "height",
        ParamType::Number,
        "The height at which to measure; -1 for now.",
    )
    .or_value("-1"),
];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "getnetworkhashps",
    category: Category::Mining,
    params: &GETNETWORKHASHPS_PARAMS,
    answers: &[number(
        "",
        "How many hashes the network calculates each second.",
    )],
    summary: "Estimates how many hashes the whole network calculates each second.",
    handler: getnetworkhashps,
}];

fn getnetworkhashps(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let lookup = scope
        .params
        .integer_or(0, i64::from(DEFAULT_LOOKUP_BLOCKS))?;
    let height = scope.params.integer_or(1, AT_THE_TIP)?;
    if lookup < SINCE_THE_LAST_CHANGE || lookup == 0 {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid nblocks. Must be a positive number or -1.",
        ));
    }
    let last = last_block_of(scope, height)?;
    let lookup_blocks = match u32::try_from(lookup) {
        Ok(asked) => asked,
        Err(_since_the_last_change) => {
            let network = network_parameters_of(scope.context.chain_name());
            let interval_blocks = network.difficulty_adjustment_interval_blocks();
            (last.height % interval_blocks).saturating_add(1)
        }
    };
    Ok(hashes_per_second(
        &scope.context.chain,
        &last,
        lookup_blocks,
    ))
}

/// The active block at `height`, or the tip.
fn last_block_of(scope: &CallScope<'_>, height: i64) -> Result<ChainEntry, RpcError> {
    if height == AT_THE_TIP {
        return require_tip(scope.context);
    }
    u32::try_from(height)
        .ok()
        .and_then(|height| scope.context.chain.active_at(height))
        .ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Block does not exist at specified height",
            )
        })
}

/// The work of the `lookup_blocks` blocks up to `last`, over the time they span.
pub(crate) fn hashes_per_second(
    chain: &PublishedChain,
    last: &ChainEntry,
    lookup_blocks: u32,
) -> Json {
    let mut minimum_time = last.header.time;
    let mut maximum_time = last.header.time;
    let mut oldest = *last;
    for height in (last.height.saturating_sub(lookup_blocks)..last.height).rev() {
        let Some(entry) = chain.active_at(height) else {
            break;
        };
        minimum_time = minimum_time.min(entry.header.time);
        maximum_time = maximum_time.max(entry.header.time);
        oldest = entry;
    }
    if minimum_time == maximum_time {
        return Json::unsigned(0);
    }
    let work_difference = last
        .chain_work
        .as_u128()
        .saturating_sub(oldest.chain_work.as_u128());
    #[expect(clippy::cast_precision_loss, reason = "a rate is an estimate")]
    let rate = work_difference as f64 / f64::from(maximum_time - minimum_time);
    Json::real(rate)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHeader, MerkleRoot};
    use serde_json::{Value, json};

    use super::*;
    use crate::chain::ChainName;
    use crate::chain_work::ChainWork;
    use crate::rpc::context::RpcContext;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;
    use crate::services::chain_view::ChainPlace;

    /// The work of a block in these tests, and the seconds between two of them.
    const WORK_OF_A_BLOCK: u32 = 600;
    const SPACING_SECONDS: u32 = 10;

    /// A context on `block_count` blocks after the genesis block.
    fn context_of(block_count: u32) -> RpcContext {
        context_spaced(&vec![
            SPACING_SECONDS;
            usize::try_from(block_count).unwrap()
        ])
    }

    /// A context on one block for each of `spacings`, the seconds since the one before.
    fn context_spaced(spacings: &[u32]) -> RpcContext {
        let context = RpcContext::for_tests();
        let mut previous = context.chain.tip().unwrap();
        for (height, spacing_seconds) in (1..).zip(spacings) {
            let header = BlockHeader {
                version: 4,
                previous_block_hash: previous.block_hash,
                merkle_root: MerkleRoot::from_hash(*previous.block_hash.as_hash()),
                time: previous.header.time + spacing_seconds,
                bits: 0x207f_ffff,
                nonce: height,
            };
            previous = ChainEntry {
                block_hash: header.block_hash(),
                header,
                height,
                chain_work: ChainWork::from_u128(
                    previous.chain_work.as_u128() + u128::from(WORK_OF_A_BLOCK),
                ),
                transaction_count: 1,
                block_position: None,
                undo_position: None,
                place: ChainPlace::Active,
            };
            context.chain.push_active(previous);
        }
        context
    }

    fn rate(context: &RpcContext, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: "getnetworkhashps".to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    #[test]
    fn passing_the_rate_is_the_work_over_the_time() {
        let context = context_of(5);

        assert_eq!(rate(&context, json!([2])), Ok(Json::unsigned(60)));
        assert_eq!(rate(&context, json!([])), Ok(Json::unsigned(60)));
        assert_eq!(rate(&context, json!([120, 3])), Ok(Json::unsigned(60)));
    }

    #[test]
    fn breaking_no_block_to_look_at_is_refused() {
        let context = context_of(2);
        let refused = |message| Err(RpcError::new(RpcErrorCode::InvalidParameter, message));

        let wrong_lookup = "Invalid nblocks. Must be a positive number or -1.";
        assert_eq!(rate(&context, json!([0])), refused(wrong_lookup));
        assert_eq!(rate(&context, json!([-2])), refused(wrong_lookup));
        let wrong_height = "Block does not exist at specified height";
        assert_eq!(rate(&context, json!([1, 3])), refused(wrong_height));
        assert_eq!(rate(&context, json!([1, -2])), refused(wrong_height));
    }

    #[test]
    fn neutral_the_genesis_block_has_no_rate() {
        let context = context_of(2);

        assert_eq!(rate(&context, json!([120, 0])), Ok(Json::unsigned(0)));
    }

    /// `getmininginfo` gives the same number as the default call.
    #[test]
    fn inverse_the_mining_information_gives_the_same_rate() {
        let context = context_of(4);
        let call = RpcCall {
            call_id: None,
            method: "getmininginfo".to_owned(),
            params: json!([]),
            version: JsonRpcVersion::Legacy,
        };
        let information = MethodTable::standard().execute(&context, &call).unwrap();

        let Json::Object(information) = information else {
            panic!("an object");
        };
        assert_eq!(
            information.get("networkhashps").cloned(),
            rate(&context, json!([])).ok()
        );
    }

    /// Between blocks that all come at the same pace, one block more or less makes no difference.
    #[test]
    fn derived_every_block_asked_counts_in_the_rate() {
        let context = context_spaced(&[10, 10, 30]);

        assert_eq!(rate(&context, json!([1])), Ok(Json::unsigned(20)));
        assert_eq!(rate(&context, json!([2])), Ok(Json::unsigned(30)));
        assert_eq!(rate(&context, json!([3])), Ok(Json::unsigned(36)));
    }

    #[test]
    fn derived_since_the_last_change_counts_from_the_first_block_of_the_period() {
        let context = context_of(3);
        let network = network_parameters_of(ChainName::Regtest);
        assert!(network.difficulty_adjustment_interval_blocks().get() > 3);

        assert_eq!(
            rate(&context, json!([-1, 3])),
            rate(&context, json!([3, 3]))
        );
    }
}
