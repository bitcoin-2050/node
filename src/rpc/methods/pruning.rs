//! `pruneblockchain`: the checks on the height asked, then the follower prunes
//! ([`LocalRequest::PruneBlockchain`]) and the height of the last block pruned comes back.

use super::{require_tip, warmup_of};
use crate::rpc::answers::number;
use crate::rpc::json::Json;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::{LocalRequest, PruneRefusal};
use crate::wallet::unread_blocks::let_go_of_the_blocks_read;

/// A height above it is a block time, not a height: a billion seconds is September 2001.
const LARGEST_HEIGHT_PARAMETER: i32 = 1_000_000_000;
/// Blocks within two hours before the time asked may still be pruned, since block times are not
/// ordered.
const TIMESTAMP_WINDOW_SECONDS: i64 = 2 * 60 * 60;
/// What `pruneblockchain` answers when nothing is pruned.
const NOTHING_PRUNED: i64 = -1;

const PRUNEBLOCKCHAIN_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "height",
    ParamType::Number,
    "The block height to prune up to, or a block time above a billion seconds.",
)];

/// The pruning methods.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "pruneblockchain",
    category: Category::Blockchain,
    params: &PRUNEBLOCKCHAIN_PARAMS,
    answers: &[number("", "The last block deleted.")],
    summary: "Prunes the block files up to a height, on a node started with -prune.",
    handler: pruneblockchain,
}];

fn pruneblockchain(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    if scope.context.chain.prune_mode().is_none() {
        return Err(refusal_error(&PruneRefusal::NotPruneMode));
    }
    require_tip(scope.context)?;
    let height = height_asked(scope)?;
    if let Some(wallets) = &scope.context.wallets {
        let_go_of_the_blocks_read(wallets, &scope.context.chain);
    }
    let answer = scope
        .context
        .requests
        .ask(|reply| LocalRequest::PruneBlockchain { height, reply })
        .map_err(warmup_of)?;
    let last_pruned_height = answer.map_err(|refusal| refusal_error(&refusal))?;
    Ok(Json::signed(
        last_pruned_height.map_or(NOTHING_PRUNED, i64::from),
    ))
}

/// The height parameter, a block time turned into the earliest block that reaches it less
/// [`TIMESTAMP_WINDOW_SECONDS`].
fn height_asked(scope: &CallScope<'_>) -> Result<u32, RpcError> {
    let parameter = scope.params.integer_or(0, 0)?;
    let parameter = i32::try_from(parameter).map_err(|_out_of_range| {
        RpcError::new(RpcErrorCode::MiscError, "JSON integer out of range")
    })?;
    if parameter < 0 {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Negative block height.",
        ));
    }
    if parameter <= LARGEST_HEIGHT_PARAMETER {
        return Ok(parameter.unsigned_abs());
    }
    let earliest_time = i64::from(parameter).saturating_sub(TIMESTAMP_WINDOW_SECONDS);
    let entry = scope
        .context
        .chain
        .earliest_active_at_least(earliest_time)
        .ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Could not find block with at least the specified timestamp.",
            )
        })?;
    Ok(entry.height)
}

/// The error for each refusal.
fn refusal_error(refusal: &PruneRefusal) -> RpcError {
    match refusal {
        PruneRefusal::NotPruneMode => RpcError::new(
            RpcErrorCode::MiscError,
            "Cannot prune blocks because node is not in prune mode.",
        ),
        PruneRefusal::ChainTooShort => RpcError::new(
            RpcErrorCode::MiscError,
            "Blockchain is too short for pruning.",
        ),
        PruneRefusal::BeyondTip => RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Blockchain is shorter than the attempted prune height.",
        ),
        PruneRefusal::Failed(reason) => RpcError::new(RpcErrorCode::MiscError, reason),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};
    use serde_json::json;

    use super::*;
    use crate::chain::ChainName;
    use crate::chain_work::ChainWork;
    use crate::peer_pool::PeerEvent;
    use crate::rest;
    use crate::rpc::context::RpcContext;
    use crate::rpc::http::{HttpMethod, HttpRequest, HttpStatus, HttpVersion};
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;
    use crate::services::chain_view::{ChainEntry, ChainPlace, PruneMode, PublishedChain};
    use crate::storage::block_index::{BlockPosition, UndoPosition};

    /// Blocks in the test chain; those below [`FIRST_HELD_HEIGHT`] are pruned.
    const CHAIN_LENGTH: u32 = 12;
    const FIRST_HELD_HEIGHT: u32 = 5;

    fn chain_entries() -> Vec<ChainEntry> {
        let mut entries = Vec::new();
        let mut previous = BlockHash::from_hash(Hash256::ZERO);
        for height in 0..CHAIN_LENGTH {
            let header = BlockHeader {
                version: 4,
                previous_block_hash: previous,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_700_000_000 + height * 600,
                bits: 0x207f_ffff,
                nonce: height,
            };
            previous = header.block_hash();
            let is_held = height == 0 || height >= FIRST_HELD_HEIGHT;
            let offset_bytes = height.saturating_mul(1_000);
            entries.push(ChainEntry {
                block_hash: header.block_hash(),
                header,
                height,
                chain_work: ChainWork::from_u128(u128::from(height) + 1),
                transaction_count: 1,
                block_position: is_held.then_some(BlockPosition {
                    file_number: 1,
                    data_offset_bytes: offset_bytes,
                }),
                undo_position: (is_held && height > 0).then_some(UndoPosition {
                    file_number: 1,
                    data_offset_bytes: u64::from(offset_bytes),
                }),
                place: ChainPlace::Active,
            });
        }
        entries
    }

    /// A node on the test chain pruning as `prune_mode` says, its requests to `events`.
    fn context_with(prune_mode: Option<PruneMode>) -> (RpcContext, mpsc::Receiver<PeerEvent>) {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_prune_mode(prune_mode);
        chain.publish_all(&chain_entries(), Vec::new());
        let (events, receiver) = mpsc::channel();
        (RpcContext::for_tests_on(chain, events), receiver)
    }

    fn call(
        context: &RpcContext,
        method: &str,
        params: serde_json::Value,
    ) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    fn render(json: &Json) -> String {
        json.to_compact_string()
    }

    fn hash_text_at(context: &RpcContext, height: u32) -> String {
        let entry = context.chain.active_at(height).unwrap();
        entry.block_hash.as_hash().to_display_hex()
    }

    /// A follower that answers one prune request with `answer`, and tells the height asked.
    fn answer_one_prune(
        events: mpsc::Receiver<PeerEvent>,
        answer: Result<Option<u32>, PruneRefusal>,
    ) -> std::thread::JoinHandle<Option<u32>> {
        std::thread::spawn(move || {
            let Ok(PeerEvent::Local(request)) = events.recv() else {
                return None;
            };
            let LocalRequest::PruneBlockchain { height, reply } = *request else {
                return None;
            };
            reply.send(answer).unwrap();
            Some(height)
        })
    }

    /// `getblockchaininfo` of a node that prunes on its own: its keys come in this order.
    #[test]
    fn passing_a_pruned_node_tells_its_prune_height_and_target() {
        let target_bytes = 550 * 1024 * 1024;
        let (context, _events) = context_with(Some(PruneMode::Automatic { target_bytes }));
        let info = render(&call(&context, "getblockchaininfo", json!([])).unwrap());
        assert!(
            info.contains(&format!(
                "\"pruned\":true,\"pruneheight\":{FIRST_HELD_HEIGHT},\"automatic_pruning\":true,\"prune_target_size\":{target_bytes},\"warnings\""
            )),
            "{info}"
        );
    }

    /// While the node leaves the blocks out of its files, it says why it has none; once near the tip, a pruned block is
    /// refused as ever.
    #[test]
    fn inverse_a_block_left_out_is_refused_with_the_reason() {
        let (context, _events) = context_with(Some(PruneMode::Manual));
        let left_out_hash = hash_text_at(&context, 2);
        let refusal_of = |hash: &str| call(&context, "getblock", json!([hash])).unwrap_err();
        let usual_refusal = refusal_of(&left_out_hash);

        context.chain.note_blocks_left_out(true);
        assert_eq!(
            refusal_of(&left_out_hash),
            RpcError::new(
                RpcErrorCode::MiscError,
                "Block not available (pruned data): this node prunes, and keeps no block until its synchronization nears the tip"
            )
        );
        context.chain.note_blocks_left_out(false);
        assert_eq!(refusal_of(&left_out_hash), usual_refusal);
    }

    /// A pruned block: `-1` "Block not available (pruned data)" for `getblock`, and its REST 404.
    #[test]
    fn breaking_a_pruned_block_is_refused() {
        let (context, _events) = context_with(Some(PruneMode::Manual));
        let pruned_hash = hash_text_at(&context, 2);
        let refusal = call(&context, "getblock", json!([pruned_hash])).unwrap_err();
        assert_eq!(
            refusal,
            RpcError::new(RpcErrorCode::MiscError, "Block not available (pruned data)")
        );
        let request = HttpRequest {
            method: HttpMethod::Get,
            target: format!("/rest/block/{pruned_hash}.hex"),
            version: HttpVersion::ONE_ONE,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let reply = rest::answer(&context, &request);
        assert_eq!(reply.status, HttpStatus::NotFound);
        assert_eq!(
            String::from_utf8(reply.body).unwrap(),
            format!("{pruned_hash} not available (pruned data)\r\n")
        );
    }

    /// A node that keeps its blocks writes `pruned` false and nothing more, and is refused
    /// `pruneblockchain` before any request reaches its follower.
    #[test]
    fn neutral_a_node_keeping_its_blocks_tells_only_pruned_false() {
        let (context, events) = context_with(None);
        let info = render(&call(&context, "getblockchaininfo", json!([])).unwrap());
        assert!(info.contains("\"pruned\":false,\"warnings\""), "{info}");
        let refusal = call(&context, "pruneblockchain", json!([3])).unwrap_err();
        assert_eq!(
            refusal,
            RpcError::new(
                RpcErrorCode::MiscError,
                "Cannot prune blocks because node is not in prune mode."
            )
        );
        assert!(events.try_recv().is_err());
    }

    /// The header of a pruned block is still served (`getblockheader`), and `pruneblockchain`
    /// answers the height its follower pruned up to.
    #[test]
    fn inverse_the_header_of_a_pruned_block_stays_and_pruning_answers_its_height() {
        let (context, events) = context_with(Some(PruneMode::Manual));
        let pruned_hash = hash_text_at(&context, 2);
        let header = call(&context, "getblockheader", json!([pruned_hash])).unwrap();
        assert!(render(&header).contains("\"height\":2"));
        let follower = answer_one_prune(events, Ok(Some(4)));
        let answer = call(&context, "pruneblockchain", json!([7])).unwrap();
        assert_eq!(answer, Json::signed(4));
        assert_eq!(follower.join().unwrap(), Some(7));
    }

    /// The checks before the follower, and each refusal's code and message; a block time is turned
    /// into the earliest block reaching it less two hours; nothing pruned is `-1`.
    #[test]
    fn derived_pruneblockchain_reads_heights_and_times() {
        let (context, _events) = context_with(Some(PruneMode::Manual));
        let negative = call(&context, "pruneblockchain", json!([-1])).unwrap_err();
        assert_eq!(
            negative,
            RpcError::new(RpcErrorCode::InvalidParameter, "Negative block height.")
        );
        let too_large = call(&context, "pruneblockchain", json!([3_000_000_000_u64])).unwrap_err();
        assert_eq!(
            too_large,
            RpcError::new(RpcErrorCode::MiscError, "JSON integer out of range")
        );
        let unknown_time = call(&context, "pruneblockchain", json!([2_000_000_000])).unwrap_err();
        assert_eq!(
            unknown_time.message,
            "Could not find block with at least the specified timestamp."
        );
        let (answering_context, events) = context_with(Some(PruneMode::Manual));
        let follower = answer_one_prune(events, Ok(None));
        let block_time_of_height_6 = 1_700_000_000 + 6 * 600 + 7_200;
        let answer = call(
            &answering_context,
            "pruneblockchain",
            json!([block_time_of_height_6]),
        )
        .unwrap();
        assert_eq!(answer, Json::signed(-1));
        assert_eq!(follower.join().unwrap(), Some(6));
        assert_eq!(
            refusal_error(&PruneRefusal::BeyondTip),
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Blockchain is shorter than the attempted prune height."
            )
        );
        assert_eq!(
            refusal_error(&PruneRefusal::ChainTooShort),
            RpcError::new(
                RpcErrorCode::MiscError,
                "Blockchain is too short for pruning."
            )
        );
    }
}
