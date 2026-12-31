//! `scantxoutset`: the unspent coins of some scripts, looked for among all of them.

use std::ops::ControlFlow;
use std::sync::Arc;

use bitcoin2050_utxo_store::{Coin, OutPoint, WalkedCoins};
use serde_json::Value;

use super::blockchain::{display_hash, unable_to_read_coin_set};
use super::{coins_change_places, shutting_down, warmup_of};
use crate::rpc::answers::{Answer, NOTHING, amount, boolean, hex, list, number, object, text};
use crate::rpc::json::{Json, JsonObject, hex_string, reversed_hex_string};
use crate::rpc::params::ParamSpec;
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::running_scan::{ACTION_PARAM, SCAN_OBJECTS_PARAM, ScanAction, ScanGuard};
use crate::rpc::scan_objects::WatchedScripts;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::{
    CoinLookup, CoinSearch, CoinSetSnapshot, CoinSetUnavailable, FoundCoins, LocalRequest,
};
use crate::snapshot_load::reading_threads;

const SCANTXOUTSET_PARAMS: [ParamSpec; 2] = [ACTION_PARAM, SCAN_OBJECTS_PARAM];

const SCANTXOUTSET_ANSWERS: &[Answer] = &[
    object(
        "",
        &[&[
            boolean("success", "Whether the scan went to its end."),
            number("txouts", "How many coins there are."),
            number(
                "height",
                "The height scanned; for a coin, that of its block.",
            ),
            hex("bestblock", "The last block taken into account."),
            list(
                "unspents",
                &[object(
                    "",
                    &[&[
                        hex("txid", "The identifier of the transaction."),
                        number("vout", "The place of the output in it."),
                        hex("scriptPubKey", "The script of the output, in hexadecimal."),
                        text("desc", "A descriptor of the script."),
                        amount("amount", "The amount, in BTC."),
                        boolean("coinbase", "Whether it is the reward of a miner."),
                        number(
                            "height",
                            "The height scanned; for a coin, that of its block.",
                        ),
                        hex("blockhash", "The block."),
                        number("confirmations", "How many blocks have confirmed it."),
                    ]],
                    "",
                )],
                "The coins found.",
            ),
            amount("total_amount", "All the coins together, in BTC."),
        ]],
        "",
    )
    .when("action is \"start\""),
    boolean("", "Whether a scan was stopped.").when("action is \"abort\""),
    object(
        "",
        &[&[number("progress", "How far the scan is, out of 100.")]],
        "",
    )
    .when("action is \"status\", and a scan runs"),
    NOTHING.when("action is \"status\", and nothing runs"),
];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "scantxoutset",
    category: Category::Blockchain,
    params: &SCANTXOUTSET_PARAMS,
    answers: SCANTXOUTSET_ANSWERS,
    summary: "Looks in all the coins for those of some descriptors.\nA descriptor of several paths makes one descriptor for each of them: ten at least, and as many as take 4194304 characters together.",
    handler: scantxoutset,
}];

fn scantxoutset(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let scan = &scope.context.coin_scan;
    match ScanAction::of_call(scope)? {
        ScanAction::Abort => Ok(scan.abort()),
        ScanAction::Status => {
            let Some((progress_percent, _height)) = scan.status() else {
                return Ok(Json::Null);
            };
            let mut object = JsonObject::new();
            object.push("progress", Json::unsigned(u64::from(progress_percent)));
            Ok(Json::Object(object))
        }
        ScanAction::Start => {
            let guard = scan.start()?;
            start_scan(scope, &guard)
        }
    }
}

/// The scan objects given, which a start needs.
pub(super) fn scan_objects_of<'call>(scope: &CallScope<'call>) -> Result<&'call [Value], RpcError> {
    match scope.params.get(1) {
        Some(Value::Array(objects)) => Ok(objects),
        Some(_) | None => Err(RpcError::new(
            RpcErrorCode::MiscError,
            "scanobjects argument is required for the start action",
        )),
    }
}

fn start_scan(scope: &CallScope<'_>, guard: &ScanGuard<'_>) -> Result<Json, RpcError> {
    let watched = WatchedScripts::of_objects(scan_objects_of(scope)?, scope.context.chain_name())?;
    let scripts = Arc::new(watched.to_set());
    let search = scope
        .context
        .requests
        .ask(|reply| LocalRequest::CoinLookup(CoinLookup::OfScripts { scripts, reply }))
        .map_err(warmup_of)?
        .map_err(|unavailable| unable_to_read_coin_set(&unavailable))?;
    let scan = match search {
        CoinSearch::Found(found) => CoinScan {
            is_complete: true,
            found,
        },
        CoinSearch::Snapshot(snapshot) => look_through(scope, &snapshot, &watched, guard)?,
    };
    Ok(scan_json(scope, &watched, &scan))
}

/// What a scan found, whole or ended before its end.
struct CoinScan {
    is_complete: bool,
    found: FoundCoins,
}

/// What one part of the walk finds, and the last coin it saw.
struct ScannedPart<'scan> {
    watched: &'scan WatchedScripts,
    walked_count: u64,
    last_txid: Option<[u8; 32]>,
    coins: Vec<(OutPoint, Coin)>,
}

impl WalkedCoins for ScannedPart<'_> {
    fn add(&mut self, outpoint: &OutPoint, coin: &Coin) {
        self.walked_count = self.walked_count.saturating_add(1);
        self.last_txid = Some(outpoint.txid);
        if self.watched.contains(&coin.script_pubkey) {
            self.coins.push((*outpoint, coin.clone()));
        }
    }
}

/// The share of the set that comes before `txid`, in percent: the coins are walked in the order of
/// their transactions, whose identifiers are spread evenly.
fn progress_at(txid: [u8; 32]) -> u32 {
    const PREFIXES: u32 = 1 << 16;
    let [first, second, ..] = txid;
    let prefix = u32::from(u16::from_be_bytes([first, second]));
    prefix.saturating_mul(100).saturating_add(PREFIXES / 2) / PREFIXES
}

/// Looks through the coins of `snapshot`, on several threads, until the end or until somebody asks
/// for it.
fn look_through(
    scope: &CallScope<'_>,
    snapshot: &CoinSetSnapshot,
    watched: &WatchedScripts,
    guard: &ScanGuard<'_>,
) -> Result<CoinScan, RpcError> {
    let mut found = FoundCoins {
        height: snapshot.height,
        best_block: snapshot.best_block,
        walked_count: 0,
        coins: Vec::new(),
    };
    let mut is_complete = true;
    let mut refusal = None;
    let walked = snapshot.coins.walk_in_parts(
        reading_threads(),
        &|| ScannedPart {
            watched,
            walked_count: 0,
            last_txid: None,
            coins: Vec::new(),
        },
        &mut |part: ScannedPart<'_>| {
            found.walked_count = found.walked_count.saturating_add(part.walked_count);
            found.coins.extend(part.coins);
            if let Some(txid) = part.last_txid {
                guard.note_progress(progress_at(txid));
            }
            if scope.context.chain.is_shutting_down() {
                refusal = Some(shutting_down());
            } else if scope.context.has_to_leave_the_coins() {
                refusal = Some(coins_change_places());
            }
            is_complete = !guard.is_abort_asked();
            if refusal.is_some() || !is_complete {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        },
    );
    if let Err(error) = walked {
        return Err(unable_to_read_coin_set(&CoinSetUnavailable {
            reason: error.to_string(),
        }));
    }
    if let Some(refusal) = refusal {
        return Err(refusal);
    }
    found
        .coins
        .sort_unstable_by_key(|(outpoint, _coin)| (outpoint.txid, outpoint.output_index));
    Ok(CoinScan { is_complete, found })
}

fn scan_json(scope: &CallScope<'_>, watched: &WatchedScripts, scan: &CoinScan) -> Json {
    let found = &scan.found;
    let mut unspents = Vec::with_capacity(found.coins.len());
    let mut total_sats: u64 = 0;
    for (outpoint, coin) in &found.coins {
        total_sats = total_sats.saturating_add(coin.amount_sats);
        unspents.push(unspent_json(scope, watched, found.height, (outpoint, coin)));
    }
    let mut object = JsonObject::new();
    object.push("success", Json::Bool(scan.is_complete));
    object.push("txouts", Json::unsigned(found.walked_count));
    object.push("height", Json::unsigned(u64::from(found.height)));
    object.push("bestblock", display_hash(&found.best_block));
    object.push("unspents", Json::Array(unspents));
    object.push("total_amount", amount_json(total_sats));
    Json::Object(object)
}

fn amount_json(amount_sats: u64) -> Json {
    Json::amount(i64::try_from(amount_sats).unwrap_or(i64::MAX))
}

fn unspent_json(
    scope: &CallScope<'_>,
    watched: &WatchedScripts,
    scanned_height: u32,
    (outpoint, coin): (&OutPoint, &Coin),
) -> Json {
    let mut object = JsonObject::new();
    object.push("txid", Json::String(reversed_hex_string(&outpoint.txid)));
    object.push("vout", Json::unsigned(u64::from(outpoint.output_index)));
    object.push(
        "scriptPubKey",
        Json::String(hex_string(&coin.script_pubkey)),
    );
    let descriptor = watched.descriptor_of(&coin.script_pubkey);
    object.push("desc", Json::string(descriptor.unwrap_or_default()));
    object.push("amount", amount_json(coin.amount_sats));
    object.push("coinbase", Json::Bool(coin.is_coinbase));
    object.push("height", Json::unsigned(u64::from(coin.height)));
    // The chain may have moved under a long scan: a block that left it has no hash to show.
    if let Some(entry) = scope.context.chain.active_at(coin.height) {
        object.push("blockhash", display_hash(&entry.block_hash));
    }
    let blocks_above = scanned_height.saturating_sub(coin.height);
    object.push(
        "confirmations",
        Json::unsigned(u64::from(blocks_above).saturating_add(1)),
    );
    Json::Object(object)
}
