//! The calls that read the chain again for a wallet, and what `importdescriptors` shares with them.

use std::ops::RangeInclusive;

use super::{ensure_unlocked, know_the_mempool_again, lock_synced, wallet_for_request};
use crate::rpc::answers::{Answer, boolean, number, object};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::chain_source::PublishedWalletChain;
use crate::wallet::context::LoadedWallet;
use crate::wallet::model::catch_up::WalletChain;
use crate::wallet::rescan::{Rescan, RescanEnd, RescanReport};

/// The clocks of two miners may differ by this much: a scan starts that long before a key's time.
pub(super) const TIMESTAMP_WINDOW_SECONDS: i64 = 2 * 60 * 60;

/// The error of a second rescan of the same wallet.
const ALREADY_RESCANNING: &str = "Wallet is currently rescanning. Abort existing rescan or wait.";

/// Whether the node still holds the blocks a rescan needs, and why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockLoss {
    /// It pruned them.
    Pruned,
    /// It started from a snapshot, and has not read its history yet.
    HistoryUnderWay,
    /// It should hold them.
    Unexplained,
}

impl BlockLoss {
    /// Why the blocks from `first_height` on are missing.
    pub(super) fn from_height(scope: &CallScope<'_>, first_height: u32) -> BlockLoss {
        let chain = &scope.context.chain;
        let is_pruned = chain.prune_mode().is_some()
            && chain
                .prune_height()
                .is_some_and(|height| height >= first_height);
        let is_history_validated = chain
            .chainstates()
            .is_none_or(|chainstates| chainstates.is_active_validated());
        if is_pruned {
            BlockLoss::Pruned
        } else if is_history_validated {
            BlockLoss::Unexplained
        } else {
            BlockLoss::HistoryUnderWay
        }
    }

    const fn rescan_message(self) -> &'static str {
        match self {
            BlockLoss::Pruned => {
                "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height."
            }
            BlockLoss::HistoryUnderWay => {
                "Failed to rescan unavailable blocks likely due to an in-progress assumeutxo background sync. Check logs or getchainstates RPC for assumeutxo background sync progress and try again later."
            }
            BlockLoss::Unexplained => {
                "Failed to rescan unavailable blocks, potentially caused by data corruption."
            }
        }
    }
}

/// The rescan of `loaded`, reserved once the wallet is at the tip. From there to its end the wallet
/// is not locked again: one whose time is up is locked first.
///
/// # Errors
///
/// [`ALREADY_RESCANNING`], those of [`lock_synced`], and that of a node behind the last block that the wallet read: the blocks between the two are not
/// there to be read again, and the wallet would not read them once they are.
pub(super) fn reserve_rescan<'loaded>(
    scope: &CallScope<'_>,
    loaded: &'loaded LoadedWallet,
) -> Result<Rescan<'loaded>, RpcError> {
    let mut wallet = lock_synced(scope, loaded)?;
    loaded.relock_if_expired(&mut wallet, crate::clock::since_1970());
    let read_ahead = wallet.read_ahead();
    let to_come = read_ahead.and_then(|block| scope.context.chain.block_to_come(&block.block_hash));
    if let Some(to_come) = to_come {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            &format!(
                "The node is behind the last block that this wallet read, at height {}: it has to connect the blocks up to it again. Call once more when it has.",
                to_come.height
            ),
        ));
    }
    loaded
        .rescan()
        .reserve()
        .ok_or_else(|| RpcError::new(RpcErrorCode::WalletError, ALREADY_RESCANNING))
}

/// Refuses to lock the wallet, or to change its passphrase, under a rescan that needs its keys.
///
/// # Errors
///
/// The -4 error, which ends with `before`.
pub(super) fn refuse_while_rescanning(loaded: &LoadedWallet, before: &str) -> Result<(), RpcError> {
    if loaded.rescan().progress().is_none() {
        return Ok(());
    }
    Err(RpcError::new(
        RpcErrorCode::WalletError,
        &format!(
            "Error: the wallet is currently being used to rescan the blockchain for related transactions. Please call `abortrescan` before {before}."
        ),
    ))
}

/// Reads the active blocks at `heights` for `loaded`.
///
/// # Errors
///
/// [`RpcErrorCode::WalletError`]: the wallet's file refused a write.
pub(super) fn read_blocks(
    scope: &CallScope<'_>,
    loaded: &LoadedWallet,
    rescan: &Rescan<'_>,
    heights: RangeInclusive<i32>,
) -> Result<RescanReport, RpcError> {
    let chain = PublishedWalletChain::read_by(loaded, &scope.context.chain);
    let now = u32::try_from(crate::rpc::methods::now_seconds()).unwrap_or(u32::MAX);
    rescan
        .read_blocks(loaded, &chain, heights, now)
        .map_err(|error| {
            RpcError::new(
                RpcErrorCode::WalletError,
                &format!("Error: the wallet could not record the chain: {error}"),
            )
        })
}

/// Reads for `loaded` the blocks from `time_seconds`, less [`TIMESTAMP_WINDOW_SECONDS`], to its last
/// one. Returns the time from which the wallet knows every block: `time_seconds`, or a later one
/// when a block was missing.
///
/// # Errors
///
/// The -1 error of a rescan aborted, and those of [`read_blocks`].
pub(super) fn read_from_time(
    scope: &CallScope<'_>,
    loaded: &LoadedWallet,
    rescan: &Rescan<'_>,
    time_seconds: i64,
) -> Result<i64, RpcError> {
    let chain = PublishedWalletChain::read_by(loaded, &scope.context.chain);
    let first_block =
        chain.first_block_from_time(time_seconds.saturating_sub(TIMESTAMP_WINDOW_SECONDS));
    let last_block = loaded.lock().last_block();
    let (Some(first_block), Some(last_block)) = (first_block, last_block) else {
        return Ok(time_seconds);
    };
    let report = read_blocks(
        scope,
        loaded,
        rescan,
        first_block.height..=last_block.height,
    )?;
    know_the_mempool_again(scope, loaded);
    if report.end == RescanEnd::Aborted {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Rescan aborted by user.",
        ));
    }
    let latest_missing_time = report.last_missing.and_then(|missing| {
        let height = u32::try_from(missing.height).ok()?;
        scope.context.chain.latest_time_up_to(height)
    });
    Ok(latest_missing_time.map_or(time_seconds, |latest_time| {
        latest_time
            .saturating_add(TIMESTAMP_WINDOW_SECONDS)
            .saturating_add(1)
    }))
}

const RESCAN_BLOCKCHAIN_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "start_height",
        ParamType::Number,
        "The first height to read.",
    )
    .or_value("0"),
    ParamSpec::optional(
        "stop_height",
        ParamType::Number,
        "The last height to read; without it, up to the last block, even one that comes meanwhile.",
    ),
];

const RESCANBLOCKCHAIN_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("start_height", "Where the reading began."),
        number("stop_height", "The last block read."),
    ]],
    "",
)];

/// `rescanblockchain`.
pub const RESCAN_BLOCKCHAIN: MethodSpec = MethodSpec {
    name: "rescanblockchain",
    category: Category::Wallet,
    params: &RESCAN_BLOCKCHAIN_PARAMS,
    answers: RESCANBLOCKCHAIN_ANSWERS,
    summary: "Reads the chain again for the payments of the wallet. Its state may be followed with getwalletinfo.",
    handler: rescanblockchain,
};

fn rescanblockchain(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let rescan = reserve_rescan(scope, &loaded)?;
    let tip_height = {
        let mut wallet = loaded.lock();
        ensure_unlocked(&loaded, &mut wallet)?;
        wallet.last_block().map_or(0, |block| block.height)
    };
    let heights = asked_heights(scope, tip_height)?;
    refuse_missing_blocks(scope, &heights)?;
    let start_height = *heights.start();
    let report = read_blocks(scope, &loaded, &rescan, heights)?;
    know_the_mempool_again(scope, &loaded);
    if report.end == RescanEnd::Aborted {
        return Err(RpcError::new(RpcErrorCode::MiscError, "Rescan aborted."));
    }
    if report.last_missing.is_some() {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Rescan failed. Potentially corrupted data files.",
        ));
    }
    let mut object = JsonObject::new();
    object.push("start_height", Json::signed(i64::from(start_height)));
    let stop_height = report
        .last_read_height
        .map_or(Json::Null, |height| Json::signed(i64::from(height)));
    object.push("stop_height", stop_height);
    Ok(Json::Object(object))
}

/// The heights the call names, within the chain the wallet knows.
fn asked_heights(scope: &CallScope<'_>, tip_height: i32) -> Result<RangeInclusive<i32>, RpcError> {
    let height_at = |position: usize, fallback: i32, message: &str| {
        let height = scope
            .params
            .wide_integer_or(position, i64::from(fallback))?;
        i32::try_from(height)
            .ok()
            .filter(|height| (0..=tip_height).contains(height))
            .ok_or_else(|| RpcError::new(RpcErrorCode::InvalidParameter, message))
    };
    let start_height = height_at(0, 0, "Invalid start_height")?;
    let stop_height = height_at(1, tip_height, "Invalid stop_height")?;
    if stop_height < start_height {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "stop_height must be greater than start_height",
        ));
    }
    Ok(start_height..=stop_height)
}

/// Refuses heights where the node does not hold every block.
fn refuse_missing_blocks(
    scope: &CallScope<'_>,
    heights: &RangeInclusive<i32>,
) -> Result<(), RpcError> {
    let chain = &scope.context.chain;
    for height in heights.clone() {
        let height = u32::try_from(height).unwrap_or(0);
        let is_held = chain
            .active_at(height)
            .is_some_and(|entry| chain.holds_block(&entry));
        if !is_held {
            let first_height = u32::try_from(*heights.start()).unwrap_or(0);
            let loss = BlockLoss::from_height(scope, first_height);
            return Err(RpcError::new(
                RpcErrorCode::MiscError,
                loss.rescan_message(),
            ));
        }
    }
    Ok(())
}

/// `abortrescan`.
pub const ABORT_RESCAN: MethodSpec = MethodSpec {
    name: "abortrescan",
    category: Category::Wallet,
    params: &[],
    answers: &[boolean("", "Whether a reading was stopped.")],
    summary: "Stops a reading of the chain that a command began, rescanblockchain for one. Its state may be followed with getwalletinfo.",
    handler: abortrescan,
};

fn abortrescan(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    Ok(Json::Bool(loaded.rescan().abort()))
}
