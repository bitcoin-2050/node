//! What the node says of itself, read where the interfaces read it. Before its first block, or while
//! it stops, it says less rather than something wrong: a measure it cannot read is left out.

use std::collections::BTreeMap;

use super::text::{Measure, MeasureKind, MetricsText};
use crate::chainstate_share::ChainstateRole;
use crate::disk_writes::{self, ALL_PURPOSES};
use crate::memory_owners::{self, ALL_OWNERS};
use crate::rpc::context::RpcContext;
use crate::rpc::methods::blockchain::{best_header_height, now_seconds, verification_progress};
use crate::rpc::methods::chainstates::background_validation;
use crate::services::chain_view::ChainEntry;
use crate::services::requests::LocalRequest;
use crate::validation_waits::{self, ALL_WAITS};

const fn gauge(name: &'static str, help: &'static str) -> Measure {
    Measure {
        name,
        kind: MeasureKind::Gauge,
        help,
    }
}

const fn counter(name: &'static str, help: &'static str) -> Measure {
    Measure {
        name,
        kind: MeasureKind::Counter,
        help,
    }
}

/// Every measure the node can give now, in the text format of Prometheus.
#[must_use]
pub fn measures_of(context: &RpcContext) -> String {
    let mut text = MetricsText::default();
    push_program(&mut text, context);
    if let Some(tip) = context.chain.tip() {
        push_chain(&mut text, context, &tip);
    }
    push_history(&mut text, context);
    push_peers(&mut text, context);
    push_mempool(&mut text, context);
    push_disk(&mut text, context);
    push_writes(&mut text);
    push_memory(&mut text);
    push_waits(&mut text);
    text.into_text()
}

fn push_program(text: &mut MetricsText, context: &RpcContext) {
    let version = env!("CARGO_PKG_VERSION");
    let chain = context.chain_name().text();
    text.push_labelled(
        gauge("build_info", "The version and the network, as labels."),
        [(format!("version=\"{version}\",chain=\"{chain}\""), 1)],
    );
    text.push(
        gauge("uptime_seconds", "How long the node has run."),
        context.started_at.elapsed().as_secs(),
    );
}

fn push_chain(text: &mut MetricsText, context: &RpcContext, tip: &ChainEntry) {
    let header_height = best_header_height(context, tip);
    let is_initial = context.chain.is_catching_up(tip);
    text.push(
        gauge("blocks", "The height of the last block connected."),
        tip.height,
    );
    text.push(
        gauge("headers", "The height of the best header known."),
        header_height,
    );
    text.push(
        gauge(
            "tip_time_seconds",
            "The time written in the last block connected.",
        ),
        tip.header.time,
    );
    text.push(
        gauge(
            "verification_progress_ratio",
            "The part of the chain's transactions connected, estimated, from 0 to 1.",
        ),
        verification_progress(context, tip, header_height),
    );
    text.push(
        gauge(
            "initial_block_download",
            "1 while the node is far behind the network, 0 once it follows it.",
        ),
        u8::from(is_initial),
    );
}

/// How far the blocks under the snapshot are validated.
struct History {
    validated_blocks: u32,
    target_blocks: u32,
}

/// The history while it is validated, and once it is: a board that lost the measure at the end would show the last
/// value before it for ever.
fn history_of(context: &RpcContext) -> Option<History> {
    if let Some(background) = background_validation(context) {
        return Some(History {
            validated_blocks: background.height(),
            target_blocks: background.snapshot_height(),
        });
    }
    let publication = context.chain.chainstates()?;
    let base_height = publication.snapshot()?.base.height;
    publication.is_active_validated().then_some(History {
        validated_blocks: base_height,
        target_blocks: base_height,
    })
}

/// The blocks under the snapshot the node started from.
fn push_history(text: &mut MetricsText, context: &RpcContext) {
    let Some(history) = history_of(context) else {
        return;
    };
    text.push(
        gauge(
            "history_blocks",
            "The old blocks validated so far, under the snapshot the node started from.",
        ),
        history.validated_blocks,
    );
    text.push(
        gauge(
            "history_target_blocks",
            "The height of that snapshot: once there, the whole chain is validated.",
        ),
        history.target_blocks,
    );
}

fn push_peers(text: &mut MetricsText, context: &RpcContext) {
    if let Ok(peers) = context.requests.ask(|reply| LocalRequest::Peers { reply }) {
        // Every direction is written, so that none means zero and not unknown.
        let mut counts = BTreeMap::from([("inbound", 0_u32), ("outbound", 0)]);
        for peer in &peers {
            let direction = if peer.is_inbound {
                "inbound"
            } else {
                "outbound"
            };
            *counts.entry(direction).or_default() += 1;
        }
        text.push_labelled(
            gauge("peers", "The peers connected."),
            counts
                .into_iter()
                .map(|(direction, count)| (format!("direction=\"{direction}\""), count)),
        );
    }
    if let Ok(totals) = context
        .requests
        .ask(|reply| LocalRequest::NetTotals { reply })
    {
        text.push(
            counter("received_bytes_total", "The bytes received from the peers."),
            totals.received_bytes,
        );
        text.push(
            counter("sent_bytes_total", "The bytes sent to the peers."),
            totals.sent_bytes,
        );
    }
}

fn push_mempool(text: &mut MetricsText, context: &RpcContext) {
    let Some(client) = context.mempool.as_ref() else {
        return;
    };
    let summary = client.shared().read().summary(now_seconds());
    text.push(
        gauge(
            "mempool_transactions",
            "The transactions waiting for a block.",
        ),
        summary.transaction_count,
    );
    text.push(
        gauge("mempool_vbytes", "Their size, in virtual bytes."),
        summary.total_vsize_vbytes,
    );
    text.push(
        gauge(
            "mempool_minimum_fee_sats_per_kvb",
            "The least fee rate a transaction must pay to enter.",
        ),
        summary.minimum_fee_rate.sats_per_kilo_vbyte(),
    );
}

fn push_disk(text: &mut MetricsText, context: &RpcContext) {
    let parts = [
        ("blocks", context.chain.size_on_disk_bytes()),
        ("coins", context.chain.state_size_on_disk_bytes()),
    ];
    text.push_labelled(
        gauge(
            "disk_bytes",
            "What the node's files take, by what they hold.",
        ),
        parts.map(|(part, bytes)| (format!("part=\"{part}\""), bytes)),
    );
}

fn push_writes(text: &mut MetricsText) {
    text.push_labelled(
        counter(
            "written_bytes_total",
            "The bytes the node wrote in its files, by what they are for.",
        ),
        ALL_PURPOSES.map(|purpose| {
            let bytes = disk_writes::bytes_of(purpose);
            (format!("for=\"{}\"", purpose.name()), bytes)
        }),
    );
    let Some(system) = disk_writes::system_count() else {
        return;
    };
    text.push(
        counter(
            "disk_given_bytes_total",
            "The bytes of the node the system was to write to the disk.",
        ),
        system.given_bytes,
    );
    text.push(
        counter(
            "disk_spared_bytes_total",
            "Of them, those of files removed before they reached the disk.",
        ),
        system.spared_bytes,
    );
}

fn push_memory(text: &mut MetricsText) {
    text.push_labelled(
        gauge(
            "memory_held_bytes",
            "The memory of the node's large structures, by owner.",
        ),
        ALL_OWNERS.map(|owner| {
            let bytes = memory_owners::bytes_of(owner);
            (format!("owner=\"{}\"", owner.name()), bytes)
        }),
    );
}

/// What holds the validation of the blocks, so that a node that is slow tells why.
fn push_waits(text: &mut MetricsText) {
    let mut values = Vec::new();
    for (role, chainstate) in [
        (ChainstateRole::Active, "active"),
        (ChainstateRole::Background, "history"),
    ] {
        for waited_for in ALL_WAITS {
            let labels = format!("chainstate=\"{chainstate}\",for=\"{}\"", waited_for.name());
            let waited = validation_waits::waited(role, waited_for);
            values.push((labels, waited.as_secs_f64()));
        }
    }
    text.push_labelled(
        counter(
            "validation_wait_seconds_total",
            "How long the validation of the blocks waited, by what it waited for.",
        ),
        values,
    );
}

#[cfg(test)]
mod tests {
    use super::{ALL_WAITS, measures_of};
    use crate::rpc::context::RpcContext;
    use crate::services::chainstates::HistoryValidation;

    const BASE_HEIGHT: u32 = 935_000;

    /// The two measures of the history, as a board reads them.
    fn history_lines(context: &RpcContext) -> Vec<String> {
        measures_of(context)
            .lines()
            .filter(|line| line.starts_with("bitcoin2050_history_"))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn passing_the_history_is_measured_until_its_end_and_after() {
        let (context, publication) = RpcContext::for_tests_on_snapshot(BASE_HEIGHT);
        let target = "bitcoin2050_history_target_blocks 935000";

        assert_eq!(
            history_lines(&context),
            ["bitcoin2050_history_blocks 0", target]
        );
        publication.set_validation(HistoryValidation::Validated);
        assert_eq!(
            history_lines(&context),
            ["bitcoin2050_history_blocks 935000", target]
        );
    }

    #[test]
    fn neutral_a_node_without_a_snapshot_has_no_history_apart() {
        assert_eq!(
            history_lines(&RpcContext::for_tests()),
            Vec::<String>::new()
        );
    }

    /// A board that asks for a wait nothing had to make reads zero, not nothing.
    #[test]
    fn derived_every_wait_of_both_chainstates_is_measured_from_the_start() {
        let (context, _publication) = RpcContext::for_tests_on_snapshot(BASE_HEIGHT);

        let text = measures_of(&context);

        for chainstate in ["active", "history"] {
            for waited_for in ALL_WAITS {
                let name = waited_for.name();
                let start = format!(
                    "bitcoin2050_validation_wait_seconds_total{{chainstate=\"{chainstate}\",for=\"{name}\"}} "
                );
                let is_measured = text.lines().any(|line| line.starts_with(&start));
                assert!(is_measured, "{start}");
            }
        }
    }
}
