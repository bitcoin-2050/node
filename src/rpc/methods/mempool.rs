//! The mempool's methods.1 answers them, read from the node's mempool ([`crate::mempool`]).

use bitcoin2050_primitives::{Hash256, Txid};

use super::{no_mempool, now_seconds};
use crate::mempool::Mempool;
use crate::mempool::options::{BareMultisig, MempoolOptions};
use crate::mempool::persistence::holds_something;
use crate::mempool::picture::{FamilyTotals, Member, PictureWithRelatives};
use crate::mempool::replacement::signals_replacement;
use crate::mempool::service::MempoolClient;
use crate::rpc::answers::{Answer, amount, boolean, hex, list, map, number, object};
use crate::rpc::deprecated;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::MEMPOOL_ENTRY;
use crate::rpc::table::{CallScope, Category, MethodSpec};

const NO_PARAMS: [ParamSpec; 0] = [];
const GETRAWMEMPOOL_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "verbose",
        ParamType::Bool,
        "true to have what is known of each, false for the identifiers alone.",
    )
    .or_value("false"),
    ParamSpec::optional(
        "mempool_sequence",
        ParamType::Bool,
        "Whether the number of the last change of the mempool is given too; not with verbose.",
    )
    .or_value("false"),
];
const GETMEMPOOLENTRY_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "txid",
    ParamType::Hex,
    "A transaction that waits in the mempool.",
)];

const GETMEMPOOLINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        boolean(
            "loaded",
            "Whether the transactions of the last run are read again.",
        ),
        number("size", "How many transactions wait."),
        number("bytes", "Their size, in virtual bytes (BIP141)."),
        number("usage", "The memory that they take, in bytes."),
        amount(
            "total_fee",
            "Their fees, in BTC, without what prioritisetransaction added.",
        ),
        number(
            "maxmempool",
            "The most memory that they may take, in bytes.",
        ),
        amount(
            "mempoolminfee",
            "The least fee rate of a transaction that the node takes now, in BTC/kvB.",
        ),
        amount(
            "minrelaytxfee",
            "The least fee rate when there is room, in BTC/kvB.",
        ),
        amount(
            "incrementalrelayfee",
            "By how much the fee rate rises when there is no room, or when one takes the place of another, in BTC/kvB.",
        ),
        number("unbroadcastcount", "How many no peer has asked for yet."),
        boolean(
            "permitbaremultisig",
            "Whether an output may be a multisig without an address.",
        ),
        number(
            "maxdatacarriersize",
            "How many bytes the outputs that carry data may take in a transaction.",
        ),
        number(
            "limitclustercount",
            "How many transactions may depend on one another.",
        ),
        number("limitclustersize", "Their greatest size, in virtual bytes."),
        boolean(
            "optimal",
            "Whether the order that a miner takes them in is the best.",
        ),
        boolean(
            "fullrbf",
            "Always true; only there with -deprecatedrpc=fullrbf.",
        )
        .if_any(),
    ]],
    "",
)];

const GETRAWMEMPOOL_ANSWERS: &[Answer] = &[
    list("", &[hex("", "")], "").when("verbose is false"),
    map("", &object("", &[&MEMPOOL_ENTRY], ""), "").when("verbose is true"),
    object(
        "",
        &[&[
            list(
                "txids",
                &[hex("", "")],
                "The identifiers of the transactions.",
            ),
            number(
                "mempool_sequence",
                "The number of the last change of the mempool, as ZeroMQ tells it.",
            ),
        ]],
        "",
    )
    .when("mempool_sequence is true"),
];

/// The methods of this group.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getmempoolinfo",
        category: Category::Blockchain,
        params: &NO_PARAMS,
        answers: GETMEMPOOLINFO_ANSWERS,
        summary: "Tells how full the mempool is, and what it takes.",
        handler: getmempoolinfo,
    },
    MethodSpec {
        name: "getrawmempool",
        category: Category::Blockchain,
        params: &GETRAWMEMPOOL_PARAMS,
        answers: GETRAWMEMPOOL_ANSWERS,
        summary: "Returns all transaction ids in memory pool, as an array or with their details.",
        handler: getrawmempool,
    },
    MethodSpec {
        name: "getmempoolentry",
        category: Category::Blockchain,
        params: &GETMEMPOOLENTRY_PARAMS,
        answers: &[object("", &[&MEMPOOL_ENTRY], "")],
        summary: "Tells what is known of a transaction that waits.",
        handler: getmempoolentry,
    },
];

pub(super) fn display_txid(txid: &Txid) -> Json {
    Json::String(txid.as_hash().to_display_hex())
}

fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Whether the payments that the last run left are back. A node that reaches no peer brings them back once it follows a chain:
/// one that left none is not waited for.
fn is_done_with_the_last_run(scope: &CallScope<'_>, client: &MempoolClient) -> bool {
    let left = scope.context.mempool_file.as_deref();
    client.is_loaded() || !left.is_some_and(holds_something)
}

fn getmempoolinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let mempool = client.shared().read();
    let summary = mempool.summary(now_seconds());
    let options: &MempoolOptions = mempool.options();
    let mut object = JsonObject::new();
    object.push(
        "loaded",
        Json::Bool(is_done_with_the_last_run(scope, client)),
    );
    object.push("size", Json::unsigned(as_u64(summary.transaction_count)));
    object.push("bytes", Json::unsigned(summary.total_vsize_vbytes));
    object.push("usage", Json::unsigned(summary.usage_bytes));
    object.push("total_fee", Json::amount(summary.total_fee_sats));
    object.push("maxmempool", Json::unsigned(summary.max_size_bytes));
    object.push(
        "mempoolminfee",
        Json::amount(summary.minimum_fee_rate.sats_per_kilo_vbyte()),
    );
    object.push(
        "minrelaytxfee",
        Json::amount(summary.min_relay_fee_rate.sats_per_kilo_vbyte()),
    );
    object.push(
        "incrementalrelayfee",
        Json::amount(summary.incremental_relay_fee_rate.sats_per_kilo_vbyte()),
    );
    object.push(
        "unbroadcastcount",
        Json::unsigned(as_u64(summary.unbroadcast_count)),
    );
    let permits_bare_multisig = matches!(options.bare_multisig, BareMultisig::Permitted);
    object.push("permitbaremultisig", Json::Bool(permits_bare_multisig));
    object.push(
        "maxdatacarriersize",
        Json::unsigned(options.max_data_carrier_bytes.unwrap_or(0)),
    );
    object.push(
        "limitclustercount",
        Json::unsigned(as_u64(options.cluster_count_limit)),
    );
    object.push(
        "limitclustersize",
        Json::unsigned(options.cluster_size_limit_vbytes),
    );
    object.push("optimal", Json::Bool(true));
    if deprecated::is_kept(scope.context, deprecated::FULL_REPLACEMENT) {
        object.push("fullrbf", Json::Bool(true));
    }
    Ok(Json::Object(object))
}

/// The txids, those a miner would take first ahead.
fn txids_in_mining_order(mempool: &Mempool) -> Vec<Txid> {
    let mut txids = Vec::with_capacity(mempool.len());
    for chunk in mempool.chunks_in_mining_order() {
        for entry in chunk.entries {
            txids.push(entry.txid);
        }
    }
    txids
}

fn getrawmempool(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let is_verbose = scope.params.bool_or(0, false)?;
    let includes_sequence = scope.params.bool_or(1, false)?;
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    if is_verbose {
        if includes_sequence {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Verbose results cannot contain mempool sequence values.",
            ));
        }
        let picture = client.shared().picture().with_relatives();
        return Ok(every_entry_json(&picture, EntryMembers::asked_of(scope)));
    }
    let (txids, sequence) = {
        let mempool = client.shared().read();
        (txids_in_mining_order(&mempool), mempool.sequence())
    };
    let shown_txids = Json::Array(txids.iter().map(display_txid).collect());
    if !includes_sequence {
        return Ok(shown_txids);
    }
    let mut object = JsonObject::new();
    object.push("txids", shown_txids);
    object.push("mempool_sequence", Json::unsigned(sequence));
    Ok(Json::Object(object))
}

fn every_entry_json(picture: &PictureWithRelatives, members: EntryMembers) -> Json {
    let mut object = JsonObject::new();
    for member in picture.members() {
        let name = member.txid().as_hash().to_display_hex();
        object.push(&name, entry_json(member, members));
    }
    Json::Object(object)
}

fn getmempoolentry(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let txid = Txid::from_hash(Hash256::from_bytes(scope.params.hash(0, "txid")?));
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let picture = client.shared().picture_of_cluster(&txid).with_relatives();
    let member = picture.member(&txid).ok_or_else(not_in_mempool)?;
    Ok(entry_json(member, EntryMembers::asked_of(scope)))
}

pub(super) fn not_in_mempool() -> RpcError {
    RpcError::new(
        RpcErrorCode::InvalidAddressOrKey,
        "Transaction not in mempool",
    )
}

/// Which members an entry has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryMembers {
    Current,
    /// With `bip125-replaceable`, for `-deprecatedrpc=bip125`.
    WithReplaceability,
}

impl EntryMembers {
    pub(super) fn asked_of(scope: &CallScope<'_>) -> EntryMembers {
        if deprecated::is_kept(scope.context, deprecated::REPLACEABILITY) {
            EntryMembers::WithReplaceability
        } else {
            EntryMembers::Current
        }
    }
}

/// One entry.
pub(super) fn entry_json(member: Member<'_>, members: EntryMembers) -> Json {
    let transaction = member.transaction();
    let entry = &transaction.entry;
    let ancestors = FamilyTotals::over(&member.with_ancestors());
    let descendants = FamilyTotals::over(&member.with_descendants());
    let bip141_vsize = entry.weight_units.saturating_add(3) / 4;
    let mut object = JsonObject::new();
    object.push("vsize_adjusted", Json::unsigned(entry.vsize_vbytes));
    object.push("vsize", Json::unsigned(entry.vsize_vbytes));
    object.push("vsize_bip141", Json::unsigned(bip141_vsize));
    object.push("weight", Json::unsigned(entry.weight_units));
    object.push("time", Json::signed(entry.entry_time_seconds));
    object.push("height", Json::unsigned(u64::from(entry.entry_height)));
    object.push("descendantcount", Json::unsigned(descendants.count));
    object.push("descendantsize", Json::unsigned(descendants.size_vbytes));
    object.push("ancestorcount", Json::unsigned(ancestors.count));
    object.push("ancestorsize", Json::unsigned(ancestors.size_vbytes));
    object.push(
        "wtxid",
        Json::String(entry.wtxid.as_hash().to_display_hex()),
    );
    let chunk = transaction.chunk_totals;
    object.push("chunkweight", Json::signed(chunk.adjusted_weight_units));
    let mut fees = JsonObject::new();
    fees.push("base", Json::amount(entry.fee_sats));
    fees.push("modified", Json::amount(transaction.counted_fee_sats));
    fees.push("ancestor", Json::amount(ancestors.fees_sats));
    fees.push("descendant", Json::amount(descendants.fees_sats));
    fees.push("chunk", Json::amount(chunk.fee_sats));
    object.push("fees", Json::Object(fees));
    object.push("depends", Json::Array(txids_as_shown(&member.parents())));
    let mut children = member.children();
    sort_by_identifier(&mut children);
    let spent_by = children.iter().map(|child| display_txid(child.txid()));
    object.push("spentby", Json::Array(spent_by.collect()));
    object.push("unbroadcast", Json::Bool(transaction.is_unbroadcast));
    if members == EntryMembers::WithReplaceability {
        let mut family = member.with_ancestors().into_iter();
        let is_replaceable =
            family.any(|relative| signals_replacement(&relative.transaction().entry.transaction));
        object.push("bip125-replaceable", Json::Bool(is_replaceable));
    }
    Json::Object(object)
}

/// Their txids, in the order of the texts themselves.
fn txids_as_shown(members: &[Member<'_>]) -> Vec<Json> {
    let mut shown = Vec::with_capacity(members.len());
    for member in members {
        shown.push(member.txid().as_hash().to_display_hex());
    }
    shown.sort_unstable();
    shown.into_iter().map(Json::String).collect()
}

/// By the bytes of their txids, which are shown the other way round.
pub(super) fn sort_by_identifier(members: &mut [Member<'_>]) {
    members.sort_unstable_by(|left, right| {
        let (left, right) = (left.txid().as_hash(), right.txid().as_hash());
        left.as_bytes().cmp(right.as_bytes())
    });
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Transaction, Txid};
    use serde_json::{Value, json};

    use crate::mempool::options::MempoolOptions;
    use crate::mempool::persistence::contents_of;
    use crate::mempool::service::{SharedMempool, mempool_channel};
    use crate::mempool::{Mempool, looks};
    use crate::rpc::context::RpcContext;
    use crate::rpc::json::Json;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall, RpcError, RpcErrorCode};
    use crate::rpc::table::MethodTable;
    use crate::services::requests::LocalRequests;
    use crate::test_mempool::{
        FEE_SATS, TestChain, accept, confirmed_outpoint, output_of, spending,
    };

    const CHILDREN: u32 = 5;
    const SHARE_SATS: u64 = 10_000;

    /// A payment to several, each of whom pays in turn: the first transaction, then its children.
    fn parent_and_children() -> (RpcContext, Vec<Transaction>) {
        families(1)
    }

    /// As many of them as `count`, with nothing in common, one after the other.
    fn families(count: u8) -> (RpcContext, Vec<Transaction>) {
        let shares = vec![SHARE_SATS; usize::try_from(CHILDREN).unwrap()];
        let mut transactions = Vec::new();
        for coin in 0..count {
            let parent = spending(&[confirmed_outpoint(coin)], &shares);
            transactions.push(parent.clone());
            for index in 0..CHILDREN {
                let share = output_of(&parent, index);
                transactions.push(spending(&[share], &[SHARE_SATS - FEE_SATS]));
            }
        }
        let chain = TestChain::with_coins(count);
        let mut mempool = Mempool::new(MempoolOptions::default());
        for transaction in &transactions {
            accept(&mut mempool, &chain, transaction).unwrap();
        }
        let mut context = RpcContext::for_tests();
        let (client, _requests) = mempool_channel(SharedMempool::new(mempool));
        context.mempool = Some(client);
        (context, transactions)
    }

    /// The looks at a transaction that `method` takes, about the first of `count` families when it
    /// asks about one.
    fn looks_of(method: &str, options: &[Value], subject: Subject, count: u8) -> u64 {
        let (context, transactions) = families(count);
        let mut params = options.to_vec();
        if subject == Subject::OneTransaction {
            params.insert(0, json!(shown(&transactions[0].txid())));
        }
        looks::taken_by(|| {
            call(&context, method, Value::Array(params)).unwrap();
        })
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Subject {
        OneTransaction,
        WholeMempool,
    }

    fn shown(txid: &Txid) -> String {
        txid.as_hash().to_display_hex()
    }

    fn answer(context: &RpcContext, method: &str, params: Value) -> Value {
        let text = call(context, method, params).unwrap().to_compact_string();
        serde_json::from_str(&text).unwrap()
    }

    fn context_with_empty_mempool() -> RpcContext {
        let mut context = RpcContext::for_tests();
        let (client, _requests) =
            mempool_channel(SharedMempool::new(Mempool::new(MempoolOptions::default())));
        context.mempool = Some(client);
        context
    }

    fn call(context: &RpcContext, method: &str, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    #[test]
    fn passing_an_empty_mempool_is_described() {
        let context = context_with_empty_mempool();
        let info = call(&context, "getmempoolinfo", json!([]))
            .unwrap()
            .to_compact_string();
        assert!(info.starts_with("{\"loaded\":true,\"size\":0,\"bytes\":0"));
        assert!(info.contains("\"minrelaytxfee\":0.00000100"));
    }

    /// The file that the last run left is there, and the node's loop does not answer yet: its payments are still to come.
    /// Once it does, they are all back.
    #[test]
    fn breaking_the_mempool_is_not_loaded_before_its_payments_are_back() {
        let node_loop = LocalRequests::new();
        let mut context = context_with_empty_mempool();
        context.mempool = context
            .mempool
            .map(|client| client.waking(node_loop.clone()));
        let any_file_that_is_there = std::env::current_exe().unwrap();
        context.mempool_file = Some(any_file_that_is_there);

        let before = answer(&context, "getmempoolinfo", json!([]));
        let (events, _taken_by_nobody) = std::sync::mpsc::channel();
        node_loop.attach(events);
        let after = answer(&context, "getmempoolinfo", json!([]));

        assert_eq!(before["loaded"], false);
        assert_eq!(after["loaded"], true);
    }

    #[test]
    fn breaking_an_unknown_entry_and_a_verbose_sequence_are_refused() {
        let context = context_with_empty_mempool();
        let unknown = call(&context, "getmempoolentry", json!(["00".repeat(32)])).unwrap_err();
        assert_eq!(
            unknown,
            RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                "Transaction not in mempool"
            )
        );
        let both = call(&context, "getrawmempool", json!([true, true])).unwrap_err();
        assert_eq!(
            both.message,
            "Verbose results cannot contain mempool sequence values."
        );
    }

    #[test]
    fn neutral_without_a_mempool_the_answer_says_it_is_disabled() {
        let context = RpcContext::for_tests();
        let error = call(&context, "getmempoolinfo", json!([])).unwrap_err();
        assert_eq!(error.code, RpcErrorCode::ClientMempoolDisabled);
    }

    #[test]
    fn inverse_the_sequence_form_wraps_the_plain_list() {
        let context = context_with_empty_mempool();
        assert_eq!(
            call(&context, "getrawmempool", json!([]))
                .unwrap()
                .to_compact_string(),
            "[]"
        );
        let wrapped = call(&context, "getrawmempool", json!([false, true]))
            .unwrap()
            .to_compact_string();
        assert_eq!(wrapped, "{\"txids\":[],\"mempool_sequence\":1}");
    }

    #[test]
    fn derived_the_verbose_form_of_an_empty_mempool_is_an_empty_object() {
        let context = context_with_empty_mempool();
        assert_eq!(
            call(&context, "getrawmempool", json!([true]))
                .unwrap()
                .to_compact_string(),
            "{}"
        );
    }

    #[test]
    fn passing_those_that_spend_a_transaction_are_told_by_their_identifiers() {
        let (context, transactions) = parent_and_children();
        let parent = shown(&transactions[0].txid());
        let mut children: Vec<Txid> = transactions[1..].iter().map(Transaction::txid).collect();
        children.sort_unstable_by(|left, right| {
            left.as_hash().as_bytes().cmp(right.as_hash().as_bytes())
        });
        let children: Vec<String> = children.iter().map(shown).collect();
        let told = answer(&context, "getrawmempool", json!([true]));
        assert_eq!(told[&parent]["spentby"], json!(children));
        assert_eq!(told[&parent]["descendantcount"], json!(CHILDREN + 1));
        assert_eq!(told[&children[0]]["depends"], json!([parent]));
        assert_eq!(told[&children[0]]["ancestorcount"], json!(2));
    }

    #[test]
    fn breaking_the_relatives_of_a_transaction_not_held_are_refused() {
        let (context, _transactions) = parent_and_children();
        let not_held = RpcError::new(
            RpcErrorCode::InvalidAddressOrKey,
            "Transaction not in mempool",
        );
        for method in [
            "getmempoolancestors",
            "getmempooldescendants",
            "getmempoolcluster",
        ] {
            let refused = call(&context, method, json!(["00".repeat(32)])).unwrap_err();
            assert_eq!(refused, not_held, "{method}");
        }
    }

    #[test]
    fn neutral_the_described_transactions_come_in_the_order_of_the_plain_list() {
        let (context, transactions) = parent_and_children();
        let described = call(&context, "getrawmempool", json!([true])).unwrap();
        let Json::Object(described) = described else {
            panic!("an object is wanted");
        };
        let names: Vec<&str> = described
            .members()
            .iter()
            .map(|(name, _entry)| name.as_str())
            .collect();
        assert_eq!(names.len(), transactions.len());
        assert_eq!(
            json!(names),
            answer(&context, "getrawmempool", json!([false]))
        );
    }

    #[test]
    fn inverse_a_transaction_asked_alone_is_told_as_among_all() {
        let (context, transactions) = parent_and_children();
        let told = answer(&context, "getrawmempool", json!([true]));
        for transaction in &transactions {
            let name = shown(&transaction.txid());
            let alone = answer(&context, "getmempoolentry", json!([name]));
            assert_eq!(alone, told[&name]);
        }
        let parent = shown(&transactions[0].txid());
        let descendants = answer(&context, "getmempooldescendants", json!([parent, true]));
        assert_eq!(
            descendants.as_object().unwrap().len(),
            transactions.len() - 1
        );
        for (name, described) in descendants.as_object().unwrap() {
            assert_eq!(described, &told[name]);
        }
    }

    #[test]
    fn derived_twice_the_transactions_take_twice_the_looks() {
        let (few, many) = (40, 80);
        let whole = Subject::WholeMempool;
        for (method, options) in [
            ("getrawmempool", vec![json!(true)]),
            ("getrawmempool", vec![json!(false), json!(true)]),
            ("getmempoolfeeratediagram", vec![]),
        ] {
            let looks_at_few = looks_of(method, &options, whole, few);
            assert!(looks_at_few > 0, "{method}: nothing is counted");
            let looks_at_many = looks_of(method, &options, whole, many);
            assert_eq!(looks_at_many, 2 * looks_at_few, "{method}");
        }
        let looks_to_save = |count| {
            let (context, _transactions) = families(count);
            let mempool = context.mempool.unwrap();
            looks::taken_by(|| {
                let _contents = contents_of(&mempool.shared().read());
            })
        };
        assert_eq!(looks_to_save(many), 2 * looks_to_save(few));
    }

    #[test]
    fn neutral_what_one_transaction_costs_does_not_depend_on_the_others() {
        for (method, options) in [
            ("getmempoolentry", vec![]),
            ("getmempoolancestors", vec![json!(true)]),
            ("getmempooldescendants", vec![json!(true)]),
            ("getmempoolcluster", vec![]),
        ] {
            let alone = looks_of(method, &options, Subject::OneTransaction, 1);
            assert!(alone > 0, "{method}: nothing is counted");
            let among_many = looks_of(method, &options, Subject::OneTransaction, 80);
            assert_eq!(among_many, alone, "{method}");
        }
    }
}
