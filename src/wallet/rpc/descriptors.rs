//! Descriptors listed and imported.

use serde_json::Value;
use zeroize::Zeroize;

use super::rescan::{BlockLoss, TIMESTAMP_WINDOW_SECONDS, read_from_time, reserve_rescan};
use super::{ensure_unlocked, label_from_value, wallet_for_request};
use crate::rpc::answers::{Answer, boolean, fixed, list, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, integer_of};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::chain_source::want_blocks_since;
use crate::wallet::context::LoadedWallet;
use crate::wallet::descriptor::{ChecksumRequirement, SigningKeys, parse};
use crate::wallet::keys::secret_text::SecretText;
use crate::wallet::model::addresses::DescriptorImport;
use crate::wallet::model::descriptor_manager::MAX_RANGE_SPAN;
use crate::wallet::model::{Wallet, WalletFlags};

const LIST_DESCRIPTORS_PARAMS: [ParamSpec; 1] =
    [
        ParamSpec::optional("private", ParamType::Bool, "Show private descriptors.")
            .or_value("false"),
    ];

const LISTDESCRIPTORS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("wallet_name", "The wallet."),
        list(
            "descriptors",
            &[object(
                "",
                &[&[
                    text("desc", "A descriptor of the script."),
                    number(
                        "timestamp",
                        "When its first key was made: blocks before it are not read.",
                    ),
                    boolean("active", "Whether new addresses are made from it."),
                    boolean("internal", "Whether it gives the addresses of the change.").if_any(),
                    fixed(
                        "range",
                        &[number("", ""), number("", "")],
                        "The first and the last place that addresses are given at.",
                    )
                    .if_any(),
                    number("next", "The same as next_index.").if_any(),
                    number(
                        "next_index",
                        "The first address not given yet, for one that gives many.",
                    )
                    .if_any(),
                ]],
                "",
            )],
            "The descriptors, in the order of their texts.",
        ),
    ]],
    "",
)];

const IMPORTDESCRIPTORS_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            boolean("success", "Whether it went well."),
            list("warnings", &[text("", "")], "What to be careful of.").if_any(),
            object(
                "error",
                &[&[
                    number("code", "The number of the error."),
                    text("message", "What went wrong."),
                ]],
                "What went wrong.",
            )
            .if_any(),
        ]],
        "",
    )],
    "",
)];

/// `listdescriptors`.
pub const LIST_DESCRIPTORS: MethodSpec = MethodSpec {
    name: "listdescriptors",
    category: Category::Wallet,
    params: &LIST_DESCRIPTORS_PARAMS,
    answers: LISTDESCRIPTORS_ANSWERS,
    summary: "Lists the descriptors of the wallet.",
    handler: listdescriptors,
};

/// A descriptor as it is listed.
#[derive(PartialEq, Eq)]
enum ListedText {
    Public(String),
    Private(SecretText),
}

impl ListedText {
    fn as_str(&self) -> &str {
        match self {
            ListedText::Public(text) => text,
            ListedText::Private(text) => text,
        }
    }

    fn into_json(self) -> Json {
        match self {
            ListedText::Public(text) => Json::String(text),
            ListedText::Private(text) => Json::Secret(text),
        }
    }
}

/// One descriptor.
struct ExportedDescriptor {
    text: ListedText,
    creation_time: u64,
    is_active: bool,
    is_internal: Option<bool>,
    range: Option<(i32, i32)>,
    next_index: i32,
}

fn listdescriptors(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    let is_private = scope.params.bool_or(0, false)?;
    if is_private && wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Can't get private descriptor string for watch-only wallets",
        ));
    }
    if is_private {
        ensure_unlocked(&loaded, &mut wallet)?;
    }
    let mut exported = export_descriptors(&wallet, is_private)?;
    exported.sort_by(|left, right| left.text.as_str().cmp(right.text.as_str()));
    let mut descriptors = Vec::with_capacity(exported.len());
    for info in exported {
        descriptors.push(Json::Object(descriptor_json(info)));
    }
    let mut response = JsonObject::new();
    response.push("wallet_name", Json::string(wallet.name()));
    response.push("descriptors", Json::Array(descriptors));
    Ok(Json::Object(response))
}

fn export_descriptors(
    wallet: &Wallet,
    is_private: bool,
) -> Result<Vec<ExportedDescriptor>, RpcError> {
    let keys: Option<SigningKeys> = wallet.all_signing_keys().ok();
    let mut exported = Vec::new();
    for (descriptor_id, manager) in wallet.managers() {
        let text = if is_private {
            let text = keys
                .as_ref()
                .and_then(|keys| manager.private_descriptor_string(keys));
            text.map(ListedText::Private)
        } else {
            let text = manager.descriptor_string(keys.as_ref());
            text.map(ListedText::Public)
        };
        let text = text.ok_or_else(|| {
            RpcError::new(RpcErrorCode::WalletError, "Can't get descriptor string.")
        })?;
        let role = wallet.active_role(descriptor_id);
        let range = manager
            .descriptor()
            .is_range()
            .then(|| (manager.range_start(), manager.range_end()));
        exported.push(ExportedDescriptor {
            text,
            creation_time: manager.creation_time,
            is_active: role.is_some(),
            is_internal: role,
            range,
            next_index: manager.next_index(),
        });
    }
    Ok(exported)
}

fn descriptor_json(info: ExportedDescriptor) -> JsonObject {
    let mut object = JsonObject::new();
    object.push("desc", info.text.into_json());
    object.push("timestamp", Json::unsigned(info.creation_time));
    object.push("active", Json::Bool(info.is_active));
    if let Some(is_internal) = info.is_internal {
        object.push("internal", Json::Bool(is_internal));
    }
    if let Some((start, end)) = info.range {
        let range = vec![
            Json::signed(i64::from(start)),
            Json::signed(i64::from(end) - 1),
        ];
        object.push("range", Json::Array(range));
        object.push("next", Json::signed(i64::from(info.next_index)));
        object.push("next_index", Json::signed(i64::from(info.next_index)));
    }
    object
}

/// A descriptor to import, and what the wallet does with it.
const IMPORT_REQUEST: [ParamSpec; 7] = [
    ParamSpec::required("desc", ParamType::String, "The descriptor."),
    ParamSpec::optional(
        "active",
        ParamType::Bool,
        "Whether the wallet makes its new addresses with it.",
    )
    .or_value("false"),
    ParamSpec::optional(
        "range",
        ParamType::Range,
        "The last place to derive, or the first and the last.",
    ),
    ParamSpec::optional(
        "next_index",
        ParamType::Number,
        "The place of the next address, when it is active.",
    ),
    ParamSpec::required(
        "timestamp",
        ParamType::NumberOrText,
        "When its first key was made, or \"now\": blocks before that are not read.",
    ),
    ParamSpec::optional("internal", ParamType::Bool, "Whether it takes the change.")
        .or_value("false"),
    ParamSpec::optional(
        "label",
        ParamType::String,
        "The label of its addresses, when it does not take the change.",
    )
    .or_value("\"\""),
];
const IMPORT_DESCRIPTORS_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "requests",
    ParamType::List(&[ParamSpec::item(ParamType::Object(&IMPORT_REQUEST), "")]),
    "Data to be imported",
)];

/// `importdescriptors`.
pub const IMPORT_DESCRIPTORS: MethodSpec = MethodSpec {
    name: "importdescriptors",
    category: Category::Wallet,
    params: &IMPORT_DESCRIPTORS_PARAMS,
    answers: IMPORTDESCRIPTORS_ANSWERS,
    summary: "Adds descriptors to the wallet, which then reads the chain from the oldest of their dates.\nA descriptor of several paths makes one descriptor for each of them: ten at least, and as many as take 4194304 characters together.",
    handler: importdescriptors,
};

fn importdescriptors(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    if let Some(Value::Array(requests)) = scope.params.get(0) {
        want_blocks_of(scope, requests);
    }
    let rescan = reserve_rescan(scope, &loaded)?;
    let Some(Value::Array(requests)) = scope.params.get(0) else {
        return Err(crate::rpc::params::type_error(
            scope.params.get(0).unwrap_or(&Value::Null),
            "array",
        ));
    };
    let (mut imports, last_block_time) = import_requests(scope, &loaded, requests)?;
    if imports.iter().any(|import| import.outcome.is_ok()) {
        let earliest_time = imports
            .iter()
            .map(|import| import.timestamp)
            .fold(last_block_time, i64::min);
        let known_from_time = read_from_time(scope, &loaded, &rescan, earliest_time)?;
        for import in &mut imports {
            import.refuse_if_unread(scope, known_from_time);
        }
    }
    Ok(Json::Array(imports.iter().map(Import::to_json).collect()))
}

/// The time of keys never used before, instead of a number.
const FROM_NOW: &str = "now";

/// Has the node write the blocks to come that may pay what `requests` import, before the wallet reads those it has.
fn want_blocks_of(scope: &CallScope<'_>, requests: &[Value]) {
    let chain = &scope.context.chain;
    let now = chain
        .tip()
        .map_or(0, |tip| i64::from(chain.median_time_past(&tip)));
    for request in requests {
        // One without a time is refused later, and wants nothing.
        if let Ok(timestamp) = import_timestamp(request, now) {
            want_blocks_since(chain, Some(u64::try_from(timestamp).unwrap_or(0)));
        }
    }
}

/// What became of one request.
struct Import {
    /// The time asked for, as it was written.
    asked_timestamp: i64,
    /// The time its blocks are read from: a wallet keeps none before 1.
    timestamp: i64,
    /// Asked from "now": its keys were never used before.
    is_unused_so_far: bool,
    outcome: Result<(), RpcError>,
    warnings: Vec<String>,
}

/// Its error may repeat a private key that was given.
impl Drop for Import {
    fn drop(&mut self) {
        if let Err(error) = &mut self.outcome {
            error.message.zeroize();
        }
    }
}

impl Import {
    /// Turns a success into an error when blocks that may pay the descriptor could not be read:
    /// the wallet knows every block from `known_from_time` on.
    fn refuse_if_unread(&mut self, scope: &CallScope<'_>, known_from_time: i64) {
        if known_from_time <= self.timestamp || self.outcome.is_err() {
            return;
        }
        let loss = BlockLoss::from_height(scope, 0);
        // A node that prunes keeps, far from the tip, few of the blocks it has just connected: they pay no key of now.
        if self.is_unused_so_far && loss == BlockLoss::Pruned {
            return;
        }
        let missing_time = known_from_time - TIMESTAMP_WINDOW_SECONDS - 1;
        let mut message = format!(
            "Rescan failed for descriptor with timestamp {}. There was an error reading a block from time {missing_time}, which is after or within {TIMESTAMP_WINDOW_SECONDS} seconds of key creation, and could contain transactions pertaining to the desc. As a result, transactions and coins using this desc may not appear in the wallet.",
            self.asked_timestamp
        );
        message.push_str(match loss {
            BlockLoss::Pruned => {
                " This error could be caused by pruning or data corruption (see debug.log for details) and could be dealt with by downloading and rescanning the relevant blocks (see -reindex option and rescanblockchain RPC)."
            }
            BlockLoss::HistoryUnderWay => {
                " This error is likely caused by an in-progress assumeutxo background sync. Check logs or getchainstates RPC for assumeutxo background sync progress and try again later."
            }
            BlockLoss::Unexplained => {
                " This error could potentially caused by data corruption. If the issue persists you may want to reindex (see -reindex option)."
            }
        });
        self.outcome = Err(RpcError::new(RpcErrorCode::MiscError, &message));
    }

    fn to_json(&self) -> Json {
        let mut result = JsonObject::new();
        match &self.outcome {
            Ok(()) => result.push("success", Json::Bool(true)),
            Err(error) => {
                result.push("success", Json::Bool(false));
                result.push("error", error.to_json());
            }
        }
        super::push_warnings(&mut result, &self.warnings);
        Json::Object(result)
    }
}

/// Imports each request, and gives the time of the wallet's last block.
fn import_requests(
    scope: &CallScope<'_>,
    loaded: &LoadedWallet,
    requests: &[Value],
) -> Result<(Vec<Import>, i64), RpcError> {
    let mut wallet = loaded.lock();
    ensure_unlocked(loaded, &mut wallet)?;
    let chain = &scope.context.chain;
    let last_entry = wallet
        .last_block()
        .and_then(|block| chain.entry_of(&block.block_hash))
        .or_else(|| chain.tip());
    let (last_block_time, now) = last_entry.map_or((0, 0), |entry| {
        (
            i64::from(entry.header.time),
            i64::from(chain.median_time_past(&entry)),
        )
    });
    let mut imports = Vec::with_capacity(requests.len());
    for request in requests {
        let asked_timestamp = import_timestamp(request, now)?;
        let timestamp = asked_timestamp.max(1);
        let (outcome, warnings) = process_import(&mut wallet, request, timestamp);
        imports.push(Import {
            asked_timestamp,
            timestamp,
            is_unused_so_far: is_asked_from_now(request),
            outcome,
            warnings,
        });
    }
    Ok((imports, last_block_time))
}

fn is_asked_from_now(request: &Value) -> bool {
    request.get("timestamp").and_then(Value::as_str) == Some(FROM_NOW)
}

fn import_timestamp(request: &Value, now: i64) -> Result<i64, RpcError> {
    let Some(timestamp) = request.get("timestamp") else {
        return Err(RpcError::new(
            RpcErrorCode::TypeError,
            "Missing required timestamp field for key",
        ));
    };
    match timestamp {
        Value::Number(_) => integer_of(timestamp),
        Value::String(text) if text == FROM_NOW => Ok(now),
        other => Err(RpcError::new(
            RpcErrorCode::TypeError,
            &format!(
                "Expected number or \"now\" timestamp value for key. got type {}",
                crate::rpc::protocol::type_name(other)
            ),
        )),
    }
}

fn invalid_parameter(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, message)
}

/// The parts of one request, checked.
struct ImportRequest {
    parsed: crate::wallet::descriptor::ParsedDescriptors,
    is_active: bool,
    label: String,
    has_label: bool,
    is_internal: Option<bool>,
    range: (i32, i32, i32),
}

/// The outcome of one request and its warnings.
fn process_import(
    wallet: &mut Wallet,
    request: &Value,
    timestamp: i64,
) -> (Result<(), RpcError>, Vec<String>) {
    let mut warnings = Vec::new();
    let outcome = read_request(wallet, request, &mut warnings)
        .and_then(|checked| import_checked(wallet, &checked, timestamp, &mut warnings));
    (outcome, warnings)
}

fn read_request(
    wallet: &Wallet,
    request: &Value,
    warnings: &mut Vec<String>,
) -> Result<ImportRequest, RpcError> {
    let Some(descriptor_value) = request.get("desc") else {
        return Err(invalid_parameter("Descriptor not found."));
    };
    let Value::String(text) = descriptor_value else {
        return Err(crate::rpc::params::type_error(descriptor_value, "string"));
    };
    let is_active = bool_member(request, "active")?.unwrap_or(false);
    let label = label_from_value(request.get("label"))?;
    let parsed = parse(text, wallet.chain(), ChecksumRequirement::Required)
        .map_err(|error| RpcError::repeating(RpcErrorCode::InvalidAddressOrKey, error.message))?;
    let mut is_internal = None;
    if request.get("internal").is_some() {
        if parsed.descriptors.len() > 1 {
            return Err(RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                "Cannot have multipath descriptor while also specifying 'internal'",
            ));
        }
        is_internal = bool_member(request, "internal")?;
    }
    let range = read_range(wallet, request, &parsed, warnings)?;
    Ok(ImportRequest {
        parsed,
        is_active,
        label,
        has_label: request.get("label").is_some(),
        is_internal,
        range,
    })
}

fn bool_member(request: &Value, name: &str) -> Result<Option<bool>, RpcError> {
    match request.get(name) {
        None => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(other) => Err(crate::rpc::params::type_error(other, "bool")),
    }
}

/// The range checks: `(range_start, range_end exclusive, next_index)`.
fn read_range(
    wallet: &Wallet,
    request: &Value,
    parsed: &crate::wallet::descriptor::ParsedDescriptors,
    warnings: &mut Vec<String>,
) -> Result<(i32, i32, i32), RpcError> {
    let is_range = parsed
        .descriptors
        .first()
        .is_some_and(crate::wallet::descriptor::Descriptor::is_range);
    if !is_range {
        if request.get("range").is_some() {
            return Err(invalid_parameter(
                "Range should not be specified for an un-ranged descriptor",
            ));
        }
        return Ok((0, 1, 0));
    }
    let (start, end) = if let Some(range) = request.get("range") {
        let (low, high) = parse_descriptor_range(range)?;
        (low, high.saturating_add(1))
    } else {
        warnings.push("Range not given, using default keypool range".to_owned());
        (0, i64::from(wallet.options().keypool_size))
    };
    let mut next_index = start;
    if let Some(next) = request.get("next_index") {
        next_index = integer_of(next)?;
        if next_index < start || next_index >= end {
            return Err(invalid_parameter("next_index is out of range"));
        }
    }
    let as_position = |value: i64| {
        i32::try_from(value).map_err(|_| invalid_parameter("End of range is too high"))
    };
    Ok((
        as_position(start)?,
        as_position(end)?,
        as_position(next_index)?,
    ))
}

/// The positions `value` gives, its end or `[begin, end]`, both included.
pub(crate) fn parse_descriptor_range(value: &Value) -> Result<(i64, i64), RpcError> {
    let (low, high) = match value {
        Value::Number(_) => (0, integer_of(value)?),
        Value::Array(bounds) if bounds.len() == 2 && bounds.iter().all(Value::is_number) => {
            let [low_value, high_value] = bounds.as_slice() else {
                return Err(invalid_parameter(
                    "Range must be specified as end or as [begin,end]",
                ));
            };
            let low = integer_of(low_value)?;
            let high = integer_of(high_value)?;
            if low > high {
                return Err(invalid_parameter(
                    "Range specified as [begin,end] must not have begin after end",
                ));
            }
            (low, high)
        }
        _ => {
            return Err(invalid_parameter(
                "Range must be specified as end or as [begin,end]",
            ));
        }
    };
    if low < 0 {
        return Err(invalid_parameter("Range should be greater or equal than 0"));
    }
    if high >> 31 != 0 {
        return Err(invalid_parameter("End of range is too high"));
    }
    if high >= low.saturating_add(MAX_RANGE_SPAN) {
        return Err(invalid_parameter("Range is too large"));
    }
    Ok((low, high))
}

/// The checks of a parsed request, then each descriptor added and (de)activated.
fn import_checked(
    wallet: &mut Wallet,
    checked: &ImportRequest,
    timestamp: i64,
    warnings: &mut Vec<String>,
) -> Result<(), RpcError> {
    let Some(first) = checked.parsed.descriptors.first() else {
        return Err(invalid_parameter("Descriptor not found."));
    };
    check_import_rules(wallet, checked, first)?;
    let descriptor_count = checked.parsed.descriptors.len();
    for (position, descriptor) in checked.parsed.descriptors.iter().enumerate() {
        let is_internal = match descriptor_count {
            2 => position == 1,
            _ => checked.is_internal.unwrap_or(false),
        };
        if descriptor
            .expand(0, Some(&checked.parsed.keys), None)
            .is_err()
        {
            return Err(RpcError::new(
                RpcErrorCode::WalletError,
                "Cannot expand descriptor. Probably because of hardened derivations without private keys provided",
            ));
        }
        warnings.extend(descriptor.warnings());
        check_private_keys(wallet, checked, descriptor, warnings)?;
        if !descriptor.has_scripts() {
            check_key_kept_for_later(wallet, descriptor)?;
        }
        let import = DescriptorImport {
            descriptor: descriptor.clone(),
            keys: checked.parsed.keys.clone(),
            range: checked.range,
            creation_time: u64::try_from(timestamp).unwrap_or(1),
            label: checked.label.clone(),
            is_internal,
        };
        let descriptor_id = wallet.import_descriptor(&import).map_err(|message| {
            let text = descriptor.to_string_public(wallet.chain());
            RpcError::new(
                RpcErrorCode::WalletError,
                &format!("Could not add descriptor '{text}': {message}"),
            )
        })?;
        let activation = Activation {
            descriptor_id,
            output_type: descriptor.output_type(),
            is_internal,
            is_active: checked.is_active,
        };
        set_activation(wallet, &activation, warnings)?;
    }
    Ok(())
}

fn check_import_rules(
    wallet: &Wallet,
    checked: &ImportRequest,
    first: &crate::wallet::descriptor::Descriptor,
) -> Result<(), RpcError> {
    if checked.is_active && !first.is_range() {
        return Err(invalid_parameter("Active descriptors must be ranged"));
    }
    if checked.parsed.descriptors.len() > 1 && checked.has_label {
        return Err(invalid_parameter(
            "Multipath descriptors should not have a label",
        ));
    }
    if first.is_range() && checked.has_label {
        return Err(invalid_parameter(
            "Ranged descriptors should not have a label",
        ));
    }
    if checked.is_internal == Some(true) && checked.has_label {
        return Err(invalid_parameter(
            "Internal addresses should not have a label",
        ));
    }
    if checked.is_active && !first.is_single_type() {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Combo descriptors cannot be set to active",
        ));
    }
    if wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) && !checked.parsed.keys.is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Cannot import private keys to a wallet with private keys disabled",
        ));
    }
    Ok(())
}

fn check_private_keys(
    wallet: &Wallet,
    checked: &ImportRequest,
    descriptor: &crate::wallet::descriptor::Descriptor,
    warnings: &mut Vec<String>,
) -> Result<(), RpcError> {
    if wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Ok(());
    }
    if checked.parsed.keys.is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Cannot import descriptor without private keys to a wallet with private keys enabled",
        ));
    }
    if !descriptor_has_all_private_keys(descriptor, &checked.parsed.keys) {
        warnings.push(
            "Not all private keys provided. Some wallet functionality may return unexpected errors"
                .to_owned(),
        );
    }
    Ok(())
}

/// A key kept for later, `unused()`: one the wallet can sign with, and does not have yet.
fn check_key_kept_for_later(
    wallet: &Wallet,
    descriptor: &crate::wallet::descriptor::Descriptor,
) -> Result<(), RpcError> {
    let refused = |message: &str| Err(RpcError::new(RpcErrorCode::WalletError, message));
    if wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return refused("Cannot import unused() to wallet without private keys enabled");
    }
    for expression in descriptor.key_expressions() {
        let key_id = expression.root_key_id();
        if key_id.is_some_and(|key_id| wallet.has_private_key_of(&key_id)) {
            return refused(
                "Cannot import an unused() descriptor when its private key is already in the wallet",
            );
        }
    }
    Ok(())
}

/// Every key expression has its private key.
fn descriptor_has_all_private_keys(
    descriptor: &crate::wallet::descriptor::Descriptor,
    keys: &SigningKeys,
) -> bool {
    let expressions = descriptor.key_expressions();
    let mut signers = expressions.iter().flat_map(|key| key.signers());
    signers.all(|key| {
        let key_id = key.root_key_id();
        key_id.is_some_and(|key_id| keys.get(&key_id).is_some())
    })
}

/// What becomes of an imported descriptor's activation.
struct Activation {
    descriptor_id: crate::wallet::storage::records::DescriptorId,
    output_type: Option<crate::wallet::descriptor::OutputType>,
    is_internal: bool,
    is_active: bool,
}

fn set_activation(
    wallet: &mut Wallet,
    activation: &Activation,
    warnings: &mut Vec<String>,
) -> Result<(), RpcError> {
    let Some(output_type) = activation.output_type else {
        if activation.is_active {
            warnings.push("Unknown output type, cannot set descriptor to active.".to_owned());
        }
        return Ok(());
    };
    let outcome = if activation.is_active {
        wallet.activate_descriptor(
            activation.descriptor_id,
            output_type,
            activation.is_internal,
        )
    } else {
        wallet.deactivate_descriptor(
            activation.descriptor_id,
            output_type,
            activation.is_internal,
        )
    };
    outcome.map_err(|error| RpcError::new(RpcErrorCode::WalletError, &error.to_string()))
}
