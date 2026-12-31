//! `getdescriptorinfo` and `deriveaddresses`: an output descriptor read, and the addresses it gives.

use crate::chain::ChainName;
use crate::rpc::addresses::encode_destination;
use crate::rpc::answers::{Answer, boolean, list, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::script_display::{OutputType, descriptor_checksum, extract_destination, solve};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::descriptor::{ChecksumRequirement, Descriptor, ParsedDescriptors, parse};
use crate::wallet::rpc::descriptors::parse_descriptor_range;

const GETDESCRIPTORINFO_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "descriptor",
    ParamType::String,
    "The descriptor.",
)];
const DERIVEADDRESSES_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("descriptor", ParamType::String, "The descriptor."),
    ParamSpec::optional(
        "range",
        ParamType::Range,
        "For a descriptor of many addresses: the place of the last one, or [first, last].",
    ),
];

const GETDESCRIPTORINFO_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("descriptor", "The descriptor."),
        list(
            "multipath_expansion",
            &[text("", "")],
            "One descriptor for each of its paths.",
        )
        .if_any(),
        text(
            "checksum",
            "The checksum of the descriptor as it was given.",
        ),
        boolean("isrange", "Whether it gives many addresses."),
        boolean(
            "issolvable",
            "Whether everything needed to spend is known, but for the signatures.",
        ),
        boolean("hasprivatekeys", "Whether a private key was given in it."),
    ]],
    "",
)];

const DERIVEADDRESSES_ANSWERS: &[Answer] = &[
    list("", &[text("", "")], "").when("the descriptor has one path"),
    list("", &[list("", &[text("", "")], "")], "").when("the descriptor has several paths"),
];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getdescriptorinfo",
        category: Category::Util,
        params: &GETDESCRIPTORINFO_PARAMS,
        answers: GETDESCRIPTORINFO_ANSWERS,
        summary: "Analyses a descriptor.\nA descriptor of several paths makes one descriptor for each of them: ten at least, and as many as take 4194304 characters together.",
        handler: getdescriptorinfo,
    },
    MethodSpec {
        name: "deriveaddresses",
        category: Category::Util,
        params: &DERIVEADDRESSES_PARAMS,
        answers: DERIVEADDRESSES_ANSWERS,
        summary: "Gives the address of a descriptor, or each of them.\nA descriptor of several paths makes one descriptor for each of them: ten at least, and as many as take 4194304 characters together.",
        handler: deriveaddresses,
    },
];

/// The descriptor at the first position, read, and the text it was read from.
fn read_descriptor<'call>(
    scope: &CallScope<'call>,
    requirement: ChecksumRequirement,
) -> Result<(&'call str, ParsedDescriptors), RpcError> {
    let text = scope.params.string(0)?;
    let parsed = parse(text, scope.context.chain_name(), requirement)
        .map_err(|error| RpcError::repeating(RpcErrorCode::InvalidAddressOrKey, error.message))?;
    Ok((text, parsed))
}

/// The first descriptor of `parsed`: a text that reads gives one at least.
fn first_of(parsed: &ParsedDescriptors) -> Result<&Descriptor, RpcError> {
    parsed
        .descriptors
        .first()
        .ok_or_else(|| RpcError::new(RpcErrorCode::InvalidAddressOrKey, ""))
}

fn getdescriptorinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let (text, parsed) = read_descriptor(scope, ChecksumRequirement::Optional)?;
    let chain = scope.context.chain_name();
    let first = first_of(&parsed)?;
    let mut object = JsonObject::new();
    object.push("descriptor", Json::String(first.to_string_public(chain)));
    if parsed.descriptors.len() > 1 {
        let every_path = parsed
            .descriptors
            .iter()
            .map(|descriptor| Json::String(descriptor.to_string_public(chain)))
            .collect();
        object.push("multipath_expansion", Json::Array(every_path));
    }
    let body = text.split('#').next().unwrap_or(text);
    object.push("checksum", Json::String(descriptor_checksum(body)));
    object.push("isrange", Json::Bool(first.is_range()));
    object.push("issolvable", Json::Bool(first.is_solvable()));
    object.push("hasprivatekeys", Json::Bool(!parsed.keys.is_empty()));
    Ok(Json::Object(object))
}

fn deriveaddresses(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let invalid = |message| RpcError::new(RpcErrorCode::InvalidParameter, message);
    let asked_range = scope
        .params
        .get(1)
        .map(parse_descriptor_range)
        .transpose()?;
    let (_text, parsed) = read_descriptor(scope, ChecksumRequirement::Required)?;
    let is_range = first_of(&parsed)?.is_range();
    if !is_range && asked_range.is_some() {
        return Err(invalid(
            "Range should not be specified for an un-ranged descriptor",
        ));
    }
    if is_range && asked_range.is_none() {
        return Err(invalid("Range must be specified for a ranged descriptor"));
    }
    let positions = asked_range.unwrap_or((0, 0));
    let chain = scope.context.chain_name();
    let mut by_path = Vec::with_capacity(parsed.descriptors.len());
    for descriptor in &parsed.descriptors {
        by_path.push(addresses_of(descriptor, &parsed, positions, chain)?);
    }
    // One list for a single path, a list of them for several.
    if by_path.len() == 1 {
        return Ok(by_path.remove(0));
    }
    Ok(Json::Array(by_path))
}

/// The addresses of `descriptor` at each of `positions`, both ends included.
fn addresses_of(
    descriptor: &Descriptor,
    parsed: &ParsedDescriptors,
    (first, last): (i64, i64),
    chain: ChainName,
) -> Result<Json, RpcError> {
    let mut addresses = Vec::new();
    for position in first..=last {
        let expanded = u32::try_from(position)
            .ok()
            .and_then(|position| descriptor.expand(position, Some(&parsed.keys), None).ok());
        let Some((expanded, _cache)) = expanded else {
            return Err(RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                "Cannot derive script without private keys",
            ));
        };
        let script_count = expanded.script_pubkeys.len();
        for script in &expanded.script_pubkeys {
            if let Some(destination) = extract_destination(script) {
                let address = encode_destination(&destination, chain);
                addresses.push(Json::String(address));
                continue;
            }
            // `combo()` gives a key alone too, which has no address.
            let is_one_of_a_combo =
                script_count > 1 && matches!(solve(script), OutputType::PublicKey(_));
            if !is_one_of_a_combo {
                return Err(RpcError::new(
                    RpcErrorCode::InvalidAddressOrKey,
                    "Descriptor does not have a corresponding address",
                ));
            }
        }
    }
    Ok(Json::Array(addresses))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::rpc::context::RpcContext;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;

    const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    /// BIP32's first test vector, its master key as a test chain writes it.
    const EXTENDED: &str = "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp";

    fn call(method: &str, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(&RpcContext::for_tests(), &call)
    }

    fn with_checksum(body: &str) -> String {
        format!("{body}#{}", descriptor_checksum(body))
    }

    #[test]
    fn passing_a_descriptor_gives_its_address() {
        let text = with_checksum(&format!("wpkh({KEY})"));

        let addresses = call("deriveaddresses", json!([text])).unwrap();

        assert_eq!(
            addresses.to_compact_string(),
            "[\"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080\"]"
        );
    }

    #[test]
    fn breaking_a_range_where_none_belongs_and_none_where_one_does_are_refused() {
        let invalid = |message| Err(RpcError::new(RpcErrorCode::InvalidParameter, message));
        let alone = with_checksum(&format!("wpkh({KEY})"));
        let ranged = with_checksum(&format!("wpkh({EXTENDED}/0/*)"));

        assert_eq!(
            call("deriveaddresses", json!([alone, 5])),
            invalid("Range should not be specified for an un-ranged descriptor")
        );
        assert_eq!(
            call("deriveaddresses", json!([ranged])),
            invalid("Range must be specified for a ranged descriptor")
        );
        assert_eq!(
            call("deriveaddresses", json!([with_checksum("raw(6a)")])),
            Err(RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                "Descriptor does not have a corresponding address"
            ))
        );
        assert_eq!(
            call("deriveaddresses", json!([format!("wpkh({KEY})")])),
            Err(RpcError::new(
                RpcErrorCode::InvalidAddressOrKey,
                "Missing checksum"
            ))
        );
    }

    #[test]
    fn neutral_a_descriptor_read_comes_back_as_it_was() {
        let text = with_checksum(&format!("wpkh({KEY})"));

        let Json::Object(information) = call("getdescriptorinfo", json!([text])).unwrap() else {
            panic!("an object");
        };

        assert_eq!(information.get("descriptor"), Some(&Json::string(&text)));
        assert_eq!(information.get("isrange"), Some(&Json::Bool(false)));
        assert_eq!(information.get("issolvable"), Some(&Json::Bool(true)));
        assert_eq!(information.get("hasprivatekeys"), Some(&Json::Bool(false)));
    }

    /// The other way: a script or an address says nothing of its keys, so nobody can spend with it.
    #[test]
    fn inverse_a_script_alone_is_not_solvable() {
        for text in [
            "raw(51)",
            "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)",
        ] {
            let Json::Object(information) = call("getdescriptorinfo", json!([text])).unwrap()
            else {
                panic!("an object");
            };
            assert_eq!(information.get("issolvable"), Some(&Json::Bool(false)));
        }
    }

    #[test]
    fn derived_two_paths_give_two_lists_of_the_same_length() {
        let text = with_checksum(&format!("wpkh({EXTENDED}/<0;1>/*)"));

        let Json::Array(lists) = call("deriveaddresses", json!([text, [2, 4]])).unwrap() else {
            panic!("a list");
        };

        assert_eq!(lists.len(), 2);
        for list in &lists {
            let Json::Array(addresses) = list else {
                panic!("a list");
            };
            assert_eq!(addresses.len(), 3);
        }
        assert_ne!(lists.first(), lists.last());
    }
}
