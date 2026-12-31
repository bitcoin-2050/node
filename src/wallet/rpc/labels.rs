//! The labels of addresses: `setlabel`, `getaddressesbylabel`, `listlabels`.

use std::collections::{BTreeMap, BTreeSet};

use super::{label_from_value, wallet_for_request};
use crate::rpc::addresses::{Destination, decode_destination};
use crate::rpc::answers::{Answer, NOTHING, list, map, object, text};
use crate::rpc::destination_order::OrderedDestination;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::model::Wallet;
use crate::wallet::model::addresses::AddressPurpose;

/// The purpose shown for an address book entry that has none.
const UNKNOWN_PURPOSE: &str = "unknown";

const SET_LABEL_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("address", ParamType::String, "The address to name."),
    ParamSpec::required("label", ParamType::String, "Its label."),
];

const GETADDRESSESBYLABEL_ANSWERS: &[Answer] = &[map(
    "",
    &object(
        "",
        &[&[text(
            "purpose",
            "What the address is for: \"send\" or \"receive\".",
        )]],
        "",
    ),
    "",
)];

/// `setlabel`.
pub const SET_LABEL: MethodSpec = MethodSpec {
    name: "setlabel",
    category: Category::Wallet,
    params: &SET_LABEL_PARAMS,
    answers: &[NOTHING],
    summary: "Gives a label to an address.",
    handler: setlabel,
};

const GET_ADDRESSES_BY_LABEL_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "label",
    ParamType::String,
    "The label.",
)];

/// `getaddressesbylabel`.
pub const GET_ADDRESSES_BY_LABEL: MethodSpec = MethodSpec {
    name: "getaddressesbylabel",
    category: Category::Wallet,
    params: &GET_ADDRESSES_BY_LABEL_PARAMS,
    answers: GETADDRESSESBYLABEL_ANSWERS,
    summary: "Lists the addresses that have a label.",
    handler: getaddressesbylabel,
};

const LIST_LABELS_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "purpose",
    ParamType::String,
    "Only the labels of addresses to be paid at (\"receive\") or that the wallet paid (\"send\"); an empty text is for both.",
)];

/// `listlabels`.
pub const LIST_LABELS: MethodSpec = MethodSpec {
    name: "listlabels",
    category: Category::Wallet,
    params: &LIST_LABELS_PARAMS,
    answers: &[list("", &[text("", "")], "")],
    summary: "Lists the labels of the wallet.",
    handler: listlabels,
};

/// An address book entry with its label; an address without one is change, which the commands on
/// labels leave out.
pub(super) struct LabelledAddress<'wallet> {
    /// The address, as text.
    pub(super) address: &'wallet str,
    pub(super) label: &'wallet str,
    /// `receive` or `send`, when recorded.
    pub(super) purpose: Option<&'wallet str>,
}

/// The addresses of `wallet` whose label is wanted, in the order the commands list them. An address is read
/// from its text once its label is: a wallet has thousands of them, and few bear one label.
pub(super) fn labelled_addresses(
    wallet: &Wallet,
    is_wanted: impl Fn(&str) -> bool,
) -> BTreeMap<OrderedDestination, LabelledAddress<'_>> {
    let mut labelled = BTreeMap::new();
    for (address, entry) in wallet.address_book() {
        let Some(label) = entry.label.as_deref().filter(|label| is_wanted(label)) else {
            continue;
        };
        let Ok(destination) = decode_destination(address, wallet.chain()) else {
            continue;
        };
        labelled.insert(
            OrderedDestination(destination),
            LabelledAddress {
                address,
                label,
                purpose: entry.purpose.as_deref(),
            },
        );
    }
    labelled
}

/// The address at `position`.
///
/// # Errors
///
/// "Invalid Bitcoin address".
pub(super) fn address_param(
    scope: &CallScope<'_>,
    position: usize,
    wallet: &Wallet,
) -> Result<Destination, RpcError> {
    decode_destination(scope.params.string(position)?, wallet.chain())
        .map_err(|_| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Invalid Bitcoin address"))
}

fn setlabel(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    let destination = address_param(scope, 0, &wallet)?;
    let label = label_from_value(scope.params.get(1))?;
    let purpose = if wallet.is_mine(&destination.script_pubkey()) {
        AddressPurpose::Receive
    } else {
        AddressPurpose::Send
    };
    let address = crate::rpc::addresses::encode_destination(&destination, wallet.chain());
    wallet
        .set_address_book(&address, Some(&label), Some(purpose))
        .map_err(|error| {
            RpcError::new(
                RpcErrorCode::WalletError,
                &format!("Error: the wallet could not keep the label: {error}"),
            )
        })?;
    Ok(Json::Null)
}

fn getaddressesbylabel(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = loaded.lock();
    let label = label_from_value(scope.params.get(0))?;
    let mut addresses = JsonObject::new();
    for labelled in labelled_addresses(&wallet, |other| other == label).values() {
        let mut facts = JsonObject::new();
        let purpose = labelled.purpose.unwrap_or(UNKNOWN_PURPOSE);
        facts.push("purpose", Json::string(purpose));
        addresses.push(labelled.address, Json::Object(facts));
    }
    if addresses.is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::WalletInvalidLabelName,
            &format!("No addresses with label {label}"),
        ));
    }
    Ok(Json::Object(addresses))
}

/// The purpose asked, none for an absent or empty parameter.
fn purpose_param(scope: &CallScope<'_>) -> Result<Option<AddressPurpose>, RpcError> {
    if scope.params.get(0).is_none() {
        return Ok(None);
    }
    match scope.params.string(0)? {
        "" => Ok(None),
        "send" => Ok(Some(AddressPurpose::Send)),
        "receive" => Ok(Some(AddressPurpose::Receive)),
        _ => Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid 'purpose' argument, must be a known purpose string, typically 'send', or 'receive'.",
        )),
    }
}

/// The labels of the addresses with this purpose, or with any. One address read is enough to know that its
/// label is in use.
fn labels_in_use<'wallet>(
    wallet: &'wallet Wallet,
    purpose: Option<&str>,
) -> BTreeSet<&'wallet str> {
    let mut labels = BTreeSet::new();
    for (address, entry) in wallet.address_book() {
        let Some(label) = entry.label.as_deref() else {
            continue;
        };
        let has_purpose = purpose.is_none() || entry.purpose.as_deref() == purpose;
        if has_purpose
            && !labels.contains(label)
            && decode_destination(address, wallet.chain()).is_ok()
        {
            labels.insert(label);
        }
    }
    labels
}

fn listlabels(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let wallet = loaded.lock();
    let purpose = purpose_param(scope)?.map(AddressPurpose::name);
    let names = labels_in_use(&wallet, purpose);
    let names = names.into_iter().map(Json::string);
    Ok(Json::Array(names.collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::addresses::ADDRESSES_READ;
    use crate::wallet::descriptor::OutputType;
    use crate::wallet::model::test_support::test_wallet;

    const RENT_COUNT: usize = 2;
    const SHOP_COUNT: usize = 40;

    /// A wallet with a few addresses labelled `rent`, and many labelled `shop`.
    fn labelled_wallet() -> Wallet {
        let mut wallet = test_wallet();
        for (label, address_count) in [("rent", RENT_COUNT), ("shop", SHOP_COUNT)] {
            for _ in 0..address_count {
                wallet
                    .new_receiving_script(OutputType::Bech32, label)
                    .unwrap();
            }
        }
        ADDRESSES_READ.set(0);
        wallet
    }

    #[test]
    fn derived_the_addresses_of_a_label_are_found_without_reading_the_others() {
        let wallet = labelled_wallet();

        let rent = labelled_addresses(&wallet, |label| label == "rent");

        assert_eq!(rent.len(), RENT_COUNT);
        assert!(rent.values().all(|labelled| labelled.label == "rent"));
        assert_eq!(ADDRESSES_READ.get(), RENT_COUNT);
    }

    #[test]
    fn derived_the_labels_in_use_are_known_from_one_address_of_each() {
        let wallet = labelled_wallet();

        let labels = labels_in_use(&wallet, None);

        assert_eq!(labels.into_iter().collect::<Vec<_>>(), ["rent", "shop"]);
        assert_eq!(ADDRESSES_READ.get(), 2);
    }
}
