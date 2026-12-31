//! What several commands take, down to the members of an object and the items of a list: told once here.

use super::params::{ParamSpec, ParamType};

const TXID: ParamSpec = ParamSpec::required(
    "txid",
    ParamType::Hex,
    "The transaction that has the output.",
);
const VOUT: ParamSpec =
    ParamSpec::required("vout", ParamType::Number, "The place of the output in it.");
const SEQUENCE: ParamSpec =
    ParamSpec::optional("sequence", ParamType::Number, "The sequence number.")
        .or_else_told("what replaceable and locktime need");
const AMOUNT_TO_AN_ADDRESS: ParamSpec = ParamSpec::required(
    "address",
    ParamType::Amount,
    "The name is an address, and the value what it receives, in BTC.",
);

/// An output, by its transaction and its place.
pub(crate) const OUTPOINTS: &[ParamSpec] = &[ParamSpec::item(ParamType::Object(&[TXID, VOUT]), "")];
/// An input, for a transaction made by hand.
pub(crate) const INPUTS: &[ParamSpec] = &[ParamSpec::item(
    ParamType::Object(&[TXID, VOUT, SEQUENCE]),
    "",
)];
/// An input, for a transaction that the wallet finishes.
pub(crate) const INPUTS_AND_WEIGHTS: &[ParamSpec] = &[ParamSpec::item(
    ParamType::Object(&[
        TXID,
        VOUT,
        SEQUENCE,
        ParamSpec::optional(
            "weight",
            ParamType::Number,
            "The most weight units that the input takes once signed.",
        )
        .or_else_told("what the wallet and solving_data tell"),
    ]),
    "",
)];
/// What an input that the wallet cannot sign will weigh.
pub(crate) const WEIGHTS: &[ParamSpec] = &[ParamSpec::item(
    ParamType::Object(&[
        TXID,
        VOUT,
        ParamSpec::required(
            "weight",
            ParamType::Number,
            "The most weight units that the input takes once signed.",
        ),
    ]),
    "",
)];
/// The amount of each address, under its name.
pub(crate) const AMOUNTS: ParamType = ParamType::Named(&AMOUNT_TO_AN_ADDRESS);
/// The outputs of a transaction to make.
pub(crate) const OUTPUTS: &[ParamSpec] = &[
    ParamSpec::item(AMOUNTS, ""),
    ParamSpec::item(
        ParamType::Object(&[ParamSpec::required(
            "data",
            ParamType::Hex,
            "Bytes that the transaction carries and that nobody can spend, in hexadecimal.",
        )]),
        "",
    ),
];
/// The outputs that a transaction spends, for who signs without the chain.
pub(crate) const PREVIOUS_OUTPUTS: &[ParamSpec] = &[ParamSpec::item(
    ParamType::Object(&[
        TXID,
        VOUT,
        ParamSpec::required("scriptPubKey", ParamType::Hex, "Its script."),
        ParamSpec::optional(
            "redeemScript",
            ParamType::Hex,
            "The script behind the hash, for P2SH.",
        ),
        ParamSpec::optional(
            "witnessScript",
            ParamType::Hex,
            "The script behind the hash, for P2WSH.",
        ),
        ParamSpec::optional(
            "amount",
            ParamType::Amount,
            "Its amount, in BTC, which a segwit signature needs.",
        ),
    ]),
    "",
)];
/// Descriptors, each alone or with how many of its addresses are wanted.
pub(crate) const DESCRIPTORS: &[ParamSpec] = &[
    ParamSpec::item(ParamType::String, "A descriptor."),
    ParamSpec::item(
        ParamType::Object(&[
            ParamSpec::required("desc", ParamType::String, "A descriptor."),
            ParamSpec::optional(
                "range",
                ParamType::Range,
                "The last place to derive, or the first and the last.",
            )
            .or_value("1000"),
        ]),
        "A descriptor, and how far to derive it.",
    ),
];
pub(crate) const TEXTS: &[ParamSpec] = &[ParamSpec::item(ParamType::String, "")];
pub(crate) const HEXES: &[ParamSpec] = &[ParamSpec::item(ParamType::Hex, "")];
pub(crate) const NUMBERS: &[ParamSpec] = &[ParamSpec::item(ParamType::Number, "")];
