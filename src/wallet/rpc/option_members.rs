//! The members of the options that the commands of the wallet share: each is told once, whichever commands take it.

use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::shared_params;

/// Whether the coins given stand alone, when the call does not say.
pub(super) const ALONE_WHEN_GIVEN: &str = "false with inputs, true without";
/// Whether a payment may be replaced, when the call does not say.
pub(super) const AS_THE_WALLET_SAYS: &str = "what -walletrbf says";

pub(super) const ADD_INPUTS: ParamSpec = ParamSpec::optional(
    "add_inputs",
    ParamType::Bool,
    "Whether the wallet may add coins to those given.",
);
pub(super) const INCLUDE_UNSAFE: ParamSpec = ParamSpec::optional(
    "include_unsafe",
    ParamType::Bool,
    "Whether coins that others paid and that are not confirmed yet, or that a replacement pays, may be spent.",
).or_value("false");
pub(super) const MINCONF: ParamSpec = ParamSpec::optional(
    "minconf",
    ParamType::Number,
    "Spend only coins with at least this many confirmations.",
)
.or_value("0");
pub(super) const MAXCONF: ParamSpec = ParamSpec::optional(
    "maxconf",
    ParamType::Number,
    "Spend only coins with at most this many confirmations.",
);
pub(super) const CHANGE_TYPE: ParamSpec = ParamSpec::optional(
    "change_type",
    ParamType::String,
    "The kind of address that takes the change: \"legacy\", \"p2sh-segwit\", \"bech32\" or \"bech32m\".",
).or_else_told("what -changetype says");
pub(super) const FEE_RATE: ParamSpec =
    ParamSpec::optional("fee_rate", ParamType::Amount, "The fee rate, in sat/vB.")
        .or_else_told("what the wallet estimates");
pub(super) const FEE_RATE_PER_KVB: ParamSpec =
    ParamSpec::optional("feeRate", ParamType::Amount, "The fee rate, in BTC/kvB.")
        .or_else_told("what the wallet estimates");
pub(super) const MAX_TX_WEIGHT: ParamSpec = ParamSpec::optional(
    "max_tx_weight",
    ParamType::Number,
    "The most weight units that the transaction may take.",
)
.or_value("400000");
pub(super) const INPUT_WEIGHTS: ParamSpec = ParamSpec::optional(
    "input_weights",
    ParamType::List(shared_params::WEIGHTS),
    "The inputs whose weight the wallet cannot know, each with its txid, its vout and its weight once signed.",
);
pub(super) const CONF_TARGET: ParamSpec = ParamSpec::optional(
    "conf_target",
    ParamType::Number,
    "In how many blocks the transaction is to be confirmed.",
)
.or_else_told("what -txconfirmtarget says");
pub(super) const ESTIMATE_MODE: ParamSpec = ParamSpec::optional(
    "estimate_mode",
    ParamType::String,
    "How the fee is estimated: \"unset\", \"economical\" or \"conservative\".",
)
.or_value("\"unset\"");
pub(super) const REPLACEABLE: ParamSpec = ParamSpec::optional(
    "replaceable",
    ParamType::Bool,
    "Whether the transaction signals that it may be replaced by one that pays more (BIP125).",
);
pub(super) const SOLVING_DATA: ParamSpec = ParamSpec::optional(
    "solving_data",
    ParamType::Object(&[
        ParamSpec::optional(
            "pubkeys",
            ParamType::List(shared_params::HEXES),
            "The public keys.",
        )
        .or_value("[]"),
        ParamSpec::optional(
            "scripts",
            ParamType::List(shared_params::HEXES),
            "The scripts.",
        )
        .or_value("[]"),
        ParamSpec::optional(
            "descriptors",
            ParamType::List(shared_params::TEXTS),
            "The descriptors.",
        )
        .or_value("[]"),
    ]),
    "The public keys, scripts and descriptors of inputs that the wallet does not know, to count their size.",
);
pub(super) const ADD_TO_WALLET: ParamSpec = ParamSpec::optional(
    "add_to_wallet",
    ParamType::Bool,
    "When false, the transaction is given back and neither kept nor sent.",
)
.or_value("true");
pub(super) const INPUTS: ParamSpec = ParamSpec::optional(
    "inputs",
    ParamType::List(shared_params::INPUTS_AND_WEIGHTS),
    "The coins to spend, each with its txid and its vout.",
)
.or_value("[]");
pub(super) const LOCKTIME: ParamSpec = ParamSpec::optional(
    "locktime",
    ParamType::Number,
    "The lock time of the transaction; any but 0 also makes its inputs heed it.",
)
.or_else_told("near the height of the chain");
pub(super) const LOCK_UNSPENTS: ParamSpec = ParamSpec::optional(
    "lock_unspents",
    ParamType::Bool,
    "Whether the coins chosen are kept from any other payment.",
)
.or_value("false");
pub(super) const PSBT: ParamSpec = ParamSpec::optional(
    "psbt",
    ParamType::Bool,
    "Whether a PSBT is given back, and nothing sent.",
)
.or_else_told("true when a signature is missing");
pub(super) const INCLUDE_WATCHING: ParamSpec =
    ParamSpec::optional("include_watching", ParamType::Bool, "No longer used.").or_value("false");
pub(super) const HD_KEY: ParamSpec = ParamSpec::optional(
    "hdkey",
    ParamType::String,
    "The HD key to derive from: one that 'gethdkeys' lists, and whose private key the wallet has.",
);
pub(super) const SHOW_PRIVATE: ParamSpec = ParamSpec::optional(
    "private",
    ParamType::Bool,
    "Whether the private keys are shown.",
)
.or_value("false");
