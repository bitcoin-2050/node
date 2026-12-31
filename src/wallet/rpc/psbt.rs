//! `walletprocesspsbt`: what the wallet knows of a PSBT, and its signatures.

use super::signer::fill_and_sign;
use super::spend::system_random;
use super::{ensure_unlocked, lock_synced, push_warnings, wallet_for_request};
use crate::psbt::sign::Finalizing;
use crate::rpc::answers::{Answer, boolean, hex, list, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::psbt::{psbt_error, psbt_of_text, psbt_text};
use crate::rpc::methods::raw_signing::sighash_type_param;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::RpcError;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::push_transaction_hex;
use crate::script_signing::KeyOrigins;
use crate::script_signing::musig_shares::NonceTrouble;
use crate::wallet::model::psbt::{PsbtFill, PsbtSigning};

const WALLET_PROCESS_PSBT_PARAMS: [ParamSpec; 5] = [
    ParamSpec::required("psbt", ParamType::String, "The PSBT, in base 64."),
    ParamSpec::optional(
        "sign",
        ParamType::Bool,
        "Whether the wallet signs too; a wallet with a password has to be open.",
    ).or_value("true"),
    ParamSpec::optional(
        "sighashtype",
        ParamType::String,
        "What the signatures cover, when the PSBT does not say. One of\n\"DEFAULT\", \"ALL\", \"NONE\", \"SINGLE\", \"ALL|ANYONECANPAY\", \"NONE|ANYONECANPAY\", \"SINGLE|ANYONECANPAY\"",
    ).or_else_told("\"DEFAULT\" for a taproot output, \"ALL\" for another"),
    ParamSpec::optional(
        "bip32derivs",
        ParamType::Bool,
        "Whether the paths of the keys are written, where the wallet knows them.",
    ).or_value("true"),
    ParamSpec::optional(
        "finalize",
        ParamType::Bool,
        "Whether the inputs that have all their signatures are finished too.",
    ).or_value("true"),
];

/// What is said to who asks for a signature that several make, when this wallet does not take its part.
const fn warning_of(trouble: NonceTrouble) -> &'static str {
    match trouble {
        NonceTrouble::Signed => {
            "This wallet signed this payment already, in another copy of it. Put the copies together with combinepsbt."
        }
        NonceTrouble::Forgotten => {
            "This wallet gave a nonce for this payment and too many others since: it no longer has its secret side. All the signers start again from the PSBT without any nonce."
        }
        NonceTrouble::Unknown => {
            "This payment has a nonce in the name of this wallet, which does not have its secret side: the wallet was loaded again since it gave it, or somebody else wrote it. All the signers start again from the PSBT without any nonce."
        }
        NonceTrouble::NoRandomness => {
            "The system gave no randomness: this wallet gave no nonce for this payment. Ask again."
        }
    }
}

const WALLETPROCESSPSBT_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("psbt", "The PSBT, in base 64."),
        boolean("complete", "Whether every signature is there."),
        hex("hex", "The bytes, in hexadecimal.").if_any(),
        list("warnings", &[text("", "")], "What to be careful of.").if_any(),
    ]],
    "",
)];

/// `walletprocesspsbt`.
pub const WALLET_PROCESS_PSBT: MethodSpec = MethodSpec {
    name: "walletprocesspsbt",
    category: Category::Wallet,
    params: &WALLET_PROCESS_PSBT_PARAMS,
    answers: WALLETPROCESSPSBT_ANSWERS,
    summary: "Adds to a PSBT what the wallet knows of it, then signs what the wallet can.\nA wallet with a password has to be open: see walletpassphrase.\nA PSBT that asks for more work than any payment does is refused.\nSo is one that would hold more than 100000000 bytes of the transactions that its inputs spend from.\nThe answer has `warnings` when this wallet does not take its part in a signature that several make.\nAn external signer finds its keys by their derivation paths: they stay in the answer, whatever `bip32derivs` says.",
    handler: walletprocesspsbt,
};

fn walletprocesspsbt(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let mut psbt = psbt_of_text(scope.params.string(0)?)?;
    let sighash_type = sighash_type_param(scope, 2)?;
    let signing = if scope.params.bool_or(1, true)? {
        PsbtSigning::Sign
    } else {
        PsbtSigning::DescribeOnly
    };
    let origins = if scope.params.bool_or(3, true)? {
        KeyOrigins::Told
    } else {
        KeyOrigins::Hidden
    };
    let finalizing = if scope.params.bool_or(4, true)? {
        Finalizing::Finalize
    } else {
        Finalizing::KeepParts
    };
    if signing == PsbtSigning::Sign {
        ensure_unlocked(&loaded, &mut wallet)?;
    }
    let fill = PsbtFill {
        signing,
        sighash_type,
        finalizing,
        origins,
    };
    let mut random = system_random()?;
    let (wallet, filled) = fill_and_sign(scope, &loaded, wallet, &mut psbt, fill)?;
    drop(wallet);
    let mut answer = JsonObject::new();
    answer.push("psbt", Json::String(psbt_text(&psbt)?));
    answer.push("complete", Json::Bool(filled.is_complete));
    if let Some(trouble) = filled.nonce_trouble {
        push_warnings(&mut answer, &[warning_of(trouble).to_owned()]);
    }
    if filled.is_complete
        && let Some(transaction) = psbt.extract(&mut random).map_err(psbt_error)?
    {
        push_transaction_hex(&mut answer, &transaction);
    }
    Ok(Json::Object(answer))
}
