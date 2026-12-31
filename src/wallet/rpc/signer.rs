//! What a wallet asks of the device that keeps its keys: to show an address, and to sign.

use std::sync::MutexGuard;

use super::addresses::expanded_of;
use super::finish::{describe, fill_error};
use super::spend::system_random;
use super::wallet_for_request;
use crate::external_signer::{SignerError, SignerProgram};
use crate::psbt::Psbt;
use crate::psbt::covered::covers_the_payment;
use crate::psbt::sign::Finalizing;
use crate::rpc::addresses::decode_destination;
use crate::rpc::answers::{object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::psbt::{psbt_error, psbt_text};
use crate::rpc::methods::signers::{signer_program, signer_refusal};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::script_signing::KeyOrigins;
use crate::wallet::context::LoadedWallet;
use crate::wallet::descriptor::infer::infer_descriptor;
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::model::psbt::{PsbtFill, PsbtFilled, PsbtSigning};
use crate::wallet::model::{Wallet, WalletFlags};

const DISPLAY_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "address",
    ParamType::String,
    "The address to show.",
)];

/// `walletdisplayaddress`.
pub const WALLET_DISPLAY_ADDRESS: MethodSpec = MethodSpec {
    name: "walletdisplayaddress",
    category: Category::Wallet,
    params: &DISPLAY_PARAMS,
    answers: &[object(
        "",
        &[&[text("address", "The address, as the device shows it.")]],
        "",
    )],
    summary: "Shows an address on the screen of a device, for its owner to compare.",
    handler: walletdisplayaddress,
};

fn walletdisplayaddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let address = scope.params.string(0)?;
    let destination = decode_destination(address, loaded.lock().chain())
        .map_err(|_| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Invalid address"))?;
    let descriptor = {
        let wallet = loaded.lock();
        let has_a_device = wallet.flags().has(WalletFlags::EXTERNAL_SIGNER);
        let script = destination.script_pubkey();
        let expanded = expanded_of(&wallet, &script).filter(|_| has_a_device);
        expanded.and_then(|expanded| infer_descriptor(&script, &expanded))
    };
    let descriptor = descriptor.ok_or_else(|| {
        RpcError::new(
            RpcErrorCode::MiscError,
            "There is no ScriptPubKeyManager for this address",
        )
    })?;
    // The wallet is free while the owner of the device reads its screen.
    let shown = signer_program(scope)
        .and_then(SignerProgram::only_signer)
        .and_then(|signer| signer.display_address(&descriptor, address));
    shown.map_err(|error| signer_refusal(&error))?;
    let mut answer = JsonObject::new();
    answer.push("address", Json::string(address));
    Ok(Json::Object(answer))
}

/// `wallet`, locked again after its device was asked, and what was done of the PSBT.
pub(super) type Signed<'loaded> = (MutexGuard<'loaded, Wallet>, PsbtFilled);

/// Fills `psbt` as `fill` says: with the keys of `wallet`, or by the device that has them.
///
/// The device waits for its owner to press a button. The wallet is free meanwhile: each block that
/// joins the chain waits for every wallet, and the whole node with it.
///
/// # Errors
///
/// Those of the wallet, and the refusal of the device.
pub(super) fn fill_and_sign<'loaded>(
    scope: &CallScope<'_>,
    loaded: &'loaded LoadedWallet,
    wallet: MutexGuard<'loaded, Wallet>,
    psbt: &mut Psbt,
    fill: PsbtFill,
) -> Result<Signed<'loaded>, RpcError> {
    let mut random = system_random()?;
    let is_for_a_device =
        fill.signing == PsbtSigning::Sign && wallet.flags().has(WalletFlags::EXTERNAL_SIGNER);
    if !is_for_a_device {
        let filled = wallet
            .fill_psbt(psbt, fill, &mut random)
            .map_err(|error| fill_error(&error))?;
        return Ok((wallet, filled));
    }
    // The device finds its keys by where they come from.
    if describe(&wallet, psbt, KeyOrigins::Told, &mut random)? {
        return Ok((wallet, by_the_device(true)));
    }
    drop(wallet);
    let failed = |error: &SignerError| {
        log_wallet(
            WalletLogCategory::Default,
            loaded.name(),
            &format!("the external signer did not sign: {error}"),
        );
        let message = match error {
            SignerError::NotConfigured | SignerError::NoneFound | SignerError::SeveralFound => {
                "External signer not found"
            }
            SignerError::Program(_) | SignerError::InvalidList { .. } => {
                return signer_refusal(error);
            }
            _ => "External signer failed to sign",
        };
        RpcError::new(RpcErrorCode::VerifyError, message)
    };
    let signer = signer_program(scope)
        .and_then(SignerProgram::only_signer)
        .map_err(|error| failed(&error))?;
    if !names_fingerprint(psbt, &signer.fingerprint) {
        let reason = format!(
            "Signer fingerprint {} does not match any of the inputs",
            signer.fingerprint
        );
        return Err(failed(&SignerError::NotSigned { reason }));
    }
    let text_signed = signer
        .sign(&psbt_text(psbt)?)
        .map_err(|error| failed(&error))?;
    *psbt = signed_psbt(psbt, &text_signed, fill.sighash_type).map_err(|error| failed(&error))?;
    let is_complete = match fill.finalizing {
        Finalizing::Finalize => psbt.finalize(&mut random),
        Finalizing::KeepParts => psbt.is_complete(),
    };
    let is_complete = is_complete.map_err(psbt_error)?;
    Ok((loaded.lock(), by_the_device(is_complete)))
}

/// A device keeps its own nonces: nothing is known here of those that it lost.
fn by_the_device(is_complete: bool) -> PsbtFilled {
    PsbtFilled {
        is_complete,
        nonce_trouble: None,
    }
}

/// Whether a key of an input of `psbt` comes from the master key of `fingerprint`.
fn names_fingerprint(psbt: &Psbt, fingerprint: &str) -> bool {
    let is_of_it = |origin: &crate::wallet::descriptor::KeyOrigin| {
        crate::rpc::json::hex_string(&origin.fingerprint).eq_ignore_ascii_case(fingerprint)
    };
    psbt.inputs.iter().any(|input| {
        let mut taproot_origins = input.taproot_key_paths.values();
        input.key_paths.values().any(is_of_it)
            || taproot_origins.any(|(_leaves, origin)| is_of_it(origin))
    })
}

/// What the device gave back for `asked`. The payment is the one that was asked for, and nobody can change it once it is signed, or it is refused: the
/// program of a device is no reason to pay somebody else. A signature that leaves something free is taken when its `sighash_type` was asked for.
fn signed_psbt(asked: &Psbt, text: &str, sighash_type: Option<i32>) -> Result<Psbt, SignerError> {
    let refused = |reason: String| SignerError::NotSigned { reason };
    let signed = crate::psbt::decode::decode_base64_psbt(text)
        .map_err(|error| refused(format!("TX decode failed {error}")))?;
    let is_the_payment_asked = match (asked.unsigned_transaction(), signed.unsigned_transaction()) {
        (Ok(own), Ok(others)) => own == others,
        (Err(_), _) | (_, Err(_)) => false,
    };
    if !is_the_payment_asked {
        return Err(refused("the signer gave back another payment".to_owned()));
    }
    if !covers_the_payment(&signed, asked, sighash_type) {
        let reason = "the signer gave back a signature that lets others change the payment";
        return Err(refused(reason.to_owned()));
    }
    Ok(signed)
}
