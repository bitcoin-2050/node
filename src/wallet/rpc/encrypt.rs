//! Passphrases. A passphrase is never logged nor kept beyond the call: it is read from the request
//! and given to the wallet's key derivation only.

use std::time::Duration;

use super::rescan::refuse_while_rescanning;
use super::{now_unsigned, wallet_for_request};
use crate::rpc::answers::{NOTHING, text};
use crate::rpc::json::Json;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::model::WalletFlags;
use crate::wallet::model::encryption::PassphraseError;

/// The longest unlock time the node accepts, about three years.
const MAX_SLEEP_TIME_SECONDS: i64 = 100_000_000;
/// The answer to a successful `encryptwallet`.
const ENCRYPTED_ANSWER: &str = "wallet encrypted; The keypool has been flushed and a new HD seed was generated. You need to make a new backup with the backupwallet RPC.";
/// The message for a wrong passphrase.
const INCORRECT_PASSPHRASE: &str = "Error: The wallet passphrase entered was incorrect.";
/// The message for a passphrase holding a null character that did not open the wallet.
const INCORRECT_PASSPHRASE_WITH_NULL: &str = "Error: The wallet passphrase entered is incorrect. It contains a null character (ie - a zero byte). Please try again with only the characters up to — but not including — the first null character. If this is successful, please set a new passphrase to avoid this issue in the future.";
/// The same for the old passphrase of `walletpassphrasechange`.
const INCORRECT_OLD_PASSPHRASE_WITH_NULL: &str = "Error: The old wallet passphrase entered is incorrect. It contains a null character (ie - a zero byte). Please try again with only the characters up to — but not including — the first null character.";

fn invalid_parameter(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, message)
}

const ENCRYPT_WALLET_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "passphrase",
    ParamType::String,
    "The password: one character at least, and a long one is safer.",
)];

/// `encryptwallet`.
pub const ENCRYPT_WALLET: MethodSpec = MethodSpec {
    name: "encryptwallet",
    category: Category::Wallet,
    params: &ENCRYPT_WALLET_PARAMS,
    answers: &[text("", "What to do now.")],
    summary: "Puts a password on a wallet that has none.",
    handler: encryptwallet,
};

fn encryptwallet(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    if wallet.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(RpcError::new(
            RpcErrorCode::WalletEncryptionFailed,
            "Error: wallet does not contain private keys, nothing to encrypt.",
        ));
    }
    if wallet.is_encrypted() {
        return Err(RpcError::new(
            RpcErrorCode::WalletWrongEncryptionState,
            "Error: running with an encrypted wallet, but encryptwallet was called.",
        ));
    }
    refuse_while_rescanning(&loaded, "encrypting the wallet")?;
    let passphrase = scope.params.string(0)?;
    if passphrase.is_empty() {
        return Err(invalid_parameter("passphrase cannot be empty"));
    }
    wallet
        .encrypt_wallet(passphrase.as_bytes(), now_unsigned())
        .map_err(|refusal| encryption_refusal(&refusal))?;
    Ok(Json::string(ENCRYPTED_ANSWER))
}

/// The answer to an `encryptwallet` that did not go to its end. A wallet that is encrypted all the same is said to be: its passphrase, believed
/// useless and forgotten, would be the only one that opens it.
fn encryption_refusal(refusal: &PassphraseError) -> RpcError {
    let message = match refusal {
        PassphraseError::NotConfirmed(reason) => format!(
            "Error: The wallet is encrypted with this passphrase, but the disk did not confirm it: {reason}. Keep the passphrase, unload the wallet and load it again before using it."
        ),
        PassphraseError::AlreadyEncrypted
        | PassphraseError::NotEncrypted
        | PassphraseError::Incorrect
        | PassphraseError::Failed(_) => "Error: Failed to encrypt the wallet.".to_owned(),
    };
    RpcError::new(RpcErrorCode::WalletEncryptionFailed, &message)
}

const WALLET_PASSPHRASE_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("passphrase", ParamType::String, "The wallet passphrase"),
    ParamSpec::required(
        "timeout",
        ParamType::Number,
        "For how many seconds the wallet stays open; 100000000 at most (three years).",
    ),
];

/// `walletpassphrase`.
pub const WALLET_PASSPHRASE: MethodSpec = MethodSpec {
    name: "walletpassphrase",
    category: Category::Wallet,
    params: &WALLET_PASSPHRASE_PARAMS,
    answers: &[NOTHING],
    summary: "Opens the wallet for some seconds: it may sign.",
    handler: walletpassphrase,
};

fn walletpassphrase(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    if !wallet.is_encrypted() {
        return Err(RpcError::new(
            RpcErrorCode::WalletWrongEncryptionState,
            "Error: running with an unencrypted wallet, but walletpassphrase was called.",
        ));
    }
    let passphrase = scope.params.string(0)?;
    let requested = scope.params.wide_integer_or(1, 0)?;
    if requested < 0 {
        return Err(invalid_parameter("Timeout cannot be negative."));
    }
    let sleep_seconds = requested.min(MAX_SLEEP_TIME_SECONDS);
    if passphrase.is_empty() {
        return Err(invalid_parameter("passphrase cannot be empty"));
    }
    let relock_time = crate::rpc::methods::now_seconds().saturating_add(sleep_seconds);
    match wallet.unlock(passphrase.as_bytes(), relock_time) {
        Ok(()) => {
            // The key takes a while to compute, longer on a busy machine: that time is not taken from the caller's.
            wallet.stay_open_for(Duration::from_secs(sleep_seconds.unsigned_abs()));
            Ok(Json::Null)
        }
        Err(_) if passphrase.contains('\0') => Err(RpcError::new(
            RpcErrorCode::WalletPassphraseIncorrect,
            INCORRECT_PASSPHRASE_WITH_NULL,
        )),
        Err(_) => Err(RpcError::new(
            RpcErrorCode::WalletPassphraseIncorrect,
            INCORRECT_PASSPHRASE,
        )),
    }
}

/// `walletlock`.
pub const WALLET_LOCK: MethodSpec = MethodSpec {
    name: "walletlock",
    category: Category::Wallet,
    params: &[],
    answers: &[NOTHING],
    summary: "Closes the wallet: its password is needed again to sign.",
    handler: walletlock,
};

fn walletlock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    if !wallet.is_encrypted() {
        return Err(RpcError::new(
            RpcErrorCode::WalletWrongEncryptionState,
            "Error: running with an unencrypted wallet, but walletlock was called.",
        ));
    }
    refuse_while_rescanning(&loaded, "locking the wallet")?;
    wallet.lock();
    Ok(Json::Null)
}

const WALLET_PASSPHRASE_CHANGE_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("oldpassphrase", ParamType::String, "The current passphrase"),
    ParamSpec::required("newpassphrase", ParamType::String, "The new passphrase"),
];

/// `walletpassphrasechange`.
pub const WALLET_PASSPHRASE_CHANGE: MethodSpec = MethodSpec {
    name: "walletpassphrasechange",
    category: Category::Wallet,
    params: &WALLET_PASSPHRASE_CHANGE_PARAMS,
    answers: &[NOTHING],
    summary: "Gives the wallet another password.",
    handler: walletpassphrasechange,
};

fn walletpassphrasechange(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = loaded.lock();
    if !wallet.is_encrypted() {
        return Err(RpcError::new(
            RpcErrorCode::WalletWrongEncryptionState,
            "Error: running with an unencrypted wallet, but walletpassphrasechange was called.",
        ));
    }
    refuse_while_rescanning(&loaded, "changing the passphrase")?;
    let old_passphrase = scope.params.string(0)?;
    let new_passphrase = scope.params.string(1)?;
    if old_passphrase.is_empty() || new_passphrase.is_empty() {
        return Err(invalid_parameter("passphrase cannot be empty"));
    }
    wallet
        .change_passphrase(old_passphrase.as_bytes(), new_passphrase.as_bytes())
        .map_err(|refusal| change_refusal(&refusal, old_passphrase))?;
    Ok(Json::Null)
}

/// The answer to a `walletpassphrasechange` that did not go to its end. When the disk refused, the old passphrase is the right one: called incorrect,
/// it would be thrown away.
fn change_refusal(refusal: &PassphraseError, old_passphrase: &str) -> RpcError {
    match refusal {
        PassphraseError::Failed(reason) | PassphraseError::NotConfirmed(reason) => RpcError::new(
            RpcErrorCode::WalletError,
            &format!(
                "Error: The change of the wallet passphrase did not go to its end: {reason}. Keep both passphrases until the wallet, unloaded and loaded again, opens with one of them."
            ),
        ),
        PassphraseError::Incorrect if old_passphrase.contains('\0') => RpcError::new(
            RpcErrorCode::WalletPassphraseIncorrect,
            INCORRECT_OLD_PASSPHRASE_WITH_NULL,
        ),
        PassphraseError::Incorrect
        | PassphraseError::AlreadyEncrypted
        | PassphraseError::NotEncrypted => RpcError::new(
            RpcErrorCode::WalletPassphraseIncorrect,
            INCORRECT_PASSPHRASE,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISK_FULL: &str = "no space left on device";

    /// The old passphrase, the right one, is not called incorrect because the disk was full.
    #[test]
    fn breaking_a_change_the_disk_refuses_does_not_blame_the_passphrase() {
        let refused = PassphraseError::Failed(DISK_FULL.to_owned());

        let told = change_refusal(&refused, "the right one");

        assert_eq!(told.code, RpcErrorCode::WalletError);
        assert!(told.message.contains(DISK_FULL), "{}", told.message);
        assert!(
            told.message.contains("Keep both passphrases"),
            "{}",
            told.message
        );
    }

    #[test]
    fn neutral_a_wrong_passphrase_is_still_told_as_such() {
        let told = change_refusal(&PassphraseError::Incorrect, "a wrong one");
        let told_with_null = change_refusal(&PassphraseError::Incorrect, "a wrong\0one");

        assert_eq!(told.code, RpcErrorCode::WalletPassphraseIncorrect);
        assert_eq!(told.message, INCORRECT_PASSPHRASE);
        assert_eq!(told_with_null.message, INCORRECT_OLD_PASSPHRASE_WITH_NULL);
    }
}
