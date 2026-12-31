//! The end of a send whose answer may be a PSBT: the transaction signed as far as the wallet goes,
//! then sent when it is whole, or given back.

use std::sync::MutexGuard;

use bitcoin2050_primitives::{OutPoint, Transaction};

use super::lock_synced;
use super::signer::fill_and_sign;
use super::spend::{not_kept, now_u32, submit_to_mempool, system_random};
use super::spend_environment::NodeSpendEnvironment;
use crate::psbt::sign::Finalizing;
use crate::psbt::{Psbt, PsbtVersion};
use crate::random::NodeRandom;
use crate::rpc::call_options::CallOptions;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::psbt::{psbt_error, psbt_text};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::{NON_FINAL_SEQUENCE, REPLACEABLE_SEQUENCE};
use crate::rpc::table::CallScope;
use crate::rpc::transaction_json::push_transaction_hex;
use crate::script_signing::KeyOrigins;
use crate::wallet::context::LoadedWallet;
use crate::wallet::model::commit::TransactionComments;
use crate::wallet::model::psbt::{PsbtFill, PsbtFillError, PsbtSigning};
use crate::wallet::model::transaction::TransactionState;
use crate::wallet::model::{Wallet, WalletFlags};
use crate::wallet::spend::build::set_lock_time;

/// The refusal of a PSBT that the wallet could not fill.
pub(super) fn fill_error(error: &PsbtFillError) -> RpcError {
    match error {
        PsbtFillError::Psbt(error) => psbt_error(*error),
        PsbtFillError::Wallet(error) => RpcError::new(
            RpcErrorCode::WalletError,
            &format!("Error: the wallet could not read its keys: {error}"),
        ),
    }
}

/// What the wallet knows of `psbt`, where its keys come from included, added without signing: a
/// signer elsewhere is then asked once.
pub(super) fn describe(
    wallet: &Wallet,
    psbt: &mut Psbt,
    origins: KeyOrigins,
    random: &mut NodeRandom,
) -> Result<bool, RpcError> {
    let fill = PsbtFill {
        signing: PsbtSigning::DescribeOnly,
        sighash_type: None,
        finalizing: Finalizing::Finalize,
        origins,
    };
    let filled = wallet
        .fill_psbt(psbt, fill, random)
        .map_err(|error| fill_error(&error))?;
    Ok(filled.is_complete)
}

/// Whether the lock time may discourage fee sniping: neither it nor a sequence was chosen.
fn may_choose_lock_time(transaction: &Transaction, options: &CallOptions) -> bool {
    let has_usual_sequences = transaction
        .inputs
        .iter()
        .all(|input| matches!(input.sequence, REPLACEABLE_SEQUENCE | NON_FINAL_SEQUENCE));
    !options.has("locktime") && has_usual_sequences
}

/// `wallet`, given back by whoever signed: one whose keys are in a device was free for the others meanwhile, for minutes maybe, and is brought to
/// the tip of the chain before anything is kept in it.
pub(super) fn brought_up_after_signing<'loaded>(
    scope: &CallScope<'_>,
    loaded: &'loaded LoadedWallet,
    wallet: MutexGuard<'loaded, Wallet>,
) -> Result<MutexGuard<'loaded, Wallet>, RpcError> {
    if !wallet.flags().has(WalletFlags::EXTERNAL_SIGNER) {
        return Ok(wallet);
    }
    drop(wallet);
    lock_synced(scope, loaded)
}

/// Whether the transaction that gave the coin `outpoint` to `wallet` is in the chain or in the mempool.
fn is_coin_there(wallet: &Wallet, outpoint: &OutPoint) -> bool {
    let parent = wallet.transactions().get(&outpoint.txid);
    parent.is_some_and(|parent| match parent.state {
        TransactionState::Confirmed { .. } | TransactionState::InMempool => true,
        TransactionState::BlockConflicted { .. } | TransactionState::Inactive { .. } => false,
    })
}

/// The coins of the wallet that a payment spends and that were there when it was given to sign.
pub(super) struct CoinsToSign {
    outpoints: Vec<OutPoint>,
}

impl CoinsToSign {
    pub(super) fn spent_by(wallet: &Wallet, transaction: &Transaction) -> CoinsToSign {
        let spent = transaction.inputs.iter().map(|input| input.previous_output);
        let there = spent.filter(|outpoint| is_coin_there(wallet, outpoint));
        CoinsToSign {
            outpoints: there.collect(),
        }
    }

    /// The payment that made one of them may have been replaced once the payment was signed, or its block may have left the chain: no block would
    /// ever hold what spends it, which would keep its other coins.
    pub(super) fn refuse_if_one_is_gone(&self, wallet: &Wallet) -> Result<(), RpcError> {
        let mut outpoints = self.outpoints.iter();
        if outpoints.all(|outpoint| is_coin_there(wallet, outpoint)) {
            return Ok(());
        }
        Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Error: a coin of this payment is gone: the payment that made it was replaced, or left the chain, while the signer was asked",
        ))
    }
}

/// Another payment may have taken the coins at `outpoints` while the signer was asked.
pub(super) fn refuse_coins_spent_meanwhile(
    wallet: &Wallet,
    mut outpoints: impl Iterator<Item = OutPoint>,
) -> Result<(), RpcError> {
    if outpoints.any(|outpoint| wallet.is_spent(&outpoint)) {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "Error: a coin of this payment was spent by another one while the signer was asked",
        ));
    }
    Ok(())
}

/// Signs `transaction` and sends it, unless the options ask for it back or a signature is missing.
pub(super) fn finish_transaction(
    scope: &CallScope<'_>,
    loaded: &LoadedWallet,
    wallet: MutexGuard<'_, Wallet>,
    options: &CallOptions,
    mut transaction: Transaction,
) -> Result<Json, RpcError> {
    let mut random = system_random()?;
    if may_choose_lock_time(&transaction, options) {
        let environment = NodeSpendEnvironment::from_scope(scope);
        set_lock_time(&mut transaction, &wallet, &environment, &mut random);
    }
    let mut psbt = Psbt::from_transaction(&transaction, PsbtVersion::Two);
    // Filled twice on purpose: first to tell where the keys come from, then to sign without telling it.
    describe(&wallet, &mut psbt, KeyOrigins::Told, &mut random)?;
    let sign = PsbtFill {
        signing: PsbtSigning::Sign,
        sighash_type: None,
        finalizing: Finalizing::Finalize,
        origins: KeyOrigins::Hidden,
    };
    let coins = CoinsToSign::spent_by(&wallet, &transaction);
    let (wallet, _filled) = fill_and_sign(scope, loaded, wallet, &mut psbt, sign)?;
    let signed = psbt.extract(&mut random).map_err(psbt_error)?;
    let wants_psbt = options.bool("psbt")?.unwrap_or(false);
    let is_added_to_wallet = options.bool("add_to_wallet")?.unwrap_or(true);
    let mut answer = JsonObject::new();
    if wants_psbt || signed.is_none() || !is_added_to_wallet {
        answer.push("psbt", Json::String(psbt_text(&psbt)?));
    }
    let Some(signed) = signed else {
        answer.push("complete", Json::Bool(false));
        return Ok(Json::Object(answer));
    };
    answer.push(
        "txid",
        Json::string(&signed.txid().as_hash().to_display_hex()),
    );
    if is_added_to_wallet && !wants_psbt {
        let mut wallet = brought_up_after_signing(scope, loaded, wallet)?;
        coins.refuse_if_one_is_gone(&wallet)?;
        let spent = signed.inputs.iter().map(|input| input.previous_output);
        refuse_coins_spent_meanwhile(&wallet, spent)?;
        wallet
            .commit_transaction(&signed, TransactionComments::default(), now_u32())
            .map_err(|error| not_kept(&error))?;
        let max_fee_sats = wallet.options().max_tx_fee_sats;
        drop(wallet);
        submit_to_mempool(scope, loaded, &signed, max_fee_sats);
    } else {
        push_transaction_hex(&mut answer, &signed);
    }
    answer.push("complete", Json::Bool(true));
    Ok(Json::Object(answer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::context::RpcContext;
    use crate::rpc::params::CallParams;
    use crate::rpc::table::MethodTable;
    use crate::test_blocks::chain_without_data;
    use crate::wallet::model::LastBlock;
    use crate::wallet::model::test_support::test_wallet;

    const NOW_SECONDS: u64 = 1_800_000_100;
    /// The chain of the node when the payment is signed: its last block came while the signer was asked.
    const TIP_HEIGHT: usize = 2;

    /// Who signs for the wallet of a test.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Signer {
        Wallet,
        Device,
    }

    /// The height of a wallet that was at the first block when its payment was given to sign, once it is given back.
    fn height_after_signing(signer: Signer) -> i32 {
        let mut context = RpcContext::for_tests();
        context.chain = chain_without_data(TIP_HEIGHT);
        let mut wallet = test_wallet();
        if signer == Signer::Device {
            wallet.use_signer(Vec::new(), NOW_SECONDS).unwrap();
        }
        let first_block = LastBlock {
            block_hash: context.chain.active_at(0).unwrap().block_hash,
            height: 0,
        };
        wallet.set_last_block(Some(first_block)).unwrap();
        let loaded = LoadedWallet::alone(wallet);
        let table = MethodTable::standard();
        let scope = CallScope {
            context: &context,
            params: CallParams::new(&[]),
            table: &table,
            wallet_endpoint: None,
        };

        let given_back = brought_up_after_signing(&scope, &loaded, loaded.lock()).unwrap();

        given_back.last_block_height()
    }

    /// Blocks joined the chain while the owner looked at the device: the wallet knows them before a payment is kept in it.
    #[test]
    fn derived_the_wallet_of_a_device_is_at_the_tip_once_it_signed() {
        assert_eq!(height_after_signing(Signer::Device), 2);
    }

    /// One that signs by itself was let go for nobody: it is given back as it was.
    #[test]
    fn neutral_a_wallet_that_signs_by_itself_is_given_back_as_it_was() {
        assert_eq!(height_after_signing(Signer::Wallet), 0);
    }
}
