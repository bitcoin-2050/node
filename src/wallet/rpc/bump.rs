//! `bumpfee` and `psbtbumpfee`: a payment not confirmed yet replaced by one that pays miners more.
//! It spends every coin of the first, so that the two can never both be paid.

use std::sync::MutexGuard;

use bitcoin2050_primitives::{OutPoint, SerializedAmount, Transaction, TransactionOutput, Txid};
use serde_json::Value;

use super::finish::{
    CoinsToSign, brought_up_after_signing, describe, refuse_coins_spent_meanwhile,
};
use super::option_members;
use super::signer::fill_and_sign;
use super::spend::{
    FeeChoice, fee_control_of, not_kept, now_u32, submit_to_mempool, system_random,
};
use super::spend_environment::NodeSpendEnvironment;
use super::{ensure_unlocked, lock_synced, wallet_for_request};
use crate::mempool::fee_rate::FeeRate;
use crate::psbt::sign::Finalizing;
use crate::psbt::{Psbt, PsbtVersion};
use crate::random::NodeRandom;
use crate::rpc::answers::{Answer, amount, hex, list, object, text};
use crate::rpc::call_options::CallOptions;
use crate::rpc::coin_lookups::coins_even_if_spent_in_mempool;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::methods::psbt::{psbt_error, psbt_text};
use crate::rpc::methods::psbt_making::PSBT_VERSION;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::{invalid_parameter, parse_outputs};
use crate::rpc::script_display::extract_destination;
use crate::rpc::shared_params;
use crate::rpc::strict_object::ANY_TYPE;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::script_signing::KeyOrigins;
use crate::wallet::context::LoadedWallet;
use crate::wallet::model::psbt::{PsbtFill, PsbtSigning};
use crate::wallet::model::transaction::WalletTransaction;
use crate::wallet::model::{Wallet, WalletFlags};
use crate::wallet::spend::build::{
    BuiltTransaction, Payment, Signing, SpendControl, SpendEnvironment, create_payments,
    format_money, largest_signed_size,
};
use crate::wallet::spend::fees::{WalletFeeSource, minimum_fee_rate, required_fee_rate};
use crate::wallet::spend::preselected::PreselectedInput;
use crate::wallet::spend::replaced_input::largest_weight_of;
use crate::wallet::spend::sign::sign_transaction;

/// What the wallet adds, per 1,000 virtual bytes, to the rate of what it replaces: more than the
/// relay asks today, for nodes may ask more tomorrow.
const WALLET_INCREMENT_SATS_PER_KVB: i64 = 5_000;
/// A replacement only adds confirmed coins: an unconfirmed one may bring a parent that pays less
/// (BIP125, rule 2).
const MIN_CONFIRMATIONS_OF_ADDED_COINS: i32 = 1;

const NEW_OUTPUTS: ParamSpec = ParamSpec::optional(
    "outputs",
    ParamType::ListOrObject(shared_params::OUTPUTS),
    "The outputs of the replacement, in the place of those of the first payment.",
)
.or_value("[]");
const ORIGINAL_CHANGE_INDEX: ParamSpec = ParamSpec::optional(
    "original_change_index",
    ParamType::Number,
    "The place of the change in the first payment: the added fee is taken from it.",
)
.or_else_told("the output that the wallet knows for its change");
const BUMP_OPTIONS: [ParamSpec; 6] = [
    option_members::CONF_TARGET,
    option_members::FEE_RATE,
    option_members::REPLACEABLE.or_value("true"),
    option_members::ESTIMATE_MODE,
    NEW_OUTPUTS,
    ORIGINAL_CHANGE_INDEX,
];
const PSBT_BUMP_OPTIONS: [ParamSpec; 7] = [
    option_members::CONF_TARGET,
    option_members::FEE_RATE,
    option_members::REPLACEABLE.or_value("true"),
    option_members::ESTIMATE_MODE,
    NEW_OUTPUTS,
    ORIGINAL_CHANGE_INDEX,
    PSBT_VERSION,
];

const TXID: ParamSpec = ParamSpec::required("txid", ParamType::Hex, "The payment to replace.");
const BUMP_FEE_PARAMS: [ParamSpec; 2] = [
    TXID,
    ParamSpec::optional(
        "options",
        ParamType::Options(&BUMP_OPTIONS),
        "How the replacement pays.",
    ),
];
const PSBT_BUMP_FEE_PARAMS: [ParamSpec; 2] = [
    TXID,
    ParamSpec::optional(
        "options",
        ParamType::Options(&PSBT_BUMP_OPTIONS),
        "How the replacement pays.",
    ),
];

const BUMPFEE_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        hex("txid", "The identifier of the transaction."),
        amount("origfee", "The fee of the first payment, in BTC."),
        amount("fee", "The fee, in BTC."),
        list("errors", &[text("", "")], "What went wrong."),
    ]],
    "",
)];

const PSBTBUMPFEE_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        text("psbt", "The PSBT, in base 64."),
        amount("origfee", "The fee of the first payment, in BTC."),
        amount("fee", "The fee, in BTC."),
        list("errors", &[text("", "")], "What went wrong."),
    ]],
    "",
)];

/// `bumpfee`.
pub const BUMP_FEE: MethodSpec = MethodSpec {
    name: "bumpfee",
    category: Category::Wallet,
    params: &BUMP_FEE_PARAMS,
    answers: BUMPFEE_ANSWERS,
    summary: "Replaces a payment of the wallet by one that pays more.\nThe fee is taken from the change; when that is not enough, the wallet adds coins, and an output for the change if there was none.\nEvery input of the first payment stays.\nIt is refused once another transaction spends what the first payment gives.",
    handler: bumpfee,
};

/// `psbtbumpfee`.
pub const PSBT_BUMP_FEE: MethodSpec = MethodSpec {
    name: "psbtbumpfee",
    category: Category::Wallet,
    params: &PSBT_BUMP_FEE_PARAMS,
    answers: PSBTBUMPFEE_ANSWERS,
    summary: "Makes the PSBT that replaces a payment by one that pays more.\nNothing is signed or sent.",
    handler: psbtbumpfee,
};

/// What the replacement is given as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Signed and sent.
    Sent,
    /// For others to sign.
    Psbt(PsbtVersion),
}

/// What a call asks of the replacement.
struct BumpRequest {
    control: SpendControl,
    /// The outputs in the place of those of the original, if given.
    outputs: Option<Vec<TransactionOutput>>,
    original_change_index: Option<usize>,
    outcome: Outcome,
}

fn bumpfee(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    bump(scope, Outcome::Sent)
}

fn psbtbumpfee(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    bump(scope, Outcome::Psbt(PsbtVersion::Two))
}

fn wallet_error(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::WalletError, message)
}

fn bump(scope: &CallScope<'_>, outcome: Outcome) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let flags = loaded.lock().flags();
    let has_a_device = flags.has(WalletFlags::EXTERNAL_SIGNER);
    let is_watch_only = flags.has(WalletFlags::DISABLE_PRIVATE_KEYS) && !has_a_device;
    if is_watch_only && outcome == Outcome::Sent {
        return Err(wallet_error(
            "bumpfee is not available with wallets that have private keys disabled. Use psbtbumpfee instead.",
        ));
    }
    let txid = Txid::from_hash(bitcoin2050_primitives::Hash256::from_bytes(
        scope.params.hash(0, "txid")?,
    ));
    let request = read_request(scope, outcome)?;
    let original = {
        let mut wallet = lock_synced(scope, &loaded)?;
        ensure_unlocked(&loaded, &mut wallet)?;
        original_of(&wallet, &txid, &request)?
    };
    // The wallet is free meanwhile: the node's loop, which is asked, may be waiting for it.
    let spent_outputs = spent_outputs_of(scope, &original)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    ensure_unlocked(&loaded, &mut wallet)?;
    let environment = NodeSpendEnvironment::from_scope(scope);
    let mut random = system_random()?;
    let bumper = Bumper {
        txid,
        original: &original,
        spent_outputs: &spent_outputs,
        request: &request,
        environment: &environment,
    };
    let (mut built, old_fee_sats) = bumper.build(&mut wallet, &mut random)?;
    let mut answer = JsonObject::new();
    match request.outcome {
        Outcome::Sent => {
            let new_txid = bumper.send(scope, &loaded, wallet, &mut built)?;
            answer.push("txid", Json::string(&new_txid.as_hash().to_display_hex()));
        }
        Outcome::Psbt(version) => {
            let mut psbt = Psbt::from_transaction(&built.transaction, version);
            describe(&wallet, &mut psbt, KeyOrigins::Told, &mut random)?;
            answer.push("psbt", Json::String(psbt_text(&psbt)?));
        }
    }
    answer.push("origfee", Json::amount(old_fee_sats));
    answer.push("fee", Json::amount(built.fee_sats));
    answer.push("errors", Json::Array(Vec::new()));
    Ok(Json::Object(answer))
}

/// `transaction` signed by the device that has the keys of the wallet.
fn signed_by_the_device<'loaded>(
    scope: &CallScope<'_>,
    loaded: &'loaded LoadedWallet,
    wallet: MutexGuard<'loaded, Wallet>,
    transaction: &Transaction,
    random: &mut NodeRandom,
) -> Result<(MutexGuard<'loaded, Wallet>, Transaction), RpcError> {
    let sign = PsbtFill {
        signing: PsbtSigning::Sign,
        sighash_type: None,
        finalizing: Finalizing::Finalize,
        origins: KeyOrigins::Hidden,
    };
    let incomplete = || wallet_error("Transaction incomplete. Try psbtbumpfee instead.");
    let mut psbt = Psbt::from_transaction(transaction, PsbtVersion::Two);
    let (wallet, _filled) = fill_and_sign(scope, loaded, wallet, &mut psbt, sign)
        .map_err(|_reason_logged| incomplete())?;
    let signed = psbt.extract(random).map_err(psbt_error)?;
    Ok((wallet, signed.ok_or_else(incomplete)?))
}

/// The options, read and judged one by one.
fn read_request(scope: &CallScope<'_>, outcome: Outcome) -> Result<BumpRequest, RpcError> {
    let options = CallOptions::from_param(scope, 1)?;
    options.check(&[
        ("confTarget", "number"),
        ("conf_target", "number"),
        ("fee_rate", ANY_TYPE),
        ("replaceable", "bool"),
        ("estimate_mode", "string"),
        ("outputs", ANY_TYPE),
        ("original_change_index", "number"),
        ("psbt_version", "number"),
    ])?;
    if options.has("confTarget") && options.has("conf_target") {
        return Err(invalid_parameter(
            "confTarget and conf_target options should not both be set. Use conf_target (confTarget is deprecated).",
        ));
    }
    let choice = FeeChoice {
        conf_target: options.get("confTarget").or(options.get("conf_target")),
        estimate_mode: options.get("estimate_mode"),
        fee_rate: options.get("fee_rate"),
    };
    let replaceable = options.bool("replaceable")?.unwrap_or(true);
    let control = SpendControl {
        fee: fee_control_of(scope, choice, Some(replaceable))?,
        signing: Signing::Unsigned,
        ..SpendControl::default()
    };
    let outputs = outputs_option(scope, &options)?;
    let original_change_index = options
        .unsigned("original_change_index")?
        .map(|index| usize::try_from(index).unwrap_or(usize::MAX));
    let version = match options.unsigned("psbt_version")? {
        None => PsbtVersion::Two,
        Some(number) => PsbtVersion::from_number(i64::from(number))
            .ok_or_else(|| invalid_parameter("The PSBT version can only be 2 or 0"))?,
    };
    Ok(BumpRequest {
        control,
        outputs,
        original_change_index,
        outcome: match outcome {
            Outcome::Sent => Outcome::Sent,
            Outcome::Psbt(_) => Outcome::Psbt(version),
        },
    })
}

fn outputs_option(
    scope: &CallScope<'_>,
    options: &CallOptions,
) -> Result<Option<Vec<TransactionOutput>>, RpcError> {
    let Some(value) = options.get("outputs") else {
        return Ok(None);
    };
    if matches!(value, Value::Array(pairs) if pairs.is_empty()) {
        return Err(invalid_parameter(
            "Invalid parameter, output argument cannot be an empty array",
        ));
    }
    let outputs = parse_outputs(Some(value), scope.context.chain_name())?;
    let outputs = outputs.into_iter().map(|output| TransactionOutput {
        value: SerializedAmount(output.amount_sats),
        script_pubkey: output.script_pubkey.into(),
    });
    Ok(Some(outputs.collect()))
}

/// The wallet's transaction to replace.
fn original_of(
    wallet: &Wallet,
    txid: &Txid,
    request: &BumpRequest,
) -> Result<Transaction, RpcError> {
    let has_new_outputs = request
        .outputs
        .as_ref()
        .is_some_and(|outputs| !outputs.is_empty());
    if has_new_outputs && request.original_change_index.is_some() {
        return Err(invalid_parameter(
            "The options 'outputs' and 'original_change_index' are incompatible. You can only either specify a new set of outputs, or designate a change output to be recycled.",
        ));
    }
    let original = wallet.transactions().get(txid).ok_or_else(not_in_wallet)?;
    let transaction = &original.transaction;
    let is_change_index_wrong = request
        .original_change_index
        .is_some_and(|index| index >= transaction.outputs.len());
    if is_change_index_wrong {
        return Err(invalid_parameter("Change position is out of range"));
    }
    Ok(transaction.clone())
}

fn not_in_wallet() -> RpcError {
    RpcError::new(
        RpcErrorCode::InvalidAddressOrKey,
        "Invalid or non-wallet transaction id",
    )
}

/// The coins the original spends, which its block may have taken since.
fn spent_outputs_of(
    scope: &CallScope<'_>,
    original: &Transaction,
) -> Result<Vec<TransactionOutput>, RpcError> {
    let outpoints = original.inputs.iter().map(|input| input.previous_output);
    let outpoints: Vec<OutPoint> = outpoints.collect();
    let coins = coins_even_if_spent_in_mempool(scope.context, &outpoints)?;
    let mut spent_outputs = Vec::with_capacity(outpoints.len());
    for (outpoint, coin) in outpoints.into_iter().zip(coins) {
        let coin = coin.ok_or_else(|| {
            let txid = outpoint.txid.as_hash().to_display_hex();
            RpcError::new(
                RpcErrorCode::MiscError,
                &format!("{txid}:{} is already spent", outpoint.output_index),
            )
        })?;
        spent_outputs.push(coin);
    }
    Ok(spent_outputs)
}

/// One replacement being made.
struct Bumper<'bump> {
    txid: Txid,
    original: &'bump Transaction,
    /// What the original spends, in input order.
    spent_outputs: &'bump [TransactionOutput],
    request: &'bump BumpRequest,
    environment: &'bump NodeSpendEnvironment<'bump>,
}

impl Bumper<'_> {
    /// Signs `built`, writes it in `wallet` in the place of the original and gives it to the
    /// mempool; its txid.
    fn send<'loaded>(
        &self,
        scope: &CallScope<'_>,
        loaded: &'loaded LoadedWallet,
        mut wallet: MutexGuard<'loaded, Wallet>,
        built: &mut BuiltTransaction,
    ) -> Result<Txid, RpcError> {
        let mut random = system_random()?;
        if wallet.flags().has(WalletFlags::EXTERNAL_SIGNER) {
            let coins = CoinsToSign::spent_by(&wallet, &built.transaction);
            (wallet, built.transaction) =
                signed_by_the_device(scope, loaded, wallet, &built.transaction, &mut random)?;
            wallet = brought_up_after_signing(scope, loaded, wallet)?;
            self.refuse_what_changed_meanwhile(&wallet, &coins, &built.transaction)?;
        } else {
            sign_transaction(
                &wallet,
                &mut built.transaction,
                &built.spent_outputs,
                &mut random,
            )
            .map_err(|_| wallet_error("Can't sign transaction."))?;
        }
        wallet
            .commit_replacement(&built.transaction, &self.txid, now_u32())
            .map_err(|error| not_kept(&error))?;
        let max_fee_sats = wallet.options().max_tx_fee_sats;
        drop(wallet);
        submit_to_mempool(scope, loaded, &built.transaction, max_fee_sats);
        Ok(built.transaction.txid())
    }

    /// The original may have been confirmed, replaced or spent from while the owner of the device looked at `replacement`, and the coins that this
    /// one adds may have gone elsewhere.
    fn refuse_what_changed_meanwhile(
        &self,
        wallet: &Wallet,
        coins: &CoinsToSign,
        replacement: &Transaction,
    ) -> Result<(), RpcError> {
        let known = wallet
            .transactions()
            .get(&self.txid)
            .ok_or_else(not_in_wallet)?;
        self.refuse_what_cannot_be_replaced(wallet, known)?;
        coins.refuse_if_one_is_gone(wallet)?;
        let is_of_the_original = |outpoint: &OutPoint| {
            let mut inputs = self.original.inputs.iter();
            inputs.any(|input| input.previous_output == *outpoint)
        };
        let spent = replacement.inputs.iter().map(|input| input.previous_output);
        let added = spent.filter(|outpoint| !is_of_the_original(outpoint));
        refuse_coins_spent_meanwhile(wallet, added)
    }

    /// The replacement, unsigned, and the fee of the original.
    fn build(
        &self,
        wallet: &mut Wallet,
        random: &mut NodeRandom,
    ) -> Result<(BuiltTransaction, i64), RpcError> {
        let known = wallet
            .transactions()
            .get(&self.txid)
            .ok_or_else(not_in_wallet)?;
        self.refuse_what_cannot_be_replaced(wallet, known)?;
        let old_fee_sats =
            total_sats(self.spent_outputs).saturating_sub(total_sats(&self.original.outputs));
        let mut control = self.request.control.clone();
        control.preselected = self.preselected_inputs(wallet);
        let payments = self.payments(wallet, &mut control)?;
        if let Some(asked) = control.fee.fee_rate {
            self.refuse_a_poor_rate(wallet, &control, asked, old_fee_sats)?;
        } else {
            let rate = self.rate_above_the_original(wallet, &control, old_fee_sats);
            control.fee.fee_rate = Some(rate);
        }
        control.depths.0 = MIN_CONFIRMATIONS_OF_ADDED_COINS;
        let built = create_payments(wallet, &payments, &control, self.environment, random)
            .map_err(|error| {
                wallet_error(&format!(
                    "Unable to create transaction. {}",
                    error.message()
                ))
            })?;
        Ok((built, old_fee_sats))
    }

    /// A transaction someone built upon, that a block holds, replaced already, or whose coins the
    /// wallet does not know, stays as it is.
    fn refuse_what_cannot_be_replaced(
        &self,
        wallet: &Wallet,
        known: &WalletTransaction,
    ) -> Result<(), RpcError> {
        if wallet.has_spend_of(known) {
            return Err(invalid_parameter(
                "Transaction has descendants in the wallet",
            ));
        }
        if self.environment.has_children_in_mempool(&self.txid) {
            return Err(invalid_parameter(
                "Transaction has descendants in the mempool",
            ));
        }
        if wallet.depth_of(known) != 0 {
            return Err(wallet_error(
                "Transaction has been mined, or is conflicted with a mined transaction",
            ));
        }
        if let Some(replacement) = known.replaced_by_txid {
            return Err(wallet_error(&format!(
                "Cannot bump transaction {} which was already bumped by transaction {}",
                self.txid.as_hash().to_display_hex(),
                replacement.as_hash().to_display_hex()
            )));
        }
        let is_all_mine = self
            .original
            .inputs
            .iter()
            .all(|input| wallet.own_output_at(&input.previous_output).is_some());
        if self.request.outcome == Outcome::Sent && !is_all_mine {
            return Err(wallet_error(
                "Transaction contains inputs that don't belong to this wallet",
            ));
        }
        Ok(())
    }

    /// Every coin of the original; one of someone else's comes with the largest weight its input
    /// may have.
    fn preselected_inputs(&self, wallet: &Wallet) -> Vec<PreselectedInput> {
        let mut inputs = Vec::with_capacity(self.original.inputs.len());
        for (index, output) in self.spent_outputs.iter().enumerate() {
            let Some(input) = self.original.inputs.get(index) else {
                continue;
            };
            let mut chosen = PreselectedInput::new(input.previous_output);
            if wallet.own_output_at(&input.previous_output).is_none() {
                chosen.external_output = Some(output.clone());
                chosen.weight = Some(largest_weight_of(self.original, self.spent_outputs, index));
            }
            inputs.push(chosen);
        }
        inputs
    }

    /// The outputs to pay; the change is taken out of them, to be made again.
    fn payments(
        &self,
        wallet: &Wallet,
        control: &mut SpendControl,
    ) -> Result<Vec<Payment>, RpcError> {
        let mut payments = Vec::new();
        let outputs = self.outputs();
        for (index, output) in outputs.iter().enumerate() {
            let is_change = match self.request.original_change_index {
                Some(change_index) => change_index == index,
                None => wallet.is_change_script(&output.script_pubkey),
            };
            if is_change {
                let has_address = extract_destination(&output.script_pubkey).is_some();
                control.change_script = has_address.then(|| output.script_pubkey.to_vec());
                continue;
            }
            payments.push(Payment {
                script_pubkey: output.script_pubkey.to_vec(),
                amount_sats: output.value.0,
                pays_fee: false,
            });
        }
        if !payments.is_empty() {
            return Ok(payments);
        }
        // Everything goes back to the wallet: its change becomes the payment, and pays the fee.
        let change_script = control.change_script.take().ok_or_else(|| {
            invalid_parameter(
                "Unable to create transaction. Transaction must have at least one recipient",
            )
        })?;
        Ok(vec![Payment {
            script_pubkey: change_script,
            amount_sats: total_sats(outputs),
            pays_fee: true,
        }])
    }

    /// The new outputs, or those of the original.
    fn outputs(&self) -> &[TransactionOutput] {
        match &self.request.outputs {
            Some(outputs) if !outputs.is_empty() => outputs,
            Some(_) | None => &self.original.outputs,
        }
    }

    /// The rate of the original and what a replacement adds to it, or the rate a new transaction
    /// would pay when that is more.
    fn rate_above_the_original(
        &self,
        wallet: &Wallet,
        control: &SpendControl,
        old_fee_sats: i64,
    ) -> FeeRate {
        let size_vbytes = i64::try_from(self.original.virtual_size_vbytes()).unwrap_or(i64::MAX);
        let wallet_increment = FeeRate::per_kilo_vbyte(WALLET_INCREMENT_SATS_PER_KVB);
        let increment = self
            .environment
            .incremental_relay_fee_rate()
            .max(wallet_increment);
        // The size was rounded up: one more satoshi makes up for the rate rounded down.
        let above_original = FeeRate::from_fee_and_size(old_fee_sats, size_vbytes)
            .plus_per_kilo(FeeRate::per_kilo_vbyte(1))
            .plus_per_kilo(increment);
        let ordinary = minimum_fee_rate(wallet.options(), &control.fee, self.environment);
        above_original.max(ordinary.fee_rate)
    }

    /// Refuses a rate that the mempool, the wallet or the rules of replacement would refuse.
    fn refuse_a_poor_rate(
        &self,
        wallet: &Wallet,
        control: &SpendControl,
        asked: FeeRate,
        old_fee_sats: i64,
    ) -> Result<(), RpcError> {
        let mempool_minimum = self.environment.mempool_minimum_fee_rate();
        if asked.sats_per_kilo_vbyte() < mempool_minimum.sats_per_kilo_vbyte() {
            return Err(wallet_error(&format!(
                "New fee rate ({}) is lower than the minimum fee rate ({}) to get into the mempool -- ",
                format_money(asked.sats_per_kilo_vbyte()),
                format_money(mempool_minimum.sats_per_kilo_vbyte())
            )));
        }
        let size_vbytes = self.largest_size_vbytes(wallet, control)?;
        let outpoints: Vec<OutPoint> = control
            .preselected
            .iter()
            .map(|input| input.outpoint)
            .collect();
        let parents_sats = self
            .environment
            .missing_parent_fee_of_all(&outpoints, asked);
        let new_fee_sats = asked.fee_for(size_vbytes).saturating_add(parents_sats);
        let increment_sats = self
            .environment
            .incremental_relay_fee_rate()
            .fee_for(size_vbytes);
        let least_fee_sats = old_fee_sats.saturating_add(increment_sats);
        if new_fee_sats < least_fee_sats {
            return Err(invalid_parameter(&format!(
                "Insufficient total fee {}, must be at least {} (oldFee {} + incrementalFee {})",
                format_money(new_fee_sats),
                format_money(least_fee_sats),
                format_money(old_fee_sats),
                format_money(increment_sats)
            )));
        }
        let required_sats =
            required_fee_rate(wallet.options(), self.environment).fee_for(size_vbytes);
        if new_fee_sats < required_sats {
            return Err(invalid_parameter(&format!(
                "Insufficient total fee (cannot be less than required fee {})",
                format_money(required_sats)
            )));
        }
        let max_fee_sats = wallet.options().max_tx_fee_sats;
        if new_fee_sats > max_fee_sats {
            return Err(wallet_error(&format!(
                "Specified or calculated fee {} is too high (cannot be higher than -maxtxfee {})",
                format_money(new_fee_sats),
                format_money(max_fee_sats)
            )));
        }
        Ok(())
    }

    /// The largest the original can be once signed anew, with the outputs to pay.
    fn largest_size_vbytes(
        &self,
        wallet: &Wallet,
        control: &SpendControl,
    ) -> Result<i64, RpcError> {
        let mut unsigned = self.original.clone();
        for input in &mut unsigned.inputs {
            input.script_sig.clear();
            input.witness = bitcoin2050_primitives::Witness::default();
        }
        unsigned.outputs = self.outputs().to_vec();
        let size = largest_signed_size(wallet, control, &unsigned).ok_or_else(|| {
            wallet_error(
                "Unable to create transaction. Missing solving data for estimating transaction size",
            )
        })?;
        Ok(size.vbytes)
    }
}

fn total_sats(outputs: &[TransactionOutput]) -> i64 {
    outputs
        .iter()
        .fold(0_i64, |sum, output| sum.saturating_add(output.value.0))
}
