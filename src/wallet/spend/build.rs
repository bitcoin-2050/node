//! A transaction built and signed by the wallet.

use std::collections::BTreeMap;

use bitcoin2050_primitives::constants::COIN_SATS;
use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid, Witness,
};

use super::fees::{
    FeeControl, FeeReason, MinimumFeeRate, WalletFeeSource, discard_fee_rate, minimum_fee_rate,
};
use super::preselected::{
    InputSize, PreselectedInput, add_parent_fees, output_of as output_of_preselected,
    price_preselected, size_of,
};
use super::rounds::{
    GroupableCoin, MAX_STANDARD_TX_WEIGHT, RoundsFailure, SelectionParameters, SelectionRules,
    select_coins,
};
use super::selection::{
    CandidateCoin, FeePayer, MempoolFootprint, SelectionAlgorithm, SelectionResult,
    WEIGHT_UNITS_PER_VIRTUAL_BYTE, change_target_sats,
};
use super::sign::{SignError, sign_transaction};
#[cfg(test)]
use super::sizes::signed_size;
use super::sizes::{
    SpendKind, compact_size_bytes, output_size_bytes, signed_size_of, transaction_weight,
};
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::policy::{dust_threshold, is_dust};
use crate::random::NodeRandom;
use crate::rpc::addresses::Destination;
use crate::rpc::raw_transaction::{NON_FINAL_SEQUENCE, REPLACEABLE_SEQUENCE};
use crate::rpc::script_display::extract_destination;
use crate::wallet::descriptor::OutputType;
use crate::wallet::descriptor::expand::ExpandedOutput;
use crate::wallet::model::Wallet;
use crate::wallet::model::coins::{
    CoinFilter, ImmatureCoinbase, LockedCoins, ReusedAddresses, TRUC_CHILD_MAX_WEIGHT,
    TRUC_VERSION, TrucCheck, UnsafeCoins, WalletCoin,
};
use crate::wallet::options::LongChains;

/// The smallest standard transaction without witness.
const MIN_STANDARD_TX_NONWITNESS_BYTES: i64 = 65;
/// Version, lock time, input count and the outputs' count byte before the recipients.
const NO_INPUTS_FIXED_BYTES: i64 = 10;
/// The size assumed to spend change of unknown kind.
const DUMMY_NESTED_P2WPKH_INPUT_VBYTES: i64 = 91;
/// How old the tip may be for the lock time to name it.
const MAX_ANTI_FEE_SNIPING_TIP_AGE_SECONDS: i64 = 8 * 60 * 60;
/// One chance in this many that the lock time goes further back (`randrange(10)`).
const LOCK_TIME_BACKDATE_ODDS: u64 = 10;
/// How far back it may go (`randrange(100)`).
const LOCK_TIME_BACKDATE_RANGE: u64 = 100;
/// The version a wallet transaction has by default.
pub const DEFAULT_TRANSACTION_VERSION: i32 = 2;
/// The mempool's default ancestor and descendant limits.
pub const DEFAULT_PACKAGE_LIMITS: (usize, usize) =
    crate::mempool::options::DEFAULT_WALLET_PACKAGE_LIMITS;

/// One payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// Where it goes.
    pub destination: Destination,
    /// How much.
    pub amount_sats: i64,
    /// Whether the fee comes out of it.
    pub pays_fee: bool,
}

/// One output to pay, by its script: it may have no address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    /// The script paid.
    pub script_pubkey: Vec<u8>,
    /// How much.
    pub amount_sats: i64,
    /// Whether the fee comes out of it.
    pub pays_fee: bool,
}

impl From<&Recipient> for Payment {
    fn from(recipient: &Recipient) -> Payment {
        Payment {
            script_pubkey: recipient.destination.script_pubkey(),
            amount_sats: recipient.amount_sats,
            pays_fee: recipient.pays_fee,
        }
    }
}

/// Whether the wallet adds coins of its own choice to those the caller chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtherInputs {
    #[default]
    Allowed,
    Refused,
}

/// Whether the transaction is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Signing {
    #[default]
    Signed,
    /// Left to someone else, or to a PSBT.
    Unsigned,
}

/// What the caller asked of the transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendControl {
    pub fee: FeeControl,
    /// The change's type.
    pub change_type: Option<OutputType>,
    /// The change's script, when the caller chose it.
    pub change_script: Option<Vec<u8>>,
    /// Whether unsafe coins may be spent.
    pub includes_unsafe: bool,
    /// Whether coins of one address go together.
    pub groups_by_address: bool,
    /// Whether the coins of an address already spent from may be spent.
    pub reused_addresses: ReusedAddresses,
    /// Fewest and most confirmations.
    pub depths: (i32, i32),
    /// The transaction's version.
    pub version: i32,
    /// The heaviest transaction allowed.
    pub max_weight: Option<i64>,
    /// The coins to spend whatever happens, first and in this order.
    pub preselected: Vec<PreselectedInput>,
    pub other_inputs: OtherInputs,
    /// The keys and scripts of the coins that are not the wallet's.
    pub solving_data: ExpandedOutput,
    /// The lock time, when the caller chose it.
    pub lock_time: Option<u32>,
    /// Where the change goes among the outputs, when the caller chose it.
    pub change_position: Option<usize>,
    pub signing: Signing,
}

impl Default for SpendControl {
    fn default() -> SpendControl {
        let filter = CoinFilter::default();
        SpendControl {
            fee: FeeControl::default(),
            change_type: None,
            change_script: None,
            includes_unsafe: false,
            groups_by_address: false,
            reused_addresses: filter.reused_addresses,
            depths: (filter.min_depth, filter.max_depth),
            version: DEFAULT_TRANSACTION_VERSION,
            max_weight: None,
            preselected: Vec::new(),
            other_inputs: OtherInputs::default(),
            solving_data: ExpandedOutput::default(),
            lock_time: None,
            change_position: None,
            signing: Signing::default(),
        }
    }
}

/// What the node tells the wallet besides fees: the mempool's view of unconfirmed coins, its
/// limits, and the age of the tip.
pub trait SpendEnvironment: WalletFeeSource {
    /// The ancestry of `txid` in the mempool, zero when absent.
    fn ancestry(&self, txid: &Txid) -> MempoolFootprint;
    /// The ancestor and descendant limits.
    fn package_limits(&self) -> (usize, usize);
    /// Whether the mempool would refuse `transaction` for the payments that wait and that it links.
    fn links_too_many(&self, _transaction: &Transaction) -> bool {
        false
    }
    /// Whether the node is still catching up (`isInitialBlockDownload`).
    fn is_initial_download(&self) -> bool;
    /// The time of the wallet's last block, when known.
    fn last_block_time(&self, wallet: &Wallet) -> Option<i64>;
    /// The clock, in seconds since 1970.
    fn now_seconds(&self) -> i64;
    /// What spending each of `outpoints` adds to a fee at `rate` for its unconfirmed parents.
    fn missing_parent_fees(
        &self,
        _outpoints: &[OutPoint],
        _rate: FeeRate,
    ) -> BTreeMap<OutPoint, i64> {
        BTreeMap::new()
    }
    /// The same for all of `outpoints` spent together: a parent they share counts once.
    fn missing_parent_fee_of_all(&self, _outpoints: &[OutPoint], _rate: FeeRate) -> i64 {
        0
    }
}

/// A transaction built and signed.
#[derive(Debug, Clone)]
pub struct BuiltTransaction {
    /// The signed transaction.
    pub transaction: Transaction,
    pub fee_sats: i64,
    /// Where its change is, if any.
    pub change_position: Option<usize>,
    /// Why its fee rate.
    pub fee_reason: FeeReason,
    /// The outputs its inputs spend, in input order.
    pub spent_outputs: Vec<TransactionOutput>,
    /// The selection's algorithm and waste, for the log.
    pub selection: (&'static str, i64),
}

/// Why a transaction could not be built; each says the message.
#[derive(Debug)]
pub enum BuildError {
    Message(String),
    /// Signing failed (`Signing transaction failed`).
    Signing(SignError),
}

impl BuildError {
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            BuildError::Message(message) => message.clone(),
            BuildError::Signing(_) => "Signing transaction failed".to_owned(),
        }
    }
}

fn refused(message: &str) -> BuildError {
    BuildError::Message(message.to_owned())
}

/// Bitcoins with eight decimals, trailing zeros trimmed to two.
#[must_use]
pub fn format_money(amount_sats: i64) -> String {
    let magnitude = amount_sats.unsigned_abs();
    let whole = magnitude / COIN_SATS.unsigned_abs();
    let fraction = magnitude % COIN_SATS.unsigned_abs();
    let mut text = format!("{whole}.{fraction:08}");
    while text.ends_with('0') && text.len() > text.find('.').unwrap_or(0) + 3 {
        text.pop();
    }
    if amount_sats < 0 {
        text.insert(0, '-');
    }
    text
}

/// Satoshis per virtual byte with three decimals.
#[must_use]
pub fn format_rate_sat_per_vbyte(rate: FeeRate) -> String {
    let per_kilo = rate.sats_per_kilo_vbyte();
    let sign = if per_kilo < 0 { "-" } else { "" };
    let magnitude = per_kilo.unsigned_abs();
    format!(
        "{sign}{}.{:03} sat/vB",
        magnitude / 1_000,
        magnitude % 1_000
    )
}

/// Builds a transaction paying `recipients`, signed unless `control` says otherwise.
///
/// # Errors
///
/// [`BuildError`] with the message.
pub fn create_transaction(
    wallet: &mut Wallet,
    recipients: &[Recipient],
    control: &SpendControl,
    environment: &dyn SpendEnvironment,
    random: &mut NodeRandom,
) -> Result<BuiltTransaction, BuildError> {
    let payments: Vec<Payment> = recipients.iter().map(Payment::from).collect();
    create_payments(wallet, &payments, control, environment, random)
}

/// [`create_transaction`] to outputs given by their scripts.
///
/// # Errors
///
/// [`BuildError`] with the message.
pub fn create_payments(
    wallet: &mut Wallet,
    recipients: &[Payment],
    control: &SpendControl,
    environment: &dyn SpendEnvironment,
    random: &mut NodeRandom,
) -> Result<BuiltTransaction, BuildError> {
    if recipients.is_empty() {
        return Err(refused("Transaction must have at least one recipient"));
    }
    if recipients.iter().any(|recipient| recipient.amount_sats < 0) {
        return Err(refused("Transaction amounts must not be negative"));
    }
    let mut control = control.clone();
    control.groups_by_address |= wallet.options().avoids_partial_spends;
    let control = &control;
    let ungrouped = create_transaction_internal(wallet, recipients, control, environment, random)?;
    let max_extra_fee_sats = wallet.options().max_avoid_partial_spend_fee_sats;
    if ungrouped.fee_sats <= 0 || max_extra_fee_sats <= -1 || control.groups_by_address {
        return Ok(ungrouped);
    }
    let mut grouped_control = control.clone();
    grouped_control.groups_by_address = true;
    if let Some(position) = ungrouped.change_position
        && let Some(change) = ungrouped.transaction.outputs.get(position)
    {
        grouped_control.change_script = Some(change.script_pubkey.to_vec());
    }
    let Ok(grouped) =
        create_transaction_internal(wallet, recipients, &grouped_control, environment, random)
    else {
        return Ok(ungrouped);
    };
    let uses_groups = grouped.fee_sats <= ungrouped.fee_sats.saturating_add(max_extra_fee_sats);
    log_grouping_choice(wallet, ungrouped.fee_sats, grouped.fee_sats, uses_groups);
    if uses_groups {
        return Ok(grouped);
    }
    Ok(ungrouped)
}

fn log_grouping_choice(
    wallet: &Wallet,
    ungrouped_fee_sats: i64,
    grouped_fee_sats: i64,
    uses_groups: bool,
) {
    let chosen = if uses_groups {
        "grouped"
    } else {
        "non-grouped"
    };
    crate::wallet::log::log_wallet(
        crate::wallet::log::WalletLogCategory::Default,
        wallet.name(),
        &format!(
            "Fee non-grouped = {ungrouped_fee_sats}, grouped = {grouped_fee_sats}, using {chosen}"
        ),
    );
}

/// The prices of one build: what coin selection needs, the change prototype, the rate.
struct Pricing {
    parameters: SelectionParameters,
    /// The change's script; empty when no change address could be made.
    change_script: Vec<u8>,
    /// Why no change address could be made, reported only if change is needed.
    change_error: Option<String>,
    recipients_sats: i64,
    /// For each recipient, whether it pays the fee.
    payers: Vec<bool>,
    paying_recipients: i64,
    signals_replacement: bool,
    minimum: MinimumFeeRate,
}

/// A change address taken for a transaction that is then not made goes back to the wallet: five
/// payments refused for want of funds used up five addresses.
fn create_transaction_internal(
    wallet: &mut Wallet,
    recipients: &[Payment],
    control: &SpendControl,
    environment: &dyn SpendEnvironment,
    random: &mut NodeRandom,
) -> Result<BuiltTransaction, BuildError> {
    let change = change_for(wallet, recipients, control);
    let reserved_script = match &change {
        Ok(change) if change.is_reserved => Some(change.script.clone()),
        Ok(_) | Err(_) => None,
    };
    let request = BuildRequest {
        recipients,
        control,
        environment,
    };
    let built = build_with_change(wallet, &request, change, random);
    if built.is_err()
        && let Some(script) = reserved_script
        && let Err(error) = wallet.return_change_script(&script)
    {
        crate::wallet::log::log_wallet(
            crate::wallet::log::WalletLogCategory::Default,
            wallet.name(),
            &format!("error: a change address could not be given back: {error}"),
        );
    }
    built
}

/// What one build is asked.
struct BuildRequest<'build> {
    recipients: &'build [Payment],
    control: &'build SpendControl,
    environment: &'build dyn SpendEnvironment,
}

fn build_with_change(
    wallet: &Wallet,
    request: &BuildRequest<'_>,
    change: Result<Change, String>,
    random: &mut NodeRandom,
) -> Result<BuiltTransaction, BuildError> {
    let BuildRequest {
        recipients,
        control,
        ..
    } = *request;
    let pricing = price_transaction(wallet, request, change, random)?;
    let not_input_fee_sats = match pricing.parameters.fee_payer {
        FeePayer::Recipients => 0,
        FeePayer::Sender => pricing
            .parameters
            .effective_rate
            .fee_for(pricing.parameters.no_inputs_vbytes),
    };
    let selection_target_sats = pricing.recipients_sats.saturating_add(not_input_fee_sats);
    if selection_target_sats == 0 && control.preselected.is_empty() {
        return Err(refused(
            "Transaction requires one destination of non-zero value, a non-zero feerate, or a pre-selected input",
        ));
    }
    let mut pool = coin_pool(wallet, request, &pricing)?;
    let selection = run_selection(&mut pool, selection_target_sats, &pricing, random)?;
    let mut draft = draft_transaction(recipients, &selection, &pricing, control, random)?;
    choose_lock_time(&mut draft.transaction, wallet, request, random);
    let chosen = Chosen {
        selection: &selection,
        pricing: &pricing,
    };
    finish_transaction(wallet, draft, &chosen, request, random)
}

/// The coins a build may spend: those the caller chose, then the wallet's.
struct CoinPool<'build> {
    environment: &'build dyn SpendEnvironment,
    preselected: Vec<CandidateCoin>,
    /// Empty when the caller refuses any other.
    available: Vec<GroupableCoin>,
    /// What the wallet has beside them in coins whose input nobody can size: their spending script is not known.
    unsized_sats: i64,
    other_inputs: OtherInputs,
}

fn coin_pool<'build>(
    wallet: &Wallet,
    request: &BuildRequest<'build>,
    pricing: &Pricing,
) -> Result<CoinPool<'build>, BuildError> {
    let BuildRequest {
        control,
        environment,
        ..
    } = *request;
    let rate = pricing.parameters.effective_rate;
    let rates = (rate, pricing.parameters.long_term_rate);
    let mut preselected = price_preselected(wallet, control, rates)?;
    let (mut available, unsized_sats) = match control.other_inputs {
        OtherInputs::Allowed => groupable_coins(wallet, control, rates, environment),
        OtherInputs::Refused => (Vec::new(), 0),
    };
    let mut coins: Vec<&mut CandidateCoin> = preselected.iter_mut().collect();
    coins.extend(available.iter_mut().map(|coin| &mut coin.candidate));
    add_parent_fees(&mut coins, environment, rate);
    Ok(CoinPool {
        environment,
        preselected,
        available,
        unsized_sats,
        other_inputs: control.other_inputs,
    })
}

/// The transaction before its fee is exact, and where its change is.
struct Draft {
    transaction: Transaction,
    change_position: Option<usize>,
}

/// The coins chosen and the prices they were chosen at.
struct Chosen<'build> {
    selection: &'build SelectionResult,
    pricing: &'build Pricing,
}

/// Checks the recipients and prices the change and the fee (the first half).
fn price_transaction(
    wallet: &Wallet,
    request: &BuildRequest<'_>,
    change: Result<Change, String>,
    random: &mut NodeRandom,
) -> Result<Pricing, BuildError> {
    let BuildRequest {
        recipients,
        control,
        environment,
    } = *request;
    let max_weight = control.max_weight.unwrap_or(MAX_STANDARD_TX_WEIGHT);
    let min_weight = MIN_STANDARD_TX_NONWITNESS_BYTES * 4;
    if max_weight < min_weight || max_weight > MAX_STANDARD_TX_WEIGHT {
        return Err(BuildError::Message(format!(
            "Maximum transaction weight must be between {min_weight} and {MAX_STANDARD_TX_WEIGHT}"
        )));
    }
    let totals = measure_recipients(recipients, environment)?;
    let (change_script, change_error) = match change {
        Ok(change) => (change.script, None),
        Err(message) => (Vec::new(), Some(message)),
    };
    let signals_replacement = control
        .fee
        .signals_replacement
        .unwrap_or(wallet.options().signals_rbf);
    let minimum = checked_fee_rate(wallet, control, environment)?;
    let inputs = SelectionInputs {
        wallet,
        control,
        environment,
        change_script: &change_script,
        no_inputs_vbytes: totals.no_inputs_vbytes,
        average_payment_sats: totals.average_payment_sats,
        effective_rate: minimum.fee_rate,
        fee_payer: if totals.paying_recipients > 0 {
            FeePayer::Recipients
        } else {
            FeePayer::Sender
        },
        max_weight,
    };
    let parameters = selection_parameters(&inputs, random);
    Ok(Pricing {
        parameters,
        change_script,
        change_error,
        recipients_sats: totals.recipients_sats,
        payers: recipients
            .iter()
            .map(|recipient| recipient.pays_fee)
            .collect(),
        paying_recipients: totals.paying_recipients,
        signals_replacement,
        minimum,
    })
}

/// What the recipients add up to.
struct RecipientTotals {
    /// The transaction's size without its inputs.
    no_inputs_vbytes: i64,
    recipients_sats: i64,
    paying_recipients: i64,
    /// The average payment, rounded down.
    average_payment_sats: i64,
}

/// The recipients' totals, each recipient refused when its output would be dust.
fn measure_recipients(
    recipients: &[Payment],
    environment: &dyn SpendEnvironment,
) -> Result<RecipientTotals, BuildError> {
    let recipient_count = i64::try_from(recipients.len()).unwrap_or(i64::MAX);
    let mut totals = RecipientTotals {
        no_inputs_vbytes: NO_INPUTS_FIXED_BYTES.saturating_add(compact_size_bytes(recipient_count)),
        recipients_sats: 0,
        paying_recipients: 0,
        average_payment_sats: 0,
    };
    for recipient in recipients {
        let output = output_of(recipient);
        if is_dust(&output, environment.relay_dust_fee_rate()) {
            return Err(refused("Transaction amount too small"));
        }
        totals.no_inputs_vbytes = totals
            .no_inputs_vbytes
            .saturating_add(output_size_bytes(&output));
        totals.recipients_sats = totals.recipients_sats.saturating_add(recipient.amount_sats);
        if recipient.pays_fee {
            totals.paying_recipients += 1;
        }
    }
    totals.average_payment_sats = totals.recipients_sats / recipient_count.max(1);
    Ok(totals)
}

fn output_of(recipient: &Payment) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(recipient.amount_sats),
        script_pubkey: recipient.script_pubkey.clone().into(),
    }
}

/// Where the change of a build goes.
struct Change {
    script: Vec<u8>,
    /// Whether it is an address of the wallet's taken for this build.
    is_reserved: bool,
}

/// The change's script: the caller's, else a new change address of the type the node picks.
fn change_for(
    wallet: &mut Wallet,
    recipients: &[Payment],
    control: &SpendControl,
) -> Result<Change, String> {
    if let Some(script) = &control.change_script {
        return Ok(Change {
            script: script.clone(),
            is_reserved: false,
        });
    }
    let change_type = transaction_change_type(wallet, control.change_type, recipients);
    let script = wallet.new_change_script(change_type).map_err(|error| {
        format!(
            "Transaction needs a change address, but we can't generate it. {}",
            error.message()
        )
    })?;
    Ok(Change {
        script,
        is_reserved: true,
    })
}

/// The type asked; legacy for a legacy wallet; else the type of a recipient the wallet can make
/// change for; else bech32m, bech32.
fn transaction_change_type(
    wallet: &Wallet,
    asked: Option<OutputType>,
    recipients: &[Payment],
) -> OutputType {
    if let Some(change_type) = asked.or(wallet.options().change_type) {
        return change_type;
    }
    let default_type = wallet.options().address_type;
    if default_type == OutputType::Legacy {
        return OutputType::Legacy;
    }
    let has = |output_type: OutputType| wallet.has_active_change_descriptor(output_type);
    let destinations: Vec<Destination> = recipients
        .iter()
        .filter_map(|recipient| extract_destination(&recipient.script_pubkey))
        .collect();
    let pays = |wanted: fn(&Destination) -> bool| destinations.iter().any(wanted);
    let preferences: [(OutputType, RecipientTest); 4] = [
        (OutputType::Bech32m, |destination| {
            matches!(destination, Destination::WitnessV1Taproot(_))
        }),
        (OutputType::Bech32, |destination| {
            matches!(destination, Destination::WitnessV0KeyHash(_))
        }),
        (OutputType::P2shSegwit, |destination| {
            matches!(destination, Destination::ScriptHash(_))
        }),
        (OutputType::Legacy, |destination| {
            matches!(destination, Destination::PublicKeyHash(_))
        }),
    ];
    for (output_type, matches_recipient) in preferences {
        if has(output_type) && pays(matches_recipient) {
            return output_type;
        }
    }
    for output_type in [OutputType::Bech32m, OutputType::Bech32] {
        if has(output_type) {
            return output_type;
        }
    }
    default_type
}

/// A test of a recipient's destination.
type RecipientTest = fn(&Destination) -> bool;

/// The fee rate, refused when below an asked rate or when only a disabled fallback is left.
pub(crate) fn checked_fee_rate(
    wallet: &Wallet,
    control: &SpendControl,
    environment: &dyn SpendEnvironment,
) -> Result<MinimumFeeRate, BuildError> {
    let minimum = minimum_fee_rate(wallet.options(), &control.fee, environment);
    if let Some(asked) = control.fee.fee_rate
        && minimum.fee_rate > asked
    {
        let mut message = format!(
            "Fee rate ({}) is lower than the minimum fee rate setting ({}).",
            format_rate_sat_per_vbyte(asked),
            format_rate_sat_per_vbyte(minimum.fee_rate)
        );
        if minimum.reason == FeeReason::Required {
            let wallet_minimum = FeeRate::per_kilo_vbyte(wallet.options().min_tx_fee_sats_per_kvb);
            let hint = format!(
                "\nConsider modifying -mintxfee ({}) or -minrelaytxfee ({}).",
                format_rate_sat_per_vbyte(wallet_minimum),
                format_rate_sat_per_vbyte(environment.relay_minimum_fee_rate())
            );
            message.push_str(&hint);
        }
        return Err(BuildError::Message(message));
    }
    let is_fallback_disabled = wallet.options().fallback_fee_sats_per_kvb == 0;
    if minimum.reason == FeeReason::Fallback && is_fallback_disabled {
        return Err(refused(
            "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.",
        ));
    }
    Ok(minimum)
}

/// What [`selection_parameters`] reads.
struct SelectionInputs<'build> {
    wallet: &'build Wallet,
    control: &'build SpendControl,
    environment: &'build dyn SpendEnvironment,
    change_script: &'build [u8],
    no_inputs_vbytes: i64,
    average_payment_sats: i64,
    effective_rate: FeeRate,
    fee_payer: FeePayer,
    max_weight: i64,
}

/// The change's price and the selection's parameters.
fn selection_parameters(
    inputs: &SelectionInputs<'_>,
    random: &mut NodeRandom,
) -> SelectionParameters {
    let change_prototype = TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: inputs.change_script.into(),
    };
    let change_output_vbytes = output_size_bytes(&change_prototype);
    let change_spend_vbytes = SpendKind::of_script(inputs.change_script)
        .map_or(DUMMY_NESTED_P2WPKH_INPUT_VBYTES, SpendKind::input_vbytes);
    let discard_rate = discard_fee_rate(inputs.wallet.options(), inputs.environment);
    let change_fee_sats = inputs.effective_rate.fee_for(change_output_vbytes);
    let change_spend_fee_sats = discard_rate.fee_for(change_spend_vbytes);
    let change_dust_sats = dust_threshold(&change_prototype, discard_rate);
    SelectionParameters {
        change_output_vbytes,
        min_change_target_sats: change_target_sats(
            inputs.average_payment_sats,
            change_fee_sats,
            random,
        ),
        min_viable_change_sats: change_spend_fee_sats
            .saturating_add(1)
            .max(change_dust_sats),
        change_fee_sats,
        cost_of_change_sats: change_spend_fee_sats.saturating_add(change_fee_sats),
        effective_rate: inputs.effective_rate,
        long_term_rate: FeeRate::per_kilo_vbyte(
            inputs.wallet.options().consolidate_fee_sats_per_kvb,
        ),
        no_inputs_vbytes: inputs.no_inputs_vbytes,
        fee_payer: inputs.fee_payer,
        groups_by_address: inputs.control.groups_by_address,
        includes_unsafe: inputs.control.includes_unsafe,
        max_transaction_weight: inputs.max_weight,
        max_weight_on_unconfirmed: match inputs.control.version {
            TRUC_VERSION => TRUC_CHILD_MAX_WEIGHT,
            _ => inputs.max_weight,
        },
        spends_unconfirmed_change: inputs.wallet.options().spends_zero_conf_change,
        long_chains: inputs.wallet.options().long_chains,
        package_limits: inputs.environment.package_limits(),
    }
}

/// The wallet's spendable coins, priced at the transaction's rate and the long-term one, with their
/// mempool ancestry; those nobody can size are left out, and what they are worth is told.
fn groupable_coins(
    wallet: &Wallet,
    control: &SpendControl,
    (effective_rate, long_term_rate): (FeeRate, FeeRate),
    environment: &dyn SpendEnvironment,
) -> (Vec<GroupableCoin>, i64) {
    let smallest_coin_sats = CoinFilter::default().min_amount_sats;
    let mut coins = Vec::new();
    let mut unsized_sats = 0_i64;
    for (coin, mempool) in spendable_coins(wallet, control, smallest_coin_sats, environment) {
        let Some(kind) = wallet.spend_kind_of(&coin.output.script_pubkey) else {
            unsized_sats = unsized_sats.saturating_add(coin.output.value.0);
            continue;
        };
        let candidate =
            CandidateCoin::new(coin, kind.input_vbytes(), effective_rate, long_term_rate);
        coins.push(GroupableCoin {
            candidate,
            kind,
            mempool,
        });
    }
    (coins, unsized_sats)
}

/// The coins of at least `smallest_coin_sats` that the wallet may spend and the caller did not
/// choose, each with what the mempool says of its transaction.
pub(crate) fn spendable_coins(
    wallet: &Wallet,
    control: &SpendControl,
    smallest_coin_sats: i64,
    environment: &dyn SpendEnvironment,
) -> Vec<(WalletCoin, MempoolFootprint)> {
    let filter = CoinFilter {
        min_depth: control.depths.0,
        max_depth: control.depths.1,
        unsafe_coins: if control.includes_unsafe {
            UnsafeCoins::Included
        } else {
            UnsafeCoins::Excluded
        },
        immature_coinbase: ImmatureCoinbase::Excluded,
        locked_coins: LockedCoins::Skipped,
        min_amount_sats: smallest_coin_sats,
        truc: truc_check_of(control),
        reused_addresses: control.reused_addresses,
        ..CoinFilter::default()
    };
    let mut coins = Vec::new();
    for coin in wallet.available_coins(&filter) {
        let is_chosen_already = control
            .preselected
            .iter()
            .any(|input| input.outpoint == coin.outpoint);
        if is_chosen_already {
            continue;
        }
        let mempool = if coin.depth == 0 {
            environment.ancestry(&coin.outpoint.txid)
        } else {
            MempoolFootprint::default()
        };
        coins.push((coin, mempool));
    }
    if control.version == TRUC_VERSION {
        keep_one_unconfirmed_parent(&mut coins);
    }
    coins
}

/// A transaction of version 3 has one unconfirmed parent at most, itself without parent or other
/// child (BIP431): of those in the mempool, only the one worth most is kept.
fn keep_one_unconfirmed_parent(coins: &mut Vec<(WalletCoin, MempoolFootprint)>) {
    const ALONE_IN_ITS_CLUSTER: usize = 1;
    coins
        .retain(|(coin, mempool)| coin.depth != 0 || mempool.cluster_count <= ALONE_IN_ITS_CLUSTER);
    let mut worth_of_parent: BTreeMap<Txid, i64> = BTreeMap::new();
    for (coin, _) in coins.iter().filter(|(coin, _)| coin.depth == 0) {
        let worth_sats = worth_of_parent.entry(coin.outpoint.txid).or_default();
        *worth_sats = worth_sats.saturating_add(coin.output.value.0);
    }
    let best_parent = worth_of_parent
        .into_iter()
        .max_by_key(|(_, worth_sats)| *worth_sats)
        .map(|(txid, _)| txid);
    coins.retain(|(coin, _)| coin.depth != 0 || Some(coin.outpoint.txid) == best_parent);
}

/// The wallet has the coins, and does not know the script that spends them.
const NO_SOLVING_DATA: &str = "Missing solving data for estimating transaction size";

/// Runs the rounds; an empty failure becomes the fee message when the coins' amounts would pay the
/// recipients but not the fee, and "Insufficient funds" otherwise.
fn run_selection(
    pool: &mut CoinPool<'_>,
    target_sats: i64,
    pricing: &Pricing,
    random: &mut NodeRandom,
) -> Result<SelectionResult, BuildError> {
    let available = pool.available.iter().map(|coin| &coin.candidate);
    let every_coin = pool.preselected.iter().chain(available);
    let (mut total_sats, mut effective_sats) = (0_i64, 0_i64);
    for coin in every_coin {
        total_sats = total_sats.saturating_add(coin.amount_sats());
        effective_sats = effective_sats.saturating_add(coin.effective_value_sats);
    }
    match select_with_preselected(pool, target_sats, pricing, random) {
        Ok(selection) => Ok(selection),
        Err(RoundsFailure::Message(message)) => Err(BuildError::Message(message)),
        Err(RoundsFailure::Insufficient) => {
            if total_sats >= pricing.recipients_sats && effective_sats < target_sats {
                return Err(BuildError::Message(format!(
                    "The total exceeds your balance when the {} transaction fee is included.",
                    format_money(target_sats.saturating_sub(pricing.recipients_sats))
                )));
            }
            if total_sats.saturating_add(pool.unsized_sats) >= pricing.recipients_sats
                && total_sats < pricing.recipients_sats
            {
                return Err(refused(NO_SOLVING_DATA));
            }
            Err(refused("Insufficient funds"))
        }
    }
}

/// The coins the caller chose, then what they leave to pay taken from the others.
fn select_with_preselected(
    pool: &mut CoinPool<'_>,
    target_sats: i64,
    pricing: &Pricing,
    random: &mut NodeRandom,
) -> Result<SelectionResult, RoundsFailure> {
    let parameters = &pricing.parameters;
    let chosen_sats = pool.preselected.iter().fold(0_i64, |sum, coin| {
        sum.saturating_add(match parameters.fee_payer {
            FeePayer::Sender => coin.effective_value_sats,
            FeePayer::Recipients => coin.amount_sats(),
        })
    });
    let left_to_pay_sats = target_sats.saturating_sub(chosen_sats);
    if pool.other_inputs == OtherInputs::Refused && left_to_pay_sats > 0 {
        return Err(RoundsFailure::Message(
            "The preselected coins total amount does not cover the transaction target. Please allow other inputs to be automatically selected or include more coins manually".to_owned(),
        ));
    }
    if left_to_pay_sats <= 0 && !pool.preselected.is_empty() {
        let mut selection = SelectionResult::new(target_sats, SelectionAlgorithm::Manual);
        selection.add_coins(&pool.preselected, parameters.fee_payer);
        recalculate_waste(&mut selection, parameters);
        return Ok(selection);
    }
    let environment = pool.environment;
    let rules = SelectionRules {
        parameters,
        missing_parent_fee_of_all: &|outpoints| {
            environment.missing_parent_fee_of_all(outpoints, parameters.effective_rate)
        },
    };
    let mut selection = select_coins(&mut pool.available, left_to_pay_sats, &rules, random)?;
    if pool.preselected.is_empty() {
        return Ok(selection);
    }
    let mut chosen = SelectionResult::new(chosen_sats, SelectionAlgorithm::Manual);
    chosen.add_coins(&pool.preselected, parameters.fee_payer);
    // The wallet never offers a coin the caller chose already.
    selection
        .merge(&chosen)
        .map_err(|_| RoundsFailure::Message("Internal bug detected: Shared UTXOs".to_owned()))?;
    recalculate_waste(&mut selection, parameters);
    let max_inputs_weight = parameters.max_transaction_weight.saturating_sub(
        parameters
            .no_inputs_vbytes
            .saturating_mul(WEIGHT_UNITS_PER_VIRTUAL_BYTE),
    );
    if selection.weight() > max_inputs_weight {
        return Err(RoundsFailure::Message(
            "The combination of the pre-selected inputs and the wallet automatic inputs selection exceeds the transaction maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs".to_owned(),
        ));
    }
    Ok(selection)
}

fn recalculate_waste(selection: &mut SelectionResult, parameters: &SelectionParameters) {
    selection.recalculate_waste(
        parameters.min_viable_change_sats,
        parameters.cost_of_change_sats,
        parameters.change_fee_sats,
    );
}

/// Which unconfirmed coins go with the version of the transaction (BIP431).
fn truc_check_of(control: &SpendControl) -> TrucCheck {
    if control.version == TRUC_VERSION {
        TrucCheck::TrucSpend
    } else {
        TrucCheck::NonTrucSpend
    }
}

/// The unsigned transaction: the recipients, the change where the caller wants it or at a random
/// position, the selected coins in a random order after those the caller chose; and the change
/// position.
fn draft_transaction(
    recipients: &[Payment],
    selection: &SelectionResult,
    pricing: &Pricing,
    control: &SpendControl,
    random: &mut NodeRandom,
) -> Result<Draft, BuildError> {
    let mut outputs: Vec<TransactionOutput> = recipients.iter().map(output_of).collect();
    let change_sats = selection.change_sats(
        pricing.parameters.min_viable_change_sats,
        pricing.parameters.change_fee_sats,
    );
    let change_position = if change_sats > 0 {
        let position = change_position_of(control, outputs.len(), random)?;
        outputs.insert(
            position,
            TransactionOutput {
                value: SerializedAmount(change_sats),
                script_pubkey: pricing.change_script.clone().into(),
            },
        );
        Some(position)
    } else {
        None
    };
    if change_position.is_some()
        && let Some(message) = &pricing.change_error
    {
        return Err(BuildError::Message(message.clone()));
    }
    let sequence = if pricing.signals_replacement {
        REPLACEABLE_SEQUENCE
    } else {
        NON_FINAL_SEQUENCE
    };
    let inputs = ordered_inputs(control, selection, sequence, random);
    let transaction = Transaction {
        version: control.version,
        inputs,
        outputs,
        lock_time: 0,
    };
    Ok(Draft {
        transaction,
        change_position,
    })
}

/// Where the change goes among `output_count` outputs.
fn change_position_of(
    control: &SpendControl,
    output_count: usize,
    random: &mut NodeRandom,
) -> Result<usize, BuildError> {
    let Some(position) = control.change_position else {
        let bound = u64::try_from(output_count).unwrap_or(0).saturating_add(1);
        return Ok(usize::try_from(random.random_range(bound)).unwrap_or(output_count));
    };
    if position > output_count {
        return Err(refused("Transaction change output index out of range"));
    }
    Ok(position)
}

/// The inputs: the coins the caller chose, in its order and with what it said of them, then the
/// others in a random order.
fn ordered_inputs(
    control: &SpendControl,
    selection: &SelectionResult,
    default_sequence: u32,
    random: &mut NodeRandom,
) -> Vec<TransactionInput> {
    let chosen = control.preselected.iter().map(|input| TransactionInput {
        previous_output: input.outpoint,
        script_sig: input.script_sig.clone(),
        sequence: input.sequence.unwrap_or(default_sequence),
        witness: input.witness.clone(),
    });
    let mut inputs: Vec<TransactionInput> = chosen.collect();
    let chosen_count = inputs.len();
    for coin in selection.shuffled_coins(random) {
        let is_there_already = inputs
            .iter()
            .take(chosen_count)
            .any(|input| input.previous_output == coin.coin.outpoint);
        if !is_there_already {
            inputs.push(TransactionInput {
                previous_output: coin.coin.outpoint,
                script_sig: Vec::new(),
                sequence: default_sequence,
                witness: Witness::default(),
            });
        }
    }
    inputs
}

/// The lock time the caller chose, else the one that discourages fee sniping, unless the caller
/// chose a sequence: a transaction it shapes is left as it is.
fn choose_lock_time(
    transaction: &mut Transaction,
    wallet: &Wallet,
    request: &BuildRequest<'_>,
    random: &mut NodeRandom,
) {
    let control = request.control;
    if let Some(lock_time) = control.lock_time {
        transaction.lock_time = lock_time;
        return;
    }
    let has_chosen_sequence = control
        .preselected
        .iter()
        .any(|input| input.sequence.is_some());
    if !has_chosen_sequence {
        set_lock_time(transaction, wallet, request.environment, random);
    }
}

/// The lock time at the wallet's last block, one time in ten up to 99 blocks earlier; 0 when the
/// node catches up or the tip is over eight hours old: a miner who would take back the last block
/// for its fees finds nothing to put in its place.
pub(crate) fn set_lock_time(
    transaction: &mut Transaction,
    wallet: &Wallet,
    environment: &dyn SpendEnvironment,
    random: &mut NodeRandom,
) {
    let tip_height = wallet.last_block_height().max(0);
    let is_tip_recent = environment
        .last_block_time(wallet)
        .is_some_and(|block_time| {
            block_time
                >= environment
                    .now_seconds()
                    .saturating_sub(MAX_ANTI_FEE_SNIPING_TIP_AGE_SECONDS)
        });
    if environment.is_initial_download() || !is_tip_recent {
        transaction.lock_time = 0;
        return;
    }
    let mut lock_height = i64::from(tip_height);
    if random.random_range(LOCK_TIME_BACKDATE_ODDS) == 0 {
        let backdate = i64::try_from(random.random_range(LOCK_TIME_BACKDATE_RANGE)).unwrap_or(0);
        lock_height = lock_height.saturating_sub(backdate).max(0);
    }
    transaction.lock_time = u32::try_from(lock_height).unwrap_or(0);
}

/// The second half: the exact fee, then the signature and the last checks.
fn finish_transaction(
    wallet: &Wallet,
    mut draft: Draft,
    chosen: &Chosen<'_>,
    request: &BuildRequest<'_>,
    random: &mut NodeRandom,
) -> Result<BuiltTransaction, BuildError> {
    let BuildRequest {
        control,
        environment,
        ..
    } = *request;
    let spent_outputs = spent_outputs_of(&draft.transaction, chosen.selection);
    let sizes = input_sizes(wallet, control, &draft.transaction, &spent_outputs);
    let Some(size) = signed_size_of(&draft.transaction, &sizes) else {
        return Err(refused(NO_SOLVING_DATA));
    };
    let rate = chosen.pricing.parameters.effective_rate;
    let outpoints = outpoints_of(&draft.transaction);
    let parents_sats = environment.missing_parent_fee_of_all(&outpoints, rate);
    let fee_needed_sats = rate.fee_for(size.vbytes).saturating_add(parents_sats);
    adjust_to_fee(&mut draft, chosen, fee_needed_sats, environment)?;
    let final_weight = match control.signing {
        Signing::Signed => {
            sign_transaction(wallet, &mut draft.transaction, &spent_outputs, random)
                .map_err(BuildError::Signing)?;
            transaction_weight(&draft.transaction)
        }
        Signing::Unsigned => size.weight,
    };
    if final_weight > MAX_STANDARD_TX_WEIGHT {
        return Err(refused("Transaction too large"));
    }
    let fee_sats = chosen
        .selection
        .selected_value_sats()
        .saturating_sub(output_total_sats(&draft.transaction));
    if fee_sats > wallet.options().max_tx_fee_sats {
        return Err(refused(
            "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
        ));
    }
    let is_refused_when_long = wallet.options().long_chains == LongChains::Refused;
    if is_refused_when_long && environment.links_too_many(&draft.transaction) {
        return Err(refused("too many unconfirmed transactions in cluster"));
    }
    log_build(
        wallet,
        chosen.selection,
        fee_sats,
        size.vbytes,
        chosen.pricing.minimum.reason,
    );
    Ok(BuiltTransaction {
        transaction: draft.transaction,
        fee_sats,
        change_position: draft.change_position,
        fee_reason: chosen.pricing.minimum.reason,
        spent_outputs,
        selection: (
            chosen.selection.algorithm().name(),
            chosen.selection.waste_sats().unwrap_or(0),
        ),
    })
}

/// The coins `transaction` spends.
pub(crate) fn outpoints_of(transaction: &Transaction) -> Vec<OutPoint> {
    transaction
        .inputs
        .iter()
        .map(|input| input.previous_output)
        .collect()
}

/// The size of each input of `transaction`, which spends `spent_outputs`.
fn input_sizes(
    wallet: &Wallet,
    control: &SpendControl,
    transaction: &Transaction,
    spent_outputs: &[TransactionOutput],
) -> Vec<InputSize> {
    let mut sizes = Vec::with_capacity(spent_outputs.len());
    for (input, output) in transaction.inputs.iter().zip(spent_outputs) {
        let chosen = control
            .preselected
            .iter()
            .find(|chosen| chosen.outpoint == input.previous_output);
        sizes.push(match chosen {
            Some(chosen) => size_of(wallet, control, chosen, output),
            None => InputSize {
                kind: wallet.spend_kind_of(&output.script_pubkey),
                weight: None,
            },
        });
    }
    sizes
}

/// The largest `transaction` can be once signed, when it spends only the coins `control` names.
pub(crate) fn largest_signed_size(
    wallet: &Wallet,
    control: &SpendControl,
    transaction: &Transaction,
) -> Option<super::sizes::SignedSize> {
    let mut spent_outputs = Vec::with_capacity(transaction.inputs.len());
    for input in &control.preselected {
        spent_outputs.push(output_of_preselected(wallet, input)?);
    }
    let sizes = input_sizes(wallet, control, transaction, &spent_outputs);
    signed_size_of(transaction, &sizes)
}

fn log_build(
    wallet: &Wallet,
    selection: &SelectionResult,
    fee_sats: i64,
    vbytes: i64,
    reason: FeeReason,
) {
    let log = |message: &str| {
        crate::wallet::log::log_wallet(
            crate::wallet::log::WalletLogCategory::Default,
            wallet.name(),
            message,
        );
    };
    log(&format!(
        "Coin Selection: Algorithm:{}, Waste Metric Score:{}",
        selection.algorithm().name(),
        selection.waste_sats().unwrap_or(0)
    ));
    log(&format!(
        "Fee Calculation: Fee:{fee_sats} Bytes:{vbytes}, Source: {}",
        reason.name()
    ));
}

/// The outputs the transaction's inputs spend, in input order.
fn spent_outputs_of(
    transaction: &Transaction,
    selection: &SelectionResult,
) -> Vec<TransactionOutput> {
    let by_outpoint: BTreeMap<OutPoint, &TransactionOutput> = selection
        .coins()
        .into_iter()
        .map(|coin| (coin.coin.outpoint, &coin.coin.output))
        .collect();
    transaction
        .inputs
        .iter()
        .filter_map(|input| {
            by_outpoint
                .get(&input.previous_output)
                .map(|output| (*output).clone())
        })
        .collect()
}

fn output_total_sats(transaction: &Transaction) -> i64 {
    transaction
        .outputs
        .iter()
        .fold(0_i64, |sum, output| sum.saturating_add(output.value.0))
}

/// Gives the change what the fee leaves, or takes the fee out of the paying recipients.
fn adjust_to_fee(
    draft: &mut Draft,
    chosen: &Chosen<'_>,
    fee_needed_sats: i64,
    environment: &dyn SpendEnvironment,
) -> Result<(), BuildError> {
    let selected_sats = chosen.selection.selected_value_sats();
    let fee_paid =
        |transaction: &Transaction| selected_sats.saturating_sub(output_total_sats(transaction));
    let mut current_fee_sats = fee_paid(&draft.transaction);
    if current_fee_sats < 0 {
        return Err(refused("Internal bug detected: Fee paid < 0"));
    }
    if let Some(position) = draft.change_position
        && fee_needed_sats < current_fee_sats
        && let Some(change) = draft.transaction.outputs.get_mut(position)
    {
        let surplus_sats = current_fee_sats - fee_needed_sats;
        change.value = SerializedAmount(change.value.0.saturating_add(surplus_sats));
        current_fee_sats = fee_paid(&draft.transaction);
        if current_fee_sats != fee_needed_sats {
            return Err(refused(
                "Internal bug detected: Change adjustment: Fee needed != fee paid",
            ));
        }
    }
    if chosen.pricing.parameters.fee_payer == FeePayer::Recipients {
        let to_reduce_sats = fee_needed_sats.saturating_sub(current_fee_sats);
        take_fee_from_recipients(draft, chosen.pricing, to_reduce_sats, environment)?;
        current_fee_sats = fee_paid(&draft.transaction);
        if current_fee_sats != fee_needed_sats {
            return Err(refused(
                "Internal bug detected: SFFO: Fee needed != fee paid",
            ));
        }
    }
    if fee_needed_sats > current_fee_sats {
        return Err(refused("Internal bug detected: Fee needed > fee paid"));
    }
    Ok(())
}

/// The fee shared equally among the recipients that pay it, the first paying the remainder; a
/// recipient left with dust refuses the transaction.
fn take_fee_from_recipients(
    draft: &mut Draft,
    pricing: &Pricing,
    to_reduce_sats: i64,
    environment: &dyn SpendEnvironment,
) -> Result<(), BuildError> {
    let payer_count = pricing.paying_recipients.max(1);
    let share_sats = to_reduce_sats / payer_count;
    let remainder_sats = to_reduce_sats % payer_count;
    let change_position = draft.change_position;
    let mut is_first = true;
    for (position, output) in draft.transaction.outputs.iter_mut().enumerate() {
        if Some(position) == change_position
            || !pricing_pays_fee(pricing, position, change_position)
        {
            continue;
        }
        let mut reduced_sats = output.value.0.saturating_sub(share_sats);
        if is_first {
            reduced_sats = reduced_sats.saturating_sub(remainder_sats);
            is_first = false;
        }
        output.value = SerializedAmount(reduced_sats);
        if is_dust(output, environment.relay_dust_fee_rate()) {
            let message = if reduced_sats < 0 {
                "The transaction amount is too small to pay the fee"
            } else {
                "The transaction amount is too small to send after the fee has been deducted"
            };
            return Err(refused(message));
        }
    }
    Ok(())
}

/// Whether the recipient at output `position` pays the fee: recipients keep their order, the change
/// shifting those after it by one.
fn pricing_pays_fee(pricing: &Pricing, position: usize, change_position: Option<usize>) -> bool {
    let recipient_index = match change_position {
        Some(change) if position > change => position - 1,
        Some(_) | None => position,
    };
    pricing
        .payers
        .get(recipient_index)
        .copied()
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_script::sighash::TransactionDigests;
    use bitcoin2050_script::{ScriptFlags, SpentOutput, verify_input};

    use super::*;
    use crate::rpc::script_display::extract_destination;
    use crate::wallet::model::coins::{NonMempoolSpends, ReusedAddresses};
    use crate::wallet::model::test_support::{
        TestChain, foreign_script, payment, receiving_script, test_wallet,
    };
    use crate::wallet::spend::fees::FeeEstimate;

    const NOW: u32 = 1_800_000_100;

    /// A node answering with fixed fees, an empty mempool and a recent tip.
    struct TestEnvironment {
        estimate_sats_per_kvb: i64,
        is_tip_recent: bool,
    }

    impl WalletFeeSource for TestEnvironment {
        fn fee_estimate(&self, target_blocks: u32, _is_conservative: bool) -> Option<FeeEstimate> {
            (self.estimate_sats_per_kvb != 0).then_some(FeeEstimate {
                fee_rate: FeeRate::per_kilo_vbyte(self.estimate_sats_per_kvb),
                returned_target_blocks: target_blocks,
            })
        }
        fn maximum_target_blocks(&self) -> u32 {
            1_008
        }
        fn mempool_minimum_fee_rate(&self) -> FeeRate {
            FeeRate::per_kilo_vbyte(100)
        }
        fn relay_minimum_fee_rate(&self) -> FeeRate {
            FeeRate::per_kilo_vbyte(100)
        }
        fn relay_dust_fee_rate(&self) -> FeeRate {
            FeeRate::per_kilo_vbyte(3_000)
        }
    }

    impl SpendEnvironment for TestEnvironment {
        fn ancestry(&self, _txid: &Txid) -> MempoolFootprint {
            MempoolFootprint::default()
        }
        fn package_limits(&self) -> (usize, usize) {
            DEFAULT_PACKAGE_LIMITS
        }
        fn is_initial_download(&self) -> bool {
            false
        }
        fn last_block_time(&self, _wallet: &Wallet) -> Option<i64> {
            let age_seconds = if self.is_tip_recent { 600 } else { 9 * 60 * 60 };
            Some(self.now_seconds() - age_seconds)
        }
        fn now_seconds(&self) -> i64 {
            i64::from(NOW)
        }
    }

    fn environment(estimate_sats_per_kvb: i64) -> TestEnvironment {
        TestEnvironment {
            estimate_sats_per_kvb,
            is_tip_recent: true,
        }
    }

    /// A wallet paid `amounts` in one confirmed block.
    fn funded_wallet(amounts: &[i64]) -> Wallet {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let mut payments = Vec::new();
        for amount_sats in amounts {
            let script = receiving_script(&mut wallet);
            payments.push(payment(&[], &[(script, *amount_sats)]));
        }
        chain.mine(payments);
        chain.mine(Vec::new());
        wallet.catch_up(&chain, NOW).unwrap();
        wallet
    }

    fn pay_foreign(amount_sats: i64, pays_fee: bool) -> Recipient {
        Recipient {
            destination: extract_destination(&foreign_script()).unwrap(),
            amount_sats,
            pays_fee,
        }
    }

    fn at_rate(sats_per_kvb: i64) -> SpendControl {
        SpendControl {
            fee: FeeControl {
                fee_rate: Some(FeeRate::per_kilo_vbyte(sats_per_kvb)),
                ..FeeControl::default()
            },
            ..SpendControl::default()
        }
    }

    fn all_inputs_verify(built: &BuiltTransaction) -> bool {
        let verifier = bitcoin2050_script::SignatureVerifier::new();
        let spent: Vec<SpentOutput> = built
            .spent_outputs
            .iter()
            .map(|output| SpentOutput {
                amount_sats: u64::try_from(output.value.0).unwrap(),
                script_pubkey: output.script_pubkey.to_vec(),
            })
            .collect();
        let digests = TransactionDigests::new(&built.transaction, &spent).unwrap();
        (0..built.transaction.inputs.len()).all(|index| {
            verify_input(&verifier, &digests, index, ScriptFlags::POST_TAPROOT).is_ok()
        })
    }

    #[test]
    fn passing_a_payment_is_built_signed_and_its_change_returns_to_the_wallet() {
        let mut wallet = funded_wallet(&[80_000, 50_000]);
        let recipients = [pay_foreign(30_000, false)];

        let built = create_transaction(
            &mut wallet,
            &recipients,
            &at_rate(2_000),
            &environment(0),
            &mut NodeRandom::seeded(1),
        )
        .unwrap();

        assert!(all_inputs_verify(&built));
        assert_eq!(built.fee_reason, FeeReason::UserSpecified);
        let change_position = built.change_position.unwrap();
        let change = &built.transaction.outputs[change_position];
        assert!(wallet.is_mine(&change.script_pubkey));
        let inputs_sats: i64 = built
            .spent_outputs
            .iter()
            .map(|output| output.value.0)
            .sum();
        let outputs_sats = output_total_sats(&built.transaction);
        assert_eq!(inputs_sats - outputs_sats, built.fee_sats);
        assert_eq!(built.transaction.version, 2);
        assert!(
            built
                .transaction
                .inputs
                .iter()
                .all(|input| input.sequence == REPLACEABLE_SEQUENCE)
        );
    }

    #[test]
    fn breaking_impossible_payments_get_the_exact_messages() {
        let mut wallet = funded_wallet(&[40_000]);
        let mut build = |recipients: &[Recipient], control: &SpendControl, estimate: i64| {
            create_transaction(
                &mut wallet,
                recipients,
                control,
                &environment(estimate),
                &mut NodeRandom::seeded(2),
            )
            .map(|_| ())
            .map_err(|error| error.message())
        };

        assert_eq!(
            build(&[pay_foreign(90_000, false)], &at_rate(1_000), 0),
            Err("Insufficient funds".to_owned())
        );
        assert_eq!(
            build(&[pay_foreign(100, false)], &at_rate(1_000), 0),
            Err("Transaction amount too small".to_owned())
        );
        assert_eq!(
            build(&[pay_foreign(10_000, false)], &SpendControl::default(), 0),
            Err("Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.".to_owned())
        );
        assert_eq!(
            build(&[pay_foreign(10_000, false)], &at_rate(500), 0),
            Err("Fee rate (0.500 sat/vB) is lower than the minimum fee rate setting (1.000 sat/vB).\nConsider modifying -mintxfee (1.000 sat/vB) or -minrelaytxfee (0.100 sat/vB).".to_owned())
        );
        assert_eq!(
            build(&[], &at_rate(1_000), 0),
            Err("Transaction must have at least one recipient".to_owned())
        );
        // The fee outside the inputs: 1 sat/vB on 10 + 1 + 31 vbytes (fixed part, output count, one
        // P2WPKH output) = 42 sats.
        assert_eq!(
            build(&[pay_foreign(39_990, false)], &at_rate(1_000), 0),
            Err(
                "The total exceeds your balance when the 0.00000042 transaction fee is included."
                    .to_owned()
            )
        );
    }

    /// What is left of a coin of 80,000 satoshis once somebody is paid, had it all come back: the change the payment makes, if any.
    fn change_made_of(left_sats: i64) -> Option<i64> {
        const FEE_WITH_CHANGE_SATS: i64 = 141;
        let mut wallet = funded_wallet(&[80_000]);
        let paid = pay_foreign(80_000 - FEE_WITH_CHANGE_SATS - left_sats, false);

        let built = create_transaction(
            &mut wallet,
            &[paid],
            &at_rate(1_000),
            &environment(0),
            &mut NodeRandom::seeded(1),
        )
        .unwrap();

        let position = built.change_position?;
        Some(built.transaction.outputs[position].value.0)
    }

    /// The change is worth more than its own spending costs, and less than an output must be: it is left to the miners.
    #[test]
    fn breaking_a_change_too_small_to_be_an_output_is_not_made() {
        assert_eq!(change_made_of(900), None);
    }

    /// A little more, and it comes back.
    #[test]
    fn inverse_a_change_just_large_enough_comes_back() {
        assert_eq!(change_made_of(1_000), Some(1_000));
    }

    #[test]
    fn neutral_the_estimators_rate_is_used_when_no_rate_is_asked() {
        let mut wallet = funded_wallet(&[80_000]);

        let built = create_transaction(
            &mut wallet,
            &[pay_foreign(30_000, false)],
            &SpendControl::default(),
            &environment(5_000),
            &mut NodeRandom::seeded(3),
        )
        .unwrap();

        assert_eq!(built.fee_reason, FeeReason::FeeRateEstimator);
        assert!(all_inputs_verify(&built));
    }

    #[test]
    fn inverse_a_recipient_paying_the_fee_receives_the_amount_less_the_fee() {
        let mut wallet = funded_wallet(&[80_000]);

        let built = create_transaction(
            &mut wallet,
            &[pay_foreign(80_000, true)],
            &at_rate(1_000),
            &environment(0),
            &mut NodeRandom::seeded(4),
        )
        .unwrap();

        assert_eq!(built.change_position, None);
        assert_eq!(built.transaction.outputs.len(), 1);
        assert_eq!(
            built.transaction.outputs[0].value.0,
            80_000 - built.fee_sats
        );
        assert!(all_inputs_verify(&built));
    }

    #[test]
    fn derived_the_fee_pays_the_rate_on_the_estimated_size_and_the_lock_time_names_the_tip() {
        let mut wallet = funded_wallet(&[80_000, 50_000, 20_000]);
        let tip_height = wallet.last_block_height();
        for seed in 0..10 {
            let built = create_transaction(
                &mut wallet,
                &[pay_foreign(60_000, false)],
                &at_rate(3_000),
                &environment(0),
                &mut NodeRandom::seeded(seed),
            )
            .unwrap();
            let kinds: Vec<SpendKind> = built
                .spent_outputs
                .iter()
                .map(|output| SpendKind::of_script(&output.script_pubkey).unwrap())
                .collect();
            let mut unsigned = built.transaction.clone();
            for input in &mut unsigned.inputs {
                input.script_sig.clear();
                input.witness = Witness::default();
            }
            let estimate = signed_size(&unsigned, &kinds);

            assert_eq!(
                built.fee_sats,
                FeeRate::per_kilo_vbyte(3_000).fee_for(estimate.vbytes)
            );
            assert!(transaction_weight(&built.transaction) <= estimate.weight);
            let lock_time = i64::from(built.transaction.lock_time);
            assert!(lock_time <= i64::from(tip_height) && lock_time > i64::from(tip_height) - 100);
        }
        let old_tip = TestEnvironment {
            estimate_sats_per_kvb: 0,
            is_tip_recent: false,
        };
        let built = create_transaction(
            &mut wallet,
            &[pay_foreign(60_000, false)],
            &at_rate(3_000),
            &old_tip,
            &mut NodeRandom::seeded(11),
        )
        .unwrap();
        assert_eq!(built.transaction.lock_time, 0);
        assert_eq!(
            wallet
                .balance(0, NonMempoolSpends::Excluded, ReusedAddresses::Included)
                .trusted_sats,
            150_000,
            "building commits nothing"
        );
    }
}
