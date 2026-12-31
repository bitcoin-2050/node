//! `sendall`: the wallet emptied, or the coins named, to one or several addresses, without change.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{OutPoint, Transaction, TransactionInput, Witness};
use serde_json::{Map, Value};

use super::finish::finish_transaction;
use super::fund_options::{FeePositions, fee_choice_of, options_with_fee};
use super::option_members;
use super::spend::fee_control_of;
use super::spend_environment::NodeSpendEnvironment;
use super::{lock_synced, wallet_for_request};
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::policy::is_dust;
use crate::rpc::addresses::encode_destination;
use crate::rpc::answers::{Answer, boolean, hex, object, text};
use crate::rpc::call_options::CallOptions;
use crate::rpc::json::Json;
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::raw_transaction::{
    NON_FINAL_SEQUENCE, REPLACEABLE_SEQUENCE, TransactionParts, invalid_parameter,
};
use crate::rpc::script_display::extract_destination;
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::wallet::model::Wallet;
use crate::wallet::model::coins::{
    LockPersistence, TRUC_CHILD_MAX_WEIGHT, TRUC_MAX_WEIGHT, TRUC_VERSION,
};
use crate::wallet::spend::build::{
    DEFAULT_TRANSACTION_VERSION, SpendControl, SpendEnvironment, checked_fee_rate, outpoints_of,
    spendable_coins,
};
use crate::wallet::spend::fees::WalletFeeSource;
use crate::wallet::spend::preselected::InputSize;
use crate::wallet::spend::rounds::MAX_STANDARD_TX_WEIGHT;
use crate::wallet::spend::sizes::{SignedSize, signed_size_of};

const SEND_ALL_OPTIONS: [ParamSpec; 15] = [
    option_members::ADD_TO_WALLET,
    option_members::FEE_RATE,
    option_members::INCLUDE_WATCHING,
    ParamSpec::optional("inputs", ParamType::List(shared_params::INPUTS), "The coins to spend, and no other.").or_value("[]"),
    option_members::LOCKTIME,
    option_members::LOCK_UNSPENTS,
    option_members::PSBT,
    ParamSpec::optional(
        "send_max",
        ParamType::Bool,
        "Whether a coin that costs more than it brings is left out, for the recipients to get the most.",
    ).or_value("false"),
    option_members::MINCONF,
    option_members::MAXCONF,
    ParamSpec::optional(
        "version",
        ParamType::Number,
        "The version of the transaction: 1, 2 or 3.",
    ).or_value("2"),
    option_members::CONF_TARGET,
    option_members::ESTIMATE_MODE,
    option_members::REPLACEABLE.or_else_told(option_members::AS_THE_WALLET_SAYS),
    option_members::SOLVING_DATA,
];

const SEND_ALL_PARAMS: [ParamSpec; 5] = [
    ParamSpec::required(
        "recipients",
        ParamType::List(&[
            ParamSpec::item(
                ParamType::String,
                "An address that has its share of what is left.",
            ),
            ParamSpec::item(shared_params::AMOUNTS, ""),
        ]),
        "The sendall destinations. Each address may only appear once.\nOptionally some recipients can be specified with an amount to perform payments, but at least one address must appear without a specified amount.",
    ),
    ParamSpec::optional(
        "conf_target",
        ParamType::Number,
        "In how many blocks the payment is to be confirmed.",
    )
    .or_else_told("what -txconfirmtarget says"),
    ParamSpec::optional(
        "estimate_mode",
        ParamType::String,
        "How careful the estimate of the fee is: unset, economical or conservative, in any case.",
    )
    .or_value("\"unset\""),
    ParamSpec::optional(
        "fee_rate",
        ParamType::Amount,
        "Specify a fee rate in sat/vB.",
    )
    .or_else_told("what the wallet estimates"),
    ParamSpec::optional(
        "options",
        ParamType::Options(&SEND_ALL_OPTIONS),
        "How the coins are chosen and sent.",
    ),
];

const SENDALL_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        boolean("complete", "Whether every signature is there."),
        hex("txid", "The identifier of the transaction.").if_any(),
        hex("hex", "The bytes, in hexadecimal.").if_any(),
        text("psbt", "The PSBT, in base 64.").if_any(),
    ]],
    "",
)];

/// `sendall`.
pub const SEND_ALL: MethodSpec = MethodSpec {
    name: "sendall",
    category: Category::Wallet,
    params: &SEND_ALL_PARAMS,
    answers: SENDALL_ANSWERS,
    summary: "Sends all that the wallet has, or all of some coins, to one address or more.\nWhat others paid and is not confirmed yet stays, and so do the coins kept aside. The setting avoid_reuse is followed.\nA wallet with many small coins gives more with `send_max`: those that cost more than they bring are left.",
    handler: sendall,
};

fn wallet_error(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::WalletError, message)
}

fn insufficient_funds(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::WalletInsufficientFunds, message)
}

/// The recipients as pairs of an address and an amount, and the addresses that share what is left:
/// those given alone, whose amount is 0 for now.
struct Recipients {
    pairs: Value,
    sharing: BTreeSet<String>,
}

fn recipients_param(scope: &CallScope<'_>) -> Result<Recipients, RpcError> {
    let mut pairs = Vec::new();
    let mut sharing = BTreeSet::new();
    if let Some(Value::Array(recipients)) = scope.params.get(0) {
        for recipient in recipients {
            let Value::String(address) = recipient else {
                pairs.push(recipient.clone());
                continue;
            };
            let mut pair = Map::new();
            pair.insert(address.clone(), Value::from(0));
            pairs.push(Value::Object(pair));
            sharing.insert(address.clone());
        }
    }
    if sharing.is_empty() {
        return Err(invalid_parameter(
            "Must provide at least one address without a specified amount",
        ));
    }
    Ok(Recipients {
        pairs: Value::Array(pairs),
        sharing,
    })
}

/// The depths asked, the fewest and the most.
fn depths_of(options: &CallOptions) -> Result<(i32, i32), RpcError> {
    let (mut min_depth, mut max_depth) = SpendControl::default().depths;
    if let Some(asked) = options.integer("minconf")? {
        if asked < 0 {
            return Err(invalid_parameter(&format!(
                "Invalid minconf (minconf cannot be negative): {asked}"
            )));
        }
        min_depth = asked;
    }
    if let Some(asked) = options.integer("maxconf")? {
        max_depth = asked;
        if max_depth < min_depth {
            return Err(invalid_parameter(&format!(
                "maxconf can't be lower than minconf: {max_depth} < {min_depth}"
            )));
        }
    }
    Ok((min_depth, max_depth))
}

fn sendall(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let loaded = wallet_for_request(scope)?;
    let mut wallet = lock_synced(scope, &loaded)?;
    let positions = FeePositions {
        conf_target: 1,
        estimate_mode: 2,
        fee_rate: 3,
    };
    let options = options_with_fee(scope, 4, positions)?;
    let recipients = recipients_param(scope)?;
    let control = SpendControl {
        fee: fee_control_of(scope, fee_choice_of(&options), None)?,
        depths: depths_of(&options)?,
        version: options
            .integer("version")?
            .unwrap_or(DEFAULT_TRANSACTION_VERSION),
        ..SpendControl::default()
    };
    let environment = NodeSpendEnvironment::from_scope(scope);
    let rate = checked_rate(&wallet, &control, &environment)?;
    let is_replaceable = options
        .bool("replaceable")?
        .unwrap_or(wallet.options().signals_rbf);
    let parts = TransactionParts {
        inputs: options.get("inputs"),
        outputs: Some(&recipients.pairs),
        lock_time: options.get("locktime"),
        replaceable: Some(is_replaceable),
        version: i64::from(control.version),
    };
    let mut transaction = parts.construct(wallet.chain())?;
    let sweep = Sweep {
        wallet: &wallet,
        control: &control,
        environment: &environment,
        rate,
        sends_max: options.bool("send_max")?.unwrap_or(false),
    };
    let coins = if options.has("inputs") {
        refuse_a_choice_among(&options)?;
        sweep.named_coins(&transaction)?
    } else {
        sweep.every_coin(&mut transaction, is_replaceable)
    };
    sweep.share_out(&mut transaction, &coins, &recipients.sharing)?;
    if options.bool("lock_unspents")?.unwrap_or(false) {
        lock_inputs(&mut wallet, &transaction)?;
    }
    finish_transaction(scope, &loaded, wallet, &options, transaction)
}

/// The coins named are all spent: nothing is left to choose.
fn refuse_a_choice_among(options: &CallOptions) -> Result<(), RpcError> {
    if options.has("send_max") {
        return Err(invalid_parameter(
            "Cannot combine send_max with specific inputs.",
        ));
    }
    if options.has("minconf") || options.has("maxconf") {
        return Err(invalid_parameter(
            "Cannot combine minconf or maxconf with specific inputs.",
        ));
    }
    Ok(())
}

/// The rate to pay; the one asked is never raised in silence.
fn checked_rate(
    wallet: &Wallet,
    control: &SpendControl,
    environment: &NodeSpendEnvironment<'_>,
) -> Result<FeeRate, RpcError> {
    let minimum = checked_fee_rate(wallet, control, environment).map_err(|error| {
        if control.fee.fee_rate.is_some() {
            invalid_parameter(&error.message())
        } else {
            wallet_error(&error.message())
        }
    })?;
    Ok(minimum.fee_rate)
}

fn lock_inputs(wallet: &mut Wallet, transaction: &Transaction) -> Result<(), RpcError> {
    for outpoint in outpoints_of(transaction) {
        wallet
            .lock_coin(outpoint, LockPersistence::InMemory)
            .map_err(|error| {
                wallet_error(&format!("Error: the wallet could not lock a coin: {error}"))
            })?;
    }
    Ok(())
}

/// The coins to spend: how large each is once signed, their sum, and the heaviest transaction that
/// may spend them.
struct SweptCoins {
    sizes: Vec<InputSize>,
    total_sats: i64,
    max_weight: i64,
}

/// One call's coins and rate.
struct Sweep<'sweep> {
    wallet: &'sweep Wallet,
    control: &'sweep SpendControl,
    environment: &'sweep NodeSpendEnvironment<'sweep>,
    rate: FeeRate,
    /// Whether the coins that cost more than they are worth are left.
    sends_max: bool,
}

impl Sweep<'_> {
    fn max_weight(&self) -> i64 {
        if self.control.version == TRUC_VERSION {
            TRUC_MAX_WEIGHT
        } else {
            MAX_STANDARD_TX_WEIGHT
        }
    }

    /// The coins the transaction names: the wallet's, unspent, and of a version that goes with its
    /// own.
    fn named_coins(&self, transaction: &Transaction) -> Result<SweptCoins, RpcError> {
        let mut coins = SweptCoins {
            sizes: Vec::new(),
            total_sats: 0,
            max_weight: self.max_weight(),
        };
        for outpoint in outpoints_of(transaction) {
            let name = format!(
                "{}:{}",
                outpoint.txid.as_hash().to_display_hex(),
                outpoint.output_index
            );
            if self.wallet.is_spent(&outpoint) {
                return Err(invalid_parameter(&format!(
                    "Input not available. UTXO ({name}) was already spent."
                )));
            }
            let output = self.wallet.own_output_at(&outpoint).ok_or_else(|| {
                invalid_parameter(&format!(
                    "Input not found. UTXO ({name}) is not part of wallet."
                ))
            })?;
            self.refuse_a_mix_of_versions(&outpoint)?;
            coins.total_sats = coins.total_sats.saturating_add(output.value.0);
            coins.sizes.push(InputSize {
                kind: self.wallet.spend_kind_of(&output.script_pubkey),
                weight: None,
            });
        }
        Ok(coins)
    }

    fn refuse_a_mix_of_versions(&self, outpoint: &OutPoint) -> Result<(), RpcError> {
        let Some(parent) = self.wallet.transactions().get(&outpoint.txid) else {
            return Ok(());
        };
        let parent_version = parent.transaction.version;
        let version = self.control.version;
        if self.wallet.depth_of(parent) != 0
            || (parent_version == TRUC_VERSION) == (version == TRUC_VERSION)
        {
            return Ok(());
        }
        Err(invalid_parameter(&format!(
            "Can't spend unconfirmed version {parent_version} pre-selected input with a version {version} tx"
        )))
    }

    /// Every coin the wallet may spend, made an input of `transaction`.
    fn every_coin(&self, transaction: &mut Transaction, is_replaceable: bool) -> SweptCoins {
        const SMALLEST_COIN_SATS: i64 = 0;
        let mut swept = SweptCoins {
            sizes: Vec::new(),
            total_sats: 0,
            max_weight: self.max_weight(),
        };
        let sequence = if is_replaceable {
            REPLACEABLE_SEQUENCE
        } else {
            NON_FINAL_SEQUENCE
        };
        let coins = spendable_coins(
            self.wallet,
            self.control,
            SMALLEST_COIN_SATS,
            self.environment,
        );
        for (coin, _) in coins {
            let kind = self.wallet.spend_kind_of(&coin.output.script_pubkey);
            let amount_sats = coin.output.value.0;
            let costs_more_than_its_worth =
                kind.is_some_and(|kind| self.rate.fee_for(kind.input_vbytes()) > amount_sats);
            if self.sends_max && costs_more_than_its_worth {
                continue;
            }
            if coin.depth == 0 && self.control.version == TRUC_VERSION {
                swept.max_weight = TRUC_CHILD_MAX_WEIGHT;
            }
            transaction.inputs.push(TransactionInput {
                previous_output: coin.outpoint,
                script_sig: Vec::new(),
                sequence,
                witness: Witness::default(),
            });
            swept.total_sats = swept.total_sats.saturating_add(amount_sats);
            swept.sizes.push(InputSize { kind, weight: None });
        }
        swept
    }

    /// Gives the addresses of `sharing` what the fee and the amounts asked leave, in equal parts,
    /// the first one with what does not divide.
    fn share_out(
        &self,
        transaction: &mut Transaction,
        coins: &SweptCoins,
        sharing: &BTreeSet<String>,
    ) -> Result<(), RpcError> {
        let size = signed_size_of(transaction, &coins.sizes).ok_or_else(|| {
            wallet_error(
                "Unable to determine the size of the transaction, the wallet contains unsolvable descriptors",
            )
        })?;
        let left_sats = self.left_after_fee(transaction, coins, size)?;
        let mut asked_sats: i64 = 0;
        for output in &transaction.outputs {
            asked_sats = asked_sats.saturating_add(output.value.0);
        }
        if asked_sats > coins.total_sats {
            return Err(insufficient_funds(
                "Assigned more value to outputs than available funds.",
            ));
        }
        let shared_sats = left_sats.saturating_sub(asked_sats);
        if shared_sats < 0 {
            return Err(insufficient_funds(
                "Insufficient funds for fees after creating specified outputs.",
            ));
        }
        let sharer_count = i64::try_from(sharing.len()).unwrap_or(i64::MAX).max(1);
        let mut indivisible_sats = shared_sats % sharer_count;
        for output in &mut transaction.outputs {
            let address =
                extract_destination(&output.script_pubkey).map_or_default(|destination| {
                    encode_destination(&destination, self.wallet.chain())
                });
            let is_sharing = sharing.contains(&address);
            if is_sharing {
                output.value.0 = (shared_sats / sharer_count).saturating_add(indivisible_sats);
                indivisible_sats = 0;
            }
            if !is_dust(output, self.environment.relay_dust_fee_rate()) {
                continue;
            }
            return Err(if is_sharing {
                insufficient_funds("Dynamically assigned remainder results in dust output.")
            } else {
                invalid_parameter(&format!(
                    "Specified output amount to {address} is below dust threshold."
                ))
            });
        }
        Ok(())
    }

    /// What the coins are worth once the fee is paid, that of parents that pay too little included.
    fn left_after_fee(
        &self,
        transaction: &Transaction,
        coins: &SweptCoins,
        size: SignedSize,
    ) -> Result<i64, RpcError> {
        let fee_sats = self.rate.fee_for(size.vbytes);
        let parents_sats = self
            .environment
            .missing_parent_fee_of_all(&outpoints_of(transaction), self.rate);
        let left_sats = coins
            .total_sats
            .saturating_sub(fee_sats)
            .saturating_sub(parents_sats);
        if fee_sats > self.wallet.options().max_tx_fee_sats {
            return Err(wallet_error(
                "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
            ));
        }
        if left_sats <= 0 {
            return Err(insufficient_funds(if self.sends_max {
                "Total value of UTXO pool too low to pay for transaction, try using lower feerate."
            } else {
                "Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option."
            }));
        }
        if size.weight > coins.max_weight {
            return Err(wallet_error("Transaction too large."));
        }
        Ok(left_sats)
    }
}
