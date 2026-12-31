//! The options about the payments that wait and the blocks made of them, taken out of the command line
//! before those of the synchronisation. They say what the node relays and what it mines, never what a
//! block may hold.

use std::fmt;
use std::time::Duration;

use bitcoin2050_block_template::AssemblerOptions;
use bitcoin2050_block_template::units::WeightUnits;
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;

use super::fee_rate::FeeRate;
use super::options::{
    BareMultisig, DEFAULT_CLUSTER_COUNT_LIMIT, DEFAULT_MAX_DATA_CARRIER_BYTES, MempoolOptions,
    Standardness,
};
use super::persistence::MempoolFileForm;
use crate::chain::ChainName;
use crate::mining::MINIMUM_BLOCK_RESERVED_WEIGHT;
use crate::mining::young_payments::YoungPayments;
use crate::private_broadcast::PrivateBroadcast;
use crate::rpc::amount::parse_fixed_point;
use crate::self_check::CheckPace;
use crate::tx_relay::announcement::TransactionSendRate;
use crate::tx_relay::{RelaySettings, TransactionRelayMode};

const MIN_RELAY_FEE_OPTION: &str = "--minrelaytxfee";
/// The options that take a value.
const OPTIONS: [&str; 28] = [
    "--blocksonly",
    "--privatebroadcast",
    "--limitancestorcount",
    "--limitdescendantcount",
    "--blockversion",
    "--acceptnonstdtxn",
    "--dustrelayfee",
    "--incrementalrelayfee",
    "--limitclustercount",
    "--limitclustersize",
    "--blockmaxweight",
    "--printpriority",
    "--maxmempool",
    "--mempoolexpiry",
    "--txsendrate",
    "--blockreconstructionextratxn",
    MIN_RELAY_FEE_OPTION,
    "--datacarrier",
    "--datacarriersize",
    "--permitbaremultisig",
    "--bytespersigop",
    "--maxsigcachesize",
    "--checkmempool",
    "--persistmempool",
    "--persistmempoolv1",
    "--blockmintxfee",
    BLOCK_MIN_PAYMENT_AGE_OPTION,
    "--blockreservedweight",
];
/// An option of this node alone.
const BLOCK_MIN_PAYMENT_AGE_OPTION: &str = "--blockminpaymentage";
/// The longest age that a payment may be asked to have before it is mined: past it, a block would leave out fees that every
/// peer has known for long.
const LONGEST_MIN_PAYMENT_AGE_MS: u64 = 60_000;
/// Bytes in a megabyte, by which `-maxmempool` counts.
const BYTES_PER_MEGABYTE: u64 = 1_000_000;
/// Bytes in a mebibyte, by which `-maxsigcachesize` counts.
const BYTES_PER_MEBIBYTE: usize = 1 << 20;
/// `-maxsigcachesize` counts two caches of the same size: that of the scripts that passed, and that of the signatures. This node has the
/// first alone.
const CACHES_OF_THE_SIZE_GIVEN: usize = 2;
/// The largest cache: as many payments as other nodes can count, 2^32, of 32 bytes each.
const LARGEST_SCRIPT_CACHE_BYTES: usize = 1 << 37;
/// How many of the largest clusters a mempool holds at least.
const LARGEST_CLUSTERS_HELD: u64 = 40;
/// The most transactions that a cluster may be let to hold: past it, putting them in order takes too long.
const MOST_TRANSACTIONS_OF_A_CLUSTER: usize = DEFAULT_CLUSTER_COUNT_LIMIT;
/// Virtual bytes in the unit of `-limitclustersize`.
const VBYTES_PER_KILO_VBYTE: u64 = 1_000;
const SECONDS_PER_HOUR: u64 = 60 * 60;
/// Digits after the point of an amount in bitcoins.
const AMOUNT_DECIMALS: i64 = 8;

/// Whether the payments that wait are kept in a file while the node is stopped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MempoolFile {
    /// Written at the stop, read at the start.
    #[default]
    Kept,
    /// `-persistmempool=0`.
    Unused,
}

/// What these options ask.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MempoolArguments {
    pub options: MempoolOptions,
    /// Whether the line says how often the mempool is checked: `-checkmempool`.
    pub is_check_pace_given: bool,
    pub file: MempoolFile,
    /// Whether the peers may give no payment: `-blocksonly`.
    pub is_for_blocks_alone: bool,
    /// Whether the payments of `sendrawtransaction` are sent without saying where they come from: `-privatebroadcast`.
    pub is_sending_privately: bool,
    pub transaction_send_rate: TransactionSendRate,
    /// The payments refused or replaced that are kept for the compact blocks; `None` for the default.
    pub most_extra_transactions: Option<usize>,
    /// The lowest rate of a payment put in a block, in satoshis per 1,000 vbytes; `None` for the
    /// default.
    pub block_min_fee_rate: Option<u64>,
    /// The weight kept for the header and the coinbase; `None` for the default.
    pub block_reserved_weight: Option<WeightUnits>,
    /// The most a block made here weighs; `None` for the most a block may.
    pub block_max_weight: Option<WeightUnits>,
    /// What the blocks made here do with the payments that have just come.
    pub young_payments: YoungPayments,
    /// Whether the fee rate of each payment put in a block is logged.
    pub fee_rate_log: FeeRateLog,
    /// The version of the blocks made here, on regtest only; `None` for the one that says what the node is
    /// ready for.
    pub block_version: Option<i32>,
}

/// Whether the fee rate of each payment put in a block is logged: `-printpriority`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FeeRateLog {
    #[default]
    Silent,
    Written,
}

impl MempoolArguments {
    /// The same, the mempool checked as is usual on `chain` when the line does not say how often.
    #[must_use]
    pub fn checked_as_usual_on(mut self, chain: ChainName) -> MempoolArguments {
        if !self.is_check_pace_given {
            self.options.check_pace = CheckPace::usual_on(chain);
        }
        self
    }

    /// Whose payments the node takes.
    #[must_use]
    pub const fn relay_mode(&self) -> TransactionRelayMode {
        if self.is_for_blocks_alone {
            TransactionRelayMode::OursAlone
        } else {
            TransactionRelayMode::Enabled
        }
    }

    /// How the node relays the payments.
    #[must_use]
    pub fn relay_settings(&self) -> RelaySettings {
        let usual = RelaySettings::default();
        RelaySettings {
            mode: self.relay_mode(),
            transaction_send_rate: self.transaction_send_rate,
            most_extra_transactions: self
                .most_extra_transactions
                .unwrap_or(usual.most_extra_transactions),
        }
    }

    /// Where the payments sent without saying where they come from are kept, when the operator wants them so.
    #[must_use]
    pub fn private_broadcast(&self) -> Option<PrivateBroadcast> {
        self.is_sending_privately.then(PrivateBroadcast::default)
    }

    /// The limits of the blocks made of the mempool.
    #[must_use]
    pub fn block_limits(&self) -> AssemblerOptions {
        let default = AssemblerOptions::DEFAULT;
        AssemblerOptions {
            min_fee_rate_sats_per_kilo_vbyte: self
                .block_min_fee_rate
                .unwrap_or(default.min_fee_rate_sats_per_kilo_vbyte),
            reserved_weight: self
                .block_reserved_weight
                .unwrap_or(default.reserved_weight),
            max_weight: self.block_max_weight.unwrap_or(default.max_weight),
            ..default
        }
    }
}

/// Why one of these options is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolArgumentError {
    MissingValue {
        option: String,
    },
    InvalidAmount {
        option: String,
        value: String,
    },
    InvalidValue {
        option: String,
        value: String,
    },
    /// Less weight kept than a header and a coinbase take.
    ReservedTooLittle {
        weight: u64,
    },
    /// More weight kept than a block has.
    ReservedTooMuch {
        weight: u64,
    },
    /// Blocks heavier than a block may be.
    BlockTooHeavy {
        weight: u64,
    },
    /// More weight kept than the blocks made here have.
    ReservedPastTheBlock {
        reserved: u64,
        block: u64,
    },
    /// Payments kept out of the blocks made here for too long.
    PaymentAgeTooLong {
        age_ms: u64,
    },
    /// Clusters too large to be put in order in time.
    ClusterTooLarge,
    /// A mempool too small for its largest clusters.
    TooSmall {
        least_megabytes: u64,
    },
}

impl fmt::Display for MempoolArgumentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MempoolArgumentError::MissingValue { option } => {
                write!(formatter, "{option} needs a value")
            }
            MempoolArgumentError::InvalidAmount { option, value } => {
                let name = option.trim_start_matches('-');
                write!(formatter, "Invalid amount for -{name}=<amount>: '{value}'")
            }
            MempoolArgumentError::InvalidValue { option, value } => {
                write!(formatter, "{option}: invalid value {value:?}")
            }
            MempoolArgumentError::ReservedTooLittle { weight } => write!(
                formatter,
                "-blockreservedweight ({weight}) is lower than minimum safety value of ({MINIMUM_BLOCK_RESERVED_WEIGHT})"
            ),
            MempoolArgumentError::ReservedTooMuch { weight } => write!(
                formatter,
                "-blockreservedweight ({weight}) exceeds consensus maximum block weight ({MAX_BLOCK_WEIGHT_UNITS})"
            ),
            MempoolArgumentError::BlockTooHeavy { weight } => write!(
                formatter,
                "-blockmaxweight ({weight}) exceeds consensus maximum block weight ({MAX_BLOCK_WEIGHT_UNITS})"
            ),
            MempoolArgumentError::ReservedPastTheBlock { reserved, block } => write!(
                formatter,
                "-blockreservedweight ({reserved}) exceeds -blockmaxweight ({block})"
            ),
            MempoolArgumentError::PaymentAgeTooLong { age_ms } => write!(
                formatter,
                "-blockminpaymentage ({age_ms}) exceeds {LONGEST_MIN_PAYMENT_AGE_MS} milliseconds"
            ),
            MempoolArgumentError::ClusterTooLarge => write!(
                formatter,
                "limitclustercount must be less than or equal to {MOST_TRANSACTIONS_OF_A_CLUSTER}"
            ),
            MempoolArgumentError::TooSmall { least_megabytes } => {
                write!(
                    formatter,
                    "-maxmempool must be at least {least_megabytes} MB"
                )
            }
        }
    }
}

impl std::error::Error for MempoolArgumentError {}

/// Whether, and how much of, the data outputs are relayed: `-datacarrier` and `-datacarriersize`, in
/// any order.
#[derive(Debug, Clone, Copy)]
struct DataCarrying {
    is_allowed: bool,
    most_bytes: u64,
}

/// Takes these options out of `arguments`; returns what they ask and the rest, in order.
///
/// # Errors
///
/// [`MempoolArgumentError`].
pub fn split_mempool_arguments(
    arguments: &[String],
) -> Result<(MempoolArguments, Vec<String>), MempoolArgumentError> {
    let mut asked = MempoolArguments::default();
    let mut data = DataCarrying {
        is_allowed: true,
        most_bytes: DEFAULT_MAX_DATA_CARRIER_BYTES,
    };
    let mut rest = Vec::with_capacity(arguments.len());
    let mut is_relay_fee_given = false;
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if !OPTIONS.contains(&word.as_str()) {
            rest.push(word.clone());
            continue;
        }
        let value = words
            .next()
            .ok_or_else(|| MempoolArgumentError::MissingValue {
                option: word.clone(),
            })?;
        is_relay_fee_given |= word == MIN_RELAY_FEE_OPTION;
        take(&mut asked, &mut data, word, value)?;
    }
    let options = &mut asked.options;
    options.max_data_carrier_bytes = data.is_allowed.then_some(data.most_bytes);
    if !is_relay_fee_given && options.incremental_relay_fee_rate > options.min_relay_fee_rate {
        // Given alone, what a replacement adds is also the least a payment pays.
        options.min_relay_fee_rate = options.incremental_relay_fee_rate;
    }
    check_clusters(options)?;
    check_size(options)?;
    check_block_weights(&asked)?;
    Ok((asked, rest))
}

fn take(
    asked: &mut MempoolArguments,
    data: &mut DataCarrying,
    option: &str,
    value: &str,
) -> Result<(), MempoolArgumentError> {
    let options = &mut asked.options;
    match option {
        "--maxmempool" => {
            let megabytes = number(option, value)?;
            options.max_size_bytes = megabytes.saturating_mul(BYTES_PER_MEGABYTE);
        }
        "--mempoolexpiry" => {
            let seconds = number(option, value)?.saturating_mul(SECONDS_PER_HOUR);
            options.expiry = Duration::from_secs(seconds);
        }
        "--acceptnonstdtxn" => {
            options.standardness = switched(
                option,
                value,
                Standardness::NotRequired,
                Standardness::Required,
            )?;
        }
        "--dustrelayfee" => {
            options.dust_relay_fee_rate = FeeRate::per_kilo_vbyte(amount(option, value)?);
        }
        "--incrementalrelayfee" => {
            options.incremental_relay_fee_rate = FeeRate::per_kilo_vbyte(amount(option, value)?);
        }
        "--limitclustercount" => options.cluster_count_limit = count(option, value)?,
        "--limitancestorcount" => options.wallet_package_limits.0 = count(option, value)?,
        "--limitdescendantcount" => options.wallet_package_limits.1 = count(option, value)?,
        "--limitclustersize" => {
            let kilo_vbytes = number(option, value)?;
            options.cluster_size_limit_vbytes = kilo_vbytes.saturating_mul(VBYTES_PER_KILO_VBYTE);
        }
        MIN_RELAY_FEE_OPTION => {
            options.min_relay_fee_rate = FeeRate::per_kilo_vbyte(amount(option, value)?);
        }
        "--datacarrier" => data.is_allowed = switch(option, value)?,
        "--datacarriersize" => data.most_bytes = number(option, value)?,
        "--permitbaremultisig" => {
            options.bare_multisig = switched(
                option,
                value,
                BareMultisig::Permitted,
                BareMultisig::Refused,
            )?;
        }
        "--bytespersigop" => options.bytes_per_sigop = number(option, value)?,
        "--maxsigcachesize" => options.script_cache_bytes = script_cache_bytes(option, value)?,
        "--checkmempool" => {
            let changes = value.parse().map_err(|_number| not_read(option, value))?;
            options.check_pace = CheckPace::once_in(changes);
            asked.is_check_pace_given = true;
        }
        _ => take_for_the_relay(asked, option, value)?,
    }
    Ok(())
}

/// What the options of the payments given to the peers, and of those kept for the next run, ask.
fn take_for_the_relay(
    asked: &mut MempoolArguments,
    option: &str,
    value: &str,
) -> Result<(), MempoolArgumentError> {
    match option {
        "--blocksonly" => asked.is_for_blocks_alone = switch(option, value)?,
        "--privatebroadcast" => asked.is_sending_privately = switch(option, value)?,
        "--txsendrate" => {
            let per_second = value.parse().map_err(|_number| not_read(option, value))?;
            asked.transaction_send_rate = TransactionSendRate::per_second(per_second);
        }
        "--blockreconstructionextratxn" => {
            asked.most_extra_transactions = Some(count(option, value)?);
        }
        "--persistmempool" => {
            asked.file = switched(option, value, MempoolFile::Kept, MempoolFile::Unused)?;
        }
        "--persistmempoolv1" => {
            asked.options.file_form = switched(
                option,
                value,
                MempoolFileForm::Plain,
                MempoolFileForm::Masked,
            )?;
        }
        _ => take_for_blocks(asked, option, value)?,
    }
    Ok(())
}

/// What the options of the blocks made here ask.
fn take_for_blocks(
    asked: &mut MempoolArguments,
    option: &str,
    value: &str,
) -> Result<(), MempoolArgumentError> {
    match option {
        "--blockmaxweight" => {
            asked.block_max_weight = Some(WeightUnits::new(number(option, value)?));
        }
        "--blockversion" => {
            let version = value.parse().map_err(|_number| not_read(option, value))?;
            asked.block_version = Some(version);
        }
        "--printpriority" => {
            asked.fee_rate_log = switched(option, value, FeeRateLog::Written, FeeRateLog::Silent)?;
        }
        "--blockmintxfee" => {
            let rate = amount(option, value)?;
            asked.block_min_fee_rate = Some(rate.unsigned_abs());
        }
        BLOCK_MIN_PAYMENT_AGE_OPTION => asked.young_payments = young_payments(option, value)?,
        // `--blockreservedweight`, the last of those this module takes.
        _ => asked.block_reserved_weight = Some(reserved_weight(option, value)?),
    }
    Ok(())
}

/// What is done with the payments younger than the milliseconds that `value` says: 0 takes them all.
fn young_payments(option: &str, value: &str) -> Result<YoungPayments, MempoolArgumentError> {
    let age_ms = number(option, value)?;
    if age_ms > LONGEST_MIN_PAYMENT_AGE_MS {
        return Err(MempoolArgumentError::PaymentAgeTooLong { age_ms });
    }
    if age_ms == 0 {
        return Ok(YoungPayments::Taken);
    }
    Ok(YoungPayments::LeftWhenYoungerThan(Duration::from_millis(
        age_ms,
    )))
}

fn reserved_weight(option: &str, value: &str) -> Result<WeightUnits, MempoolArgumentError> {
    let weight = number(option, value)?;
    if weight < MINIMUM_BLOCK_RESERVED_WEIGHT {
        return Err(MempoolArgumentError::ReservedTooLittle { weight });
    }
    if weight > MAX_BLOCK_WEIGHT_UNITS {
        return Err(MempoolArgumentError::ReservedTooMuch { weight });
    }
    Ok(WeightUnits::new(weight))
}

fn check_clusters(options: &MempoolOptions) -> Result<(), MempoolArgumentError> {
    if options.cluster_count_limit > MOST_TRANSACTIONS_OF_A_CLUSTER {
        return Err(MempoolArgumentError::ClusterTooLarge);
    }
    Ok(())
}

fn check_block_weights(asked: &MempoolArguments) -> Result<(), MempoolArgumentError> {
    let limits = asked.block_limits();
    let block = limits.max_weight.value();
    let reserved = limits.reserved_weight.value();
    if block > MAX_BLOCK_WEIGHT_UNITS {
        return Err(MempoolArgumentError::BlockTooHeavy { weight: block });
    }
    if reserved > block {
        return Err(MempoolArgumentError::ReservedPastTheBlock { reserved, block });
    }
    Ok(())
}

/// A mempool holds forty of the largest clusters at least: smaller, it could not tell which payments
/// to let go. 0 keeps none.
fn check_size(options: &MempoolOptions) -> Result<(), MempoolArgumentError> {
    let least_bytes = options
        .cluster_size_limit_vbytes
        .saturating_mul(LARGEST_CLUSTERS_HELD);
    if options.max_size_bytes == 0 || options.max_size_bytes >= least_bytes {
        return Ok(());
    }
    Err(MempoolArgumentError::TooSmall {
        least_megabytes: least_bytes.div_ceil(BYTES_PER_MEGABYTE),
    })
}

fn count(option: &str, value: &str) -> Result<usize, MempoolArgumentError> {
    let count = number(option, value)?;
    Ok(usize::try_from(count).unwrap_or(usize::MAX))
}

fn number(option: &str, value: &str) -> Result<u64, MempoolArgumentError> {
    value
        .parse()
        .map_err(|_not_a_number| not_read(option, value))
}

/// The size of the cache of the scripts that passed, of a number of mebibytes for both caches; below 0, there is none.
fn script_cache_bytes(option: &str, value: &str) -> Result<usize, MempoolArgumentError> {
    let mebibytes: i64 = value
        .parse()
        .map_err(|_not_a_number| not_read(option, value))?;
    let mebibytes = usize::try_from(mebibytes.max(0)).unwrap_or(usize::MAX);
    let bytes = mebibytes.saturating_mul(BYTES_PER_MEBIBYTE) / CACHES_OF_THE_SIZE_GIVEN;
    Ok(bytes.min(LARGEST_SCRIPT_CACHE_BYTES))
}

fn not_read(option: &str, value: &str) -> MempoolArgumentError {
    MempoolArgumentError::InvalidValue {
        option: option.to_owned(),
        value: value.to_owned(),
    }
}

/// What a switch asks for: `if_on` at 1, `if_off` at 0.
fn switched<T>(option: &str, value: &str, if_on: T, if_off: T) -> Result<T, MempoolArgumentError> {
    Ok(if switch(option, value)? {
        if_on
    } else {
        if_off
    })
}

fn switch(option: &str, value: &str) -> Result<bool, MempoolArgumentError> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(not_read(option, value)),
    }
}

/// An amount in bitcoins, in satoshis.
fn amount(option: &str, value: &str) -> Result<i64, MempoolArgumentError> {
    parse_fixed_point(value, AMOUNT_DECIMALS)
        .filter(|sats| *sats >= 0)
        .ok_or_else(|| MempoolArgumentError::InvalidAmount {
            option: option.to_owned(),
            value: value.to_owned(),
        })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        LARGEST_SCRIPT_CACHE_BYTES, MempoolArgumentError, MempoolArguments, MempoolFile,
        split_mempool_arguments,
    };
    use crate::chain::ChainName;
    use crate::mempool::fee_rate::FeeRate;
    use crate::mempool::options::{BareMultisig, MempoolOptions};
    use crate::mining::young_payments::YoungPayments;
    use crate::self_check::CheckPace;
    use crate::tx_relay::{RelaySettings, TransactionRelayMode};

    fn asked(line: &str) -> Result<MempoolArguments, MempoolArgumentError> {
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        split_mempool_arguments(&words).map(|(asked, _)| asked)
    }

    #[test]
    fn passing_each_option_says_what_it_is_read_for() {
        let asked = asked(
            "--maxmempool 5 --mempoolexpiry 2 --minrelaytxfee 0.00001 --datacarriersize 83 --permitbaremultisig 0 --bytespersigop 5 --persistmempool 0 --blockmintxfee 0.00002",
        )
        .unwrap();

        assert_eq!(asked.options.max_size_bytes, 5_000_000);
        assert_eq!(asked.options.expiry, Duration::from_hours(2));
        let relayed = FeeRate::per_kilo_vbyte(1_000);
        assert_eq!(asked.options.min_relay_fee_rate, relayed);
        assert_eq!(asked.options.max_data_carrier_bytes, Some(83));
        assert_eq!(asked.options.bare_multisig, BareMultisig::Refused);
        assert_eq!(asked.options.bytes_per_sigop, 5);
        assert_eq!(asked.file, MempoolFile::Unused);
        assert_eq!(asked.block_min_fee_rate, Some(2_000));
    }

    #[test]
    fn passing_what_is_relayed_and_how_fast_goes_to_the_relay() {
        let relay = |line: &str| asked(line).unwrap().relay_settings();

        let chosen = relay("--txsendrate 30 --blockreconstructionextratxn 7 --blocksonly 1");

        assert_eq!(chosen.transaction_send_rate.value(), 30);
        assert_eq!(chosen.most_extra_transactions, 7);
        assert_eq!(chosen.mode, TransactionRelayMode::OursAlone);
        assert_eq!(relay(""), RelaySettings::default());
        assert_eq!(relay("").transaction_send_rate.value(), 14);
        assert_eq!(relay("").most_extra_transactions, 100);
    }

    #[test]
    fn breaking_a_value_that_does_not_read_is_told() {
        let refusal = |line: &str| asked(line).unwrap_err().to_string();

        assert_eq!(
            refusal("--minrelaytxfee moon"),
            "Invalid amount for -minrelaytxfee=<amount>: 'moon'"
        );
        assert_eq!(
            refusal("--maxmempool 4"),
            "-maxmempool must be at least 5 MB"
        );
        assert_eq!(
            refusal("--datacarrier yes"),
            "--datacarrier: invalid value \"yes\""
        );
        assert_eq!(refusal("--maxmempool"), "--maxmempool needs a value");
    }

    #[test]
    fn breaking_a_weight_that_no_coinbase_can_have_is_told() {
        let refusal = |line: &str| asked(line).unwrap_err().to_string();

        assert_eq!(
            refusal("--blockreservedweight 1999"),
            "-blockreservedweight (1999) is lower than minimum safety value of (2000)"
        );
        assert_eq!(
            refusal("--blockreservedweight 4000001"),
            "-blockreservedweight (4000001) exceeds consensus maximum block weight (4000000)"
        );
        let kept = asked("--blockreservedweight 2000").unwrap().block_limits();
        assert_eq!(kept.reserved_weight.value(), 2_000);
    }

    #[test]
    fn passing_the_age_of_a_payment_that_is_mined_is_read_in_milliseconds() {
        let young_payments = |line: &str| asked(line).unwrap().young_payments;
        let half_a_second = YoungPayments::LeftWhenYoungerThan(Duration::from_millis(500));
        let a_minute = YoungPayments::LeftWhenYoungerThan(Duration::from_mins(1));

        assert_eq!(young_payments("--blockminpaymentage 500"), half_a_second);
        assert_eq!(young_payments("--blockminpaymentage 60000"), a_minute);
        assert_eq!(
            young_payments("--blockminpaymentage 0"),
            YoungPayments::Taken
        );
    }

    #[test]
    fn breaking_an_age_that_would_leave_out_what_every_peer_knows_is_told() {
        let refusal = |line: &str| asked(line).unwrap_err().to_string();

        assert_eq!(
            refusal("--blockminpaymentage 60001"),
            "-blockminpaymentage (60001) exceeds 60000 milliseconds"
        );
        assert_eq!(
            refusal("--blockminpaymentage 0.5"),
            "--blockminpaymentage: invalid value \"0.5\""
        );
    }

    #[test]
    fn neutral_without_these_options_nothing_changes() {
        let words: Vec<String> = ["--chain", "regtest", "--rest"].map(str::to_owned).to_vec();

        let (asked, rest) = split_mempool_arguments(&words).unwrap();

        assert_eq!(asked, MempoolArguments::default());
        assert_eq!(asked.options, MempoolOptions::default());
        assert_eq!(asked.young_payments, YoungPayments::Taken);
        assert_eq!(rest, words);
    }

    /// No data at all, whatever the size said beside it, before or after.
    #[test]
    fn inverse_no_data_output_is_relayed_when_they_are_turned_off() {
        for line in [
            "--datacarrier 0",
            "--datacarrier 0 --datacarriersize 100",
            "--datacarriersize 100 --datacarrier 0",
        ] {
            let asked = asked(line).unwrap();
            assert_eq!(asked.options.max_data_carrier_bytes, None, "{line}");
        }
    }

    /// What the operator says goes before what is usual on the chain.
    #[test]
    fn inverse_the_chain_says_how_often_the_mempool_is_checked_when_nobody_does() {
        let pace_of = |line: &str, chain| {
            let asked = asked(line).unwrap().checked_as_usual_on(chain);
            asked.options.check_pace
        };
        let nothing = "--maxmempool 5";
        assert_eq!(
            pace_of(nothing, ChainName::Regtest),
            CheckPace::AT_EACH_CHANGE
        );
        assert_eq!(pace_of(nothing, ChainName::Mainnet), CheckPace::NEVER);
        let never = "--checkmempool 0";
        assert_eq!(pace_of(never, ChainName::Regtest), CheckPace::NEVER);
        let seldom = "--checkmempool 1000";
        assert_eq!(
            pace_of(seldom, ChainName::Mainnet),
            CheckPace::once_in(1_000)
        );
    }

    #[test]
    fn derived_an_empty_mempool_may_be_asked_for() {
        assert_eq!(asked("--maxmempool 0").unwrap().options.max_size_bytes, 0);
    }

    /// Half of the size given goes to each of the two caches that other nodes have: 32 is the default.
    #[test]
    fn derived_the_size_of_the_two_caches_is_that_of_the_one_the_node_has() {
        let bytes_of = |mebibytes: &str| {
            let line = format!("--maxsigcachesize {mebibytes}");
            asked(&line).unwrap().options.script_cache_bytes
        };
        let default = MempoolOptions::default().script_cache_bytes;
        assert_eq!(bytes_of("32"), default);
        assert_eq!(bytes_of("1"), 512 * 1_024);
        for nothing in ["0", "-5"] {
            assert_eq!(bytes_of(nothing), 0);
        }
        assert_eq!(bytes_of(&i64::MAX.to_string()), LARGEST_SCRIPT_CACHE_BYTES);
    }
}
