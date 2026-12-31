//! The wallet's options, with the names and defaults. Amounts are in satoshis per
//! kilo-virtual-byte.

use std::collections::BTreeSet;

use crate::notify_commands::NotifyCommand;
use crate::wallet::descriptor::OutputType;
use crate::wallet::settings_file::SettingsFile;
use crate::wallet::storage::log_file::DiskWait;
use bitcoin2050_primitives::constants::COIN_SATS;

/// The keypool size (`DEFAULT_KEYPOOL_SIZE`).
pub const DEFAULT_KEYPOOL_SIZE: u32 = 1000;
/// `-fallbackfee`: 0, disabled.
pub const DEFAULT_FALLBACK_FEE_SATS_PER_KVB: i64 = 0;
/// `-discardfee`.
pub const DEFAULT_DISCARD_FEE_SATS_PER_KVB: i64 = 10_000;
/// `-mintxfee`.
pub const DEFAULT_TRANSACTION_MIN_FEE_SATS_PER_KVB: i64 = 1000;
/// `-consolidatefeerate` (10 sat/vB).
pub const DEFAULT_CONSOLIDATE_FEE_SATS_PER_KVB: i64 = 10_000;
/// `-maxtxfee` (0.1 BTC).
pub const DEFAULT_TRANSACTION_MAX_FEE_SATS: i64 = COIN_SATS / 10;
/// `-txconfirmtarget` (`DEFAULT_TX_CONFIRM_TARGET`).
pub const DEFAULT_TX_CONFIRM_TARGET: u32 = 6;
/// `-walletrbf` (`DEFAULT_WALLET_RBF`).
pub const DEFAULT_WALLET_RBF: bool = true;
/// `-spendzeroconfchange` (`DEFAULT_SPEND_ZEROCONF_CHANGE`).
pub const DEFAULT_SPEND_ZEROCONF_CHANGE: bool = true;
/// `-maxapsfee`: 0.
pub const DEFAULT_MAX_AVOID_PARTIAL_SPEND_FEE_SATS: i64 = 0;

/// Whether a payment is made though the mempool would refuse it for those it follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongChains {
    Refused,
    Allowed,
}

/// A fee rate past which one more digit was perhaps typed: 0.01 BTC for 1,000 vbytes.
const HIGH_FEE_SATS_PER_KVB: i64 = 1_000_000;
/// The same for what a payment may cost more to spend the coins of one address together.
const HIGH_AVOID_PARTIAL_SPEND_FEE_SATS: i64 = 10_000;
/// The same for the fee of a whole payment: 1 BTC.
const HIGH_MAX_TX_FEE_SATS: i64 = 100_000_000;

/// The wallet's options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletOptions {
    /// `-addresstype`: the type of `getnewaddress` (default `bech32`).
    pub address_type: OutputType,
    /// `-changetype`: the type of change, or the choice per transaction.
    pub change_type: Option<OutputType>,
    /// `-keypool`.
    pub keypool_size: u32,
    /// `-fallbackfee`, sat/kvB: used when the estimator has nothing; 0 disables it.
    pub fallback_fee_sats_per_kvb: i64,
    /// `-discardfee`, sat/kvB.
    pub discard_fee_sats_per_kvb: i64,
    /// `-mintxfee`, sat/kvB.
    pub min_tx_fee_sats_per_kvb: i64,
    /// `-consolidatefeerate`, sat/kvB.
    pub consolidate_fee_sats_per_kvb: i64,
    /// `-maxtxfee`, sats.
    pub max_tx_fee_sats: i64,
    /// `-txconfirmtarget`.
    pub confirm_target: u32,
    /// `-walletrbf`.
    pub signals_rbf: bool,
    /// `-spendzeroconfchange`.
    pub spends_zero_conf_change: bool,
    /// `-avoidpartialspends`: whether the coins of one address are always spent together.
    pub avoids_partial_spends: bool,
    /// `-walletrejectlongchains`.
    pub long_chains: LongChains,
    /// `-unsafesqlitesync`: whether what a wallet writes is waited for until the disk has it.
    pub disk_wait: DiskWait,
    /// `-maxapsfee`, sats.
    pub max_avoid_partial_spend_fee_sats: i64,
    /// `-walletnotify`: the command run each time a payment comes or changes.
    pub at_each_change: Option<NotifyCommand>,
    /// `-walletbroadcast`.
    pub sending: PaymentSending,
    /// Where the wallets to load at start are listed: `-settings`.
    pub settings_file: SettingsFile,
    /// Those given that will soon be no options any more.
    pub options_on_their_way_out: BTreeSet<&'static str>,
}

impl Default for WalletOptions {
    fn default() -> WalletOptions {
        WalletOptions {
            address_type: OutputType::Bech32,
            change_type: None,
            keypool_size: DEFAULT_KEYPOOL_SIZE,
            fallback_fee_sats_per_kvb: DEFAULT_FALLBACK_FEE_SATS_PER_KVB,
            discard_fee_sats_per_kvb: DEFAULT_DISCARD_FEE_SATS_PER_KVB,
            min_tx_fee_sats_per_kvb: DEFAULT_TRANSACTION_MIN_FEE_SATS_PER_KVB,
            consolidate_fee_sats_per_kvb: DEFAULT_CONSOLIDATE_FEE_SATS_PER_KVB,
            max_tx_fee_sats: DEFAULT_TRANSACTION_MAX_FEE_SATS,
            confirm_target: DEFAULT_TX_CONFIRM_TARGET,
            signals_rbf: DEFAULT_WALLET_RBF,
            spends_zero_conf_change: DEFAULT_SPEND_ZEROCONF_CHANGE,
            avoids_partial_spends: false,
            long_chains: LongChains::Refused,
            disk_wait: DiskWait::AtEachWrite,
            max_avoid_partial_spend_fee_sats: DEFAULT_MAX_AVOID_PARTIAL_SPEND_FEE_SATS,
            at_each_change: None,
            sending: PaymentSending::ByTheWallet,
            settings_file: SettingsFile::Usual,
            options_on_their_way_out: BTreeSet::new(),
        }
    }
}

/// Who gives the payments of a wallet to the mempool, from which they leave for the peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentSending {
    /// The wallet, as soon as it has made them, then again until a block has them.
    ByTheWallet,
    /// Its owner, when and where they choose: the wallet keeps them.
    ByTheOwner,
}

/// Why an option was refused, with the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionError {
    /// The text.
    pub message: String,
}

impl WalletOptions {
    /// The options of `-name=value` pairs, the defaults for the others; unknown names are left to
    /// the node's parser.
    ///
    /// # Errors
    ///
    /// [`OptionError`] with the message.
    pub fn from_arguments(arguments: &[(String, String)]) -> Result<WalletOptions, OptionError> {
        let mut options = WalletOptions::default();
        for (name, value) in arguments {
            options.apply(name, value)?;
        }
        Ok(options)
    }

    /// What the operator is told where the node is started of the options on their way out.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        for option in &self.options_on_their_way_out {
            warnings.push(format!(
                "-{option} is deprecated and will be fully removed in the next release."
            ));
        }
        warnings
    }

    /// What whoever opens a wallet is told of the fees that are so high that they may be a mistake.
    #[must_use]
    pub fn high_fee_warnings(&self) -> Vec<String> {
        let limits = [
            (
                "-mintxfee",
                self.min_tx_fee_sats_per_kvb,
                HIGH_FEE_SATS_PER_KVB,
                "Every payment costs at least this rate.",
            ),
            (
                "-maxapsfee",
                self.max_avoid_partial_spend_fee_sats,
                HIGH_AVOID_PARTIAL_SPEND_FEE_SATS,
                "A payment may cost this much more for spending all the coins of an address together.",
            ),
            (
                "-fallbackfee",
                self.fallback_fee_sats_per_kvb,
                HIGH_FEE_SATS_PER_KVB,
                "A payment costs this rate when the node has no estimate.",
            ),
            (
                "-discardfee",
                self.discard_fee_sats_per_kvb,
                HIGH_FEE_SATS_PER_KVB,
                "A change that is not worth spending at this rate is left to the miners",
            ),
            (
                "-maxtxfee",
                self.max_tx_fee_sats,
                HIGH_MAX_TX_FEE_SATS,
                "One payment may cost as much as this.",
            ),
        ];
        let too_high = limits.iter().filter(|(_, fee, limit, _)| fee > limit);
        too_high
            .map(|(option, _, _, meaning)| format!("{option} is set very high! {meaning}"))
            .collect()
    }

    fn apply(&mut self, name: &str, value: &str) -> Result<(), OptionError> {
        match name {
            "addresstype" => {
                self.address_type = OutputType::from_name(value).ok_or_else(|| OptionError {
                    message: format!("Unknown address type '{value}'"),
                })?;
            }
            "changetype" => {
                self.change_type =
                    Some(OutputType::from_name(value).ok_or_else(|| OptionError {
                        message: format!("Unknown change type '{value}'"),
                    })?);
            }
            "keypool" => self.keypool_size = parse_number(name, value)?,
            "fallbackfee" => self.fallback_fee_sats_per_kvb = parse_amount(name, value)?,
            "discardfee" => self.discard_fee_sats_per_kvb = parse_amount(name, value)?,
            "mintxfee" => self.min_tx_fee_sats_per_kvb = parse_amount(name, value)?,
            "consolidatefeerate" => self.consolidate_fee_sats_per_kvb = parse_amount(name, value)?,
            "maxtxfee" => self.max_tx_fee_sats = parse_amount(name, value)?,
            // Never look for the dearer way.
            "maxapsfee" if value == "-1" => self.max_avoid_partial_spend_fee_sats = -1,
            "maxapsfee" => self.max_avoid_partial_spend_fee_sats = parse_amount(name, value)?,
            "walletnotify" => self.at_each_change = NotifyCommand::of_option(value),
            "txconfirmtarget" => self.confirm_target = parse_number(name, value)?,
            "walletrbf" => {
                self.signals_rbf = value != "0";
                self.options_on_their_way_out.insert("walletrbf");
            }
            "avoidpartialspends" => self.avoids_partial_spends = value != "0",
            "walletrejectlongchains" => {
                self.long_chains = match value {
                    "0" => LongChains::Allowed,
                    _ => LongChains::Refused,
                };
            }
            "unsafesqlitesync" => {
                self.disk_wait = match value {
                    "0" => DiskWait::AtEachWrite,
                    _ => DiskWait::Never,
                };
            }
            "walletbroadcast" => {
                self.sending = match value {
                    "0" => PaymentSending::ByTheOwner,
                    _ => PaymentSending::ByTheWallet,
                };
            }
            "spendzeroconfchange" => self.spends_zero_conf_change = value != "0",
            _ => {}
        }
        Ok(())
    }
}

fn parse_number(name: &str, value: &str) -> Result<u32, OptionError> {
    value.parse::<u32>().map_err(|_| OptionError {
        message: format!("Invalid amount for -{name}=<amount>: '{value}'"),
    })
}

/// An amount in BTC with up to eight decimals, in satoshis.
fn parse_amount(name: &str, value: &str) -> Result<i64, OptionError> {
    crate::rpc::amount::parse_fixed_point(value, 8)
        .filter(|sats| *sats >= 0)
        .ok_or_else(|| OptionError {
            message: format!("Invalid amount for -{name}=<amount>: '{value}'"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// A zero too few after the point, and each payment costs ten times as much: the operator hears of it.
    #[test]
    fn breaking_a_fee_that_may_be_a_mistake_is_told() {
        let options = WalletOptions::from_arguments(&pairs(&[
            ("fallbackfee", "0.01000001"),
            ("mintxfee", "0.01"),
            ("maxtxfee", "1.5"),
        ]))
        .unwrap();
        assert_eq!(
            options.high_fee_warnings(),
            [
                "-fallbackfee is set very high! A payment costs this rate when the node has no estimate.",
                "-maxtxfee is set very high! One payment may cost as much as this.",
            ]
        );
    }

    #[test]
    fn neutral_the_usual_fees_are_told_nothing_of() {
        let warnings = WalletOptions::default().high_fee_warnings();
        assert_eq!(warnings, Vec::<String>::new());
        assert_eq!(WalletOptions::default().warnings(), warnings);
    }

    /// Told once, before the fees, whatever its value and however many times it is given.
    #[test]
    fn derived_an_option_on_its_way_out_is_told_of_once() {
        let given = [("walletrbf", "0"), ("walletrbf", "1")];
        let options = WalletOptions::from_arguments(&pairs(&given)).unwrap();
        assert!(options.signals_rbf);
        assert_eq!(
            options.warnings(),
            ["-walletrbf is deprecated and will be fully removed in the next release."]
        );
    }

    #[test]
    fn passing_options_are_read() {
        let options = WalletOptions::from_arguments(&pairs(&[
            ("fallbackfee", "0.0002"),
            ("addresstype", "bech32m"),
        ]))
        .unwrap();
        assert_eq!(options.fallback_fee_sats_per_kvb, 20_000);
        assert_eq!(options.address_type, OutputType::Bech32m);
    }

    #[test]
    fn breaking_an_unknown_address_type_gets_the_message() {
        let error = WalletOptions::from_arguments(&pairs(&[("addresstype", "p2pk")])).unwrap_err();
        assert_eq!(error.message, "Unknown address type 'p2pk'");
    }

    #[test]
    fn neutral_unknown_names_are_left_alone() {
        let options = WalletOptions::from_arguments(&pairs(&[("dbcache", "450")])).unwrap();
        assert_eq!(options, WalletOptions::default());
    }

    #[test]
    fn inverse_a_boolean_option_turned_off_reads_false() {
        let options = WalletOptions::from_arguments(&pairs(&[("walletrbf", "0")])).unwrap();
        assert!(!options.signals_rbf);
    }

    #[test]
    fn derived_the_defaults_are_as_expected() {
        let options = WalletOptions::default();
        assert_eq!(options.fallback_fee_sats_per_kvb, 0);
        assert_eq!(options.keypool_size, 1000);
        assert_eq!(options.max_tx_fee_sats, 10_000_000);
        assert_eq!(options.confirm_target, 6);
    }
}
