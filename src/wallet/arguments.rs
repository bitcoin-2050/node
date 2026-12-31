//! The wallet's command-line options, taken out of the node's line before the rest is parsed.

use std::path::PathBuf;

use super::options::{OptionError, WalletOptions};
use super::settings_file::SettingsFile;

/// The options that take a value and go to [`WalletOptions`].
const VALUE_OPTIONS: [&str; 17] = [
    "avoidpartialspends",
    "walletrejectlongchains",
    "unsafesqlitesync",
    "addresstype",
    "changetype",
    "keypool",
    "fallbackfee",
    "discardfee",
    "mintxfee",
    "maxtxfee",
    "txconfirmtarget",
    "walletrbf",
    "spendzeroconfchange",
    "consolidatefeerate",
    "maxapsfee",
    "walletnotify",
    "walletbroadcast",
];

/// What the wallet options ask.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalletArguments {
    /// Each `--wallet`.
    pub wallets: Vec<String>,
    /// `--nowallet`: none is opened at the start, whatever `load_on_startup` asked for before.
    pub opens_none: bool,
    /// `--walletdir`.
    pub wallet_directory: Option<PathBuf>,
    /// `--disablewallet`.
    pub is_disabled: bool,
    /// `-settings`, as the settings of the node have it.
    pub settings_file: SettingsFile,
    /// The other options, as `(name, value)`.
    pub option_pairs: Vec<(String, String)>,
}

impl WalletArguments {
    /// The wallet options they give.
    ///
    /// # Errors
    ///
    /// [`OptionError`] with the message.
    pub fn options(&self) -> Result<WalletOptions, OptionError> {
        let options = WalletOptions::from_arguments(&self.option_pairs)?;
        Ok(WalletOptions {
            settings_file: self.settings_file.clone(),
            ..options
        })
    }
}

/// Splits the wallet options from `words`; the rest is returned in order.
///
/// # Errors
///
/// The option given last without its value.
pub fn split_wallet_arguments(words: &[String]) -> Result<(WalletArguments, Vec<String>), String> {
    let mut arguments = WalletArguments::default();
    let mut rest = Vec::with_capacity(words.len());
    let mut remaining = words.iter();
    while let Some(word) = remaining.next() {
        if word == "--disablewallet" {
            arguments.is_disabled = true;
            continue;
        }
        if word == "--nowallet" {
            arguments.opens_none = true;
            continue;
        }
        let Some(name) = word.strip_prefix("--") else {
            rest.push(word.clone());
            continue;
        };
        let is_wallet_option =
            name == "wallet" || name == "walletdir" || VALUE_OPTIONS.contains(&name);
        if !is_wallet_option {
            rest.push(word.clone());
            continue;
        }
        let value = remaining
            .next()
            .ok_or_else(|| format!("{word} needs a value"))?;
        match name {
            "wallet" => arguments.wallets.push(value.clone()),
            "walletdir" => arguments.wallet_directory = Some(PathBuf::from(value)),
            _ => arguments
                .option_pairs
                .push((name.to_owned(), value.clone())),
        }
    }
    Ok((arguments, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn passing_wallet_options_are_taken_out_of_the_line() {
        let (arguments, rest) = split_wallet_arguments(&words(
            "--chain regtest --wallet a --wallet b --fallbackfee 0.0002 --rpcport 1",
        ))
        .unwrap();
        assert_eq!(arguments.wallets, vec!["a".to_owned(), "b".to_owned()]);
        assert_eq!(
            arguments.option_pairs,
            vec![("fallbackfee".to_owned(), "0.0002".to_owned())]
        );
        assert_eq!(rest, words("--chain regtest --rpcport 1"));
    }

    #[test]
    fn breaking_an_option_without_value_is_refused() {
        assert_eq!(
            split_wallet_arguments(&words("--walletdir")),
            Err("--walletdir needs a value".to_owned())
        );
    }

    #[test]
    fn neutral_a_line_without_wallet_options_is_unchanged() {
        let line = words("--chain regtest --peer 127.0.0.1:1 --state-file x");
        let (arguments, rest) = split_wallet_arguments(&line).unwrap();
        assert_eq!(arguments, WalletArguments::default());
        assert_eq!(rest, line);
    }

    #[test]
    fn inverse_disablewallet_turns_the_wallet_off() {
        let (arguments, _) = split_wallet_arguments(&words("--disablewallet")).unwrap();
        assert!(arguments.is_disabled);
    }

    #[test]
    fn inverse_nowallet_opens_none() {
        let (arguments, rest) = split_wallet_arguments(&words("--nowallet --chain main")).unwrap();
        assert!(arguments.opens_none);
        assert_eq!(rest, words("--chain main"));
    }

    #[test]
    fn derived_the_options_read_back_with_the_defaults_elsewhere() {
        let (arguments, _) = split_wallet_arguments(&words("--keypool 5")).unwrap();
        let options = arguments.options().unwrap();
        assert_eq!(options.keypool_size, 5);
        assert_eq!(options.confirm_target, 6);
    }
}
