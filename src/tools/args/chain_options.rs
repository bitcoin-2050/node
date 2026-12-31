//! The chain options the programs' chain parameters read, checked.

use super::ArgsManager;
use super::numbers::to_integral;
use crate::chain::ChainName;
use crate::deployment_options::read_deployment_times;
use crate::tools::text::shown;

pub use crate::signet_options::{SignetOptions, try_parse_hex};

/// The buried deployments, by `-testactivationheight` name.
const BURIED_DEPLOYMENT_NAMES: [&str; 5] = ["segwit", "bip34", "dersig", "cltv", "csv"];
/// The separator of `-testactivationheight=name@height`.
const ACTIVATION_HEIGHT_SEPARATOR: u8 = b'@';

/// The signet options of `chain`, every chain option checked.
///
/// # Errors
///
/// The message for the first option refused.
pub fn read_chain_options(args: &ArgsManager, chain: ChainName) -> Result<SignetOptions, String> {
    let signet = if chain == ChainName::Signet {
        read_signet_options(args)?
    } else {
        SignetOptions::default()
    };
    check_activation_heights(args)?;
    let deployments: Vec<String> = args
        .get_args("-vbparams")
        .iter()
        .map(|value| shown(value))
        .collect();
    read_deployment_times(&deployments).map_err(|refusal| refusal.to_string())?;
    Ok(signet)
}

/// What `-signetchallenge` and `-signetseednode` say.
///
/// # Errors
///
/// The message: a challenge that is not hexadecimal, or several.
pub fn read_signet_options(args: &ArgsManager) -> Result<SignetOptions, String> {
    let challenges = args.get_args("-signetchallenge");
    let seeds = args.get_args("-signetseednode");
    SignetOptions::read(&challenges, &seeds).map_err(|refusal| refusal.to_string())
}

/// Each `-testactivationheight=name@height`: a height in `0..i32::MAX` and a buried deployment's
/// name.
fn check_activation_heights(args: &ArgsManager) -> Result<(), String> {
    for value in args.get_args("-testactivationheight") {
        let refusal = |what: &str| {
            format!(
                "Invalid {what} ({}) for -testactivationheight=name@height.",
                shown(&value)
            )
        };
        let Some(separator_position) = value
            .iter()
            .position(|byte| *byte == ACTIVATION_HEIGHT_SEPARATOR)
        else {
            return Err(refusal("format"));
        };
        let (name, separator_and_height) = value.split_at(separator_position);
        let height_text = separator_and_height.get(1..).unwrap_or_default();
        let is_height_valid =
            to_integral::<i32>(height_text).is_some_and(|height| (0..i32::MAX).contains(&height));
        if !is_height_valid {
            return Err(refusal("height value"));
        }
        if !BURIED_DEPLOYMENT_NAMES.contains(&shown(name).as_str()) {
            return Err(refusal("name"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{SignetOptions, read_chain_options, try_parse_hex};
    use crate::chain::ChainName;
    use crate::tools::args::ArgsManager;
    use crate::tools::cli::options::declare_chain_options;

    fn args_of(words: &[&str]) -> ArgsManager {
        let mut args = ArgsManager::new(None::<std::path::PathBuf>);
        declare_chain_options(&mut args);
        let words: Vec<Vec<u8>> = words.iter().map(|word| word.as_bytes().to_vec()).collect();
        args.parse_parameters(&words).unwrap();
        args
    }

    fn signet_options_of(words: &[&str]) -> Result<SignetOptions, String> {
        read_chain_options(&args_of(words), ChainName::Signet)
    }

    #[test]
    fn passing_a_signet_challenge_and_seeds_are_read() {
        let options = signet_options_of(&[
            "-signetchallenge=51",
            "-signetseednode=a:1",
            "-signetseednode=b",
        ])
        .unwrap();
        assert_eq!(options.challenge, Some(vec![0x51]));
        assert_eq!(options.seeds, Some(vec![b"a:1".to_vec(), b"b".to_vec()]));
    }

    /// The texts of the options.
    #[test]
    fn breaking_each_refused_chain_option_gets_the_text() {
        let cases: [(&[&str], &str); 9] = [
            (
                &["-signetchallenge=5", "-signet"],
                "-signetchallenge must be hex, not '5'.",
            ),
            (
                &["-signetchallenge=51", "-signetchallenge=52"],
                "-signetchallenge cannot be multiple values.",
            ),
            (
                &["-testactivationheight=segwit"],
                "Invalid format (segwit) for -testactivationheight=name@height.",
            ),
            (
                &["-testactivationheight=segwit@-1"],
                "Invalid height value (segwit@-1) for -testactivationheight=name@height.",
            ),
            (
                &["-testactivationheight=segwit@+1"],
                "Invalid height value (segwit@+1) for -testactivationheight=name@height.",
            ),
            (
                &["-testactivationheight=taproot@1"],
                "Invalid name (taproot@1) for -testactivationheight=name@height.",
            ),
            (
                &["-vbparams=testdummy:1"],
                "Version bits parameters malformed, expecting deployment:start:end[:min_activation_height]",
            ),
            (&["-vbparams=testdummy:1:x"], "Invalid nTimeout (x)"),
            (&["-vbparams=taproot:1:2:3"], "Invalid deployment (taproot)"),
        ];
        for (words, message) in cases {
            assert_eq!(
                signet_options_of(words),
                Err(message.to_owned()),
                "{words:?}"
            );
        }
    }

    /// The signet options are read for signet only; another chain ignores them.
    #[test]
    fn neutral_signet_options_mean_nothing_to_another_chain() {
        let args = args_of(&["-signetchallenge=zz", "-signetseednode=a"]);
        let regtest = read_chain_options(&args, ChainName::Regtest);
        assert_eq!(regtest, Ok(SignetOptions::default()));
        let testnet3 = read_chain_options(&args, ChainName::Testnet3);
        assert_eq!(testnet3, Ok(SignetOptions::default()));
    }

    /// The programs find the node by its directory: that of the signet the options name.
    #[test]
    fn passing_a_signet_of_ones_own_is_looked_for_in_its_directory() {
        let mut args = args_of(&["-signetchallenge=51"]);
        args.select_network(ChainName::Signet);
        assert!(args.data_directory_network().ends_with("signet"));

        args.select_signet_of_options().unwrap();

        assert!(args.data_directory_network().ends_with("signet-54d26fbd"));
    }

    #[test]
    fn breaking_a_challenge_that_is_not_hex_stops_the_programs() {
        let mut args = args_of(&["-signetchallenge=xy"]);
        args.select_network(ChainName::Signet);
        assert_eq!(
            args.select_signet_of_options(),
            Err("-signetchallenge must be hex, not 'xy'.".to_owned())
        );
    }

    /// A negated option sets no value: `-nosignetseednode` keeps the default seeds.
    #[test]
    fn inverse_valid_deployment_options_pass_and_negated_ones_are_empty() {
        let options = signet_options_of(&[
            "-testactivationheight=csv@0",
            "-vbparams=testdummy:-1:0:5",
            "-notestactivationheight",
        ]);
        assert_eq!(options, Ok(SignetOptions::default()));
    }

    #[test]
    fn derived_hex_is_read_to_its_first_bad_digit() {
        assert_eq!(try_parse_hex(b""), Some(Vec::new()));
        assert_eq!(try_parse_hex(b" 51 ae\t"), Some(vec![0x51, 0xae]));
        assert_eq!(try_parse_hex(b"5 1"), None);
        assert_eq!(try_parse_hex(b"abc"), None);
        assert_eq!(try_parse_hex(b"0g"), None);
        assert_eq!(try_parse_hex(b"FF"), Some(vec![0xff]));
    }
}
