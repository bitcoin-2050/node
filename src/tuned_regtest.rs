//! Regtest whose rules start where the operator says (`-testactivationheight`): read once, for the
//! chain that the node then follows as any other.

use std::fmt;
use std::hash::{Hash, Hasher};

use bitcoin2050_consensus::{
    Bip94, BlockHeight, ChainParameters, NetworkParameters, RegtestTuning,
};

use crate::chain::ChainName;
use crate::whole_number::read_whole_number;

/// What stands between the name of a rule and the height it starts at.
const HEIGHT_MARK: char = '@';
/// The first height too high to be chosen: heights are signed numbers of 32 bits elsewhere.
const FIRST_HEIGHT_OUT_OF_REACH: u32 = i32::MAX.unsigned_abs();

/// A regtest under other rules than the usual one.
///
/// It lives as long as the program, which follows one chain from its start to its end: a chain is copied
/// everywhere, and this one is as light to copy as those written in the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunedRegtest(&'static ChainParameters);

impl Hash for TunedRegtest {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.consensus().hash(state);
    }
}

impl TunedRegtest {
    /// The regtest that `tuning` describes.
    #[must_use]
    pub fn of_tuning(tuning: &RegtestTuning) -> TunedRegtest {
        let consensus = Box::leak(Box::new(NetworkParameters::of_tuned_regtest(tuning)));
        let parameters = ChainParameters::of_tuned_regtest(consensus);
        TunedRegtest(Box::leak(Box::new(parameters)))
    }

    /// Its parameters.
    #[must_use]
    pub const fn parameters(self) -> &'static ChainParameters {
        self.0
    }
}

/// Why a value of `-testactivationheight` is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationHeightRefusal {
    /// There is no `@` in it.
    Format { given: String },
    /// What follows the `@` is no height.
    Height { given: String },
    /// What precedes the `@` names no rule that has a height.
    Name { given: String },
}

impl fmt::Display for ActivationHeightRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (fault, given) = match self {
            ActivationHeightRefusal::Format { given } => ("format", given),
            ActivationHeightRefusal::Height { given } => ("height value", given),
            ActivationHeightRefusal::Name { given } => ("name", given),
        };
        write!(
            formatter,
            "Invalid {fault} ({given}) for -testactivationheight=name@height."
        )
    }
}

impl std::error::Error for ActivationHeightRefusal {}

/// The regtest whose rules start at `heights`, each written `name@height`, and that keeps to the rules of
/// testnet4 on time as `bip94` says; the usual one when nothing is changed.
///
/// # Errors
///
/// [`ActivationHeightRefusal`].
pub fn regtest_with(heights: &[&str], bip94: Bip94) -> Result<ChainName, ActivationHeightRefusal> {
    let mut tuning = RegtestTuning {
        bip94,
        ..RegtestTuning::default()
    };
    for given in heights {
        apply_height(&mut tuning, given)?;
    }
    if tuning == RegtestTuning::default() {
        return Ok(ChainName::Regtest);
    }
    Ok(ChainName::TunedRegtest(TunedRegtest::of_tuning(&tuning)))
}

fn apply_height(tuning: &mut RegtestTuning, given: &str) -> Result<(), ActivationHeightRefusal> {
    let (name, height_text) =
        given
            .split_once(HEIGHT_MARK)
            .ok_or_else(|| ActivationHeightRefusal::Format {
                given: given.to_owned(),
            })?;
    let height = read_whole_number::<u32>(height_text)
        .filter(|height| *height < FIRST_HEIGHT_OUT_OF_REACH)
        .ok_or_else(|| ActivationHeightRefusal::Height {
            given: given.to_owned(),
        })?;
    let chosen = match name {
        "bip34" => &mut tuning.bip34_height,
        "dersig" => &mut tuning.bip66_height,
        "cltv" => &mut tuning.bip65_height,
        "csv" => &mut tuning.csv_height,
        "segwit" => &mut tuning.segwit_height,
        _ => {
            return Err(ActivationHeightRefusal::Name {
                given: given.to_owned(),
            });
        }
    };
    *chosen = BlockHeight::new(height);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regtest_with_heights(heights: &[&str]) -> Result<ChainName, ActivationHeightRefusal> {
        regtest_with(heights, Bip94::NotEnforced)
    }

    fn parameters_with(heights: &[&str]) -> &'static NetworkParameters {
        let chain = regtest_with_heights(heights).unwrap();
        chain.parameters().consensus()
    }

    #[test]
    fn passing_a_rule_starts_where_the_operator_says() {
        let parameters = parameters_with(&["segwit@432", "csv@7", "bip34@2"]);
        assert_eq!(parameters.segwit_height().value(), 432);
        assert_eq!(parameters.csv_height().value(), 7);
        assert_eq!(parameters.bip34_height().value(), 2);
        let signatures = parameters_with(&["dersig@102", "cltv@111"]);
        assert_eq!(signatures.bip66_height().value(), 102);
        assert_eq!(signatures.bip65_height().value(), 111);
    }

    #[test]
    fn breaking_each_wrong_value_is_told_with_what_is_wrong_in_it() {
        let refusals = [
            ("segwit", "Invalid format (segwit)"),
            ("segwit@", "Invalid height value (segwit@)"),
            ("segwit@-1", "Invalid height value (segwit@-1)"),
            ("segwit@+5", "Invalid height value (segwit@+5)"),
            (
                "segwit@2147483647",
                "Invalid height value (segwit@2147483647)",
            ),
            ("taproot@1", "Invalid name (taproot@1)"),
        ];
        for (given, start) in refusals {
            let refusal = regtest_with_heights(&[given]).unwrap_err().to_string();
            let expected = format!("{start} for -testactivationheight=name@height.");
            assert_eq!(refusal, expected);
        }
    }

    #[test]
    fn neutral_without_a_height_it_is_the_usual_regtest() {
        assert_eq!(regtest_with_heights(&[]), Ok(ChainName::Regtest));
    }

    #[test]
    fn passing_the_rules_of_testnet4_on_time_hold_when_asked() {
        let chain = regtest_with(&[], Bip94::Enforced).unwrap();
        let rules = NetworkParameters::for_network(chain.rule_chain());
        assert_eq!(rules.bip94(), Bip94::Enforced);
        assert_eq!(
            ChainName::Regtest.parameters().consensus().bip94(),
            Bip94::NotEnforced
        );
    }

    #[test]
    fn inverse_the_rules_the_validation_applies_are_those_of_the_chain_chosen() {
        let chain = regtest_with_heights(&["segwit@432"]).unwrap();
        let rules = NetworkParameters::for_network(chain.rule_chain());
        assert_eq!(rules.segwit_height().value(), 432);
    }

    #[test]
    fn derived_its_peers_and_its_files_are_those_of_regtest() {
        let chain = regtest_with_heights(&["segwit@432"]).unwrap();
        assert_eq!(chain.text(), ChainName::Regtest.text());
        assert_eq!(chain.p2p_network(), ChainName::Regtest.p2p_network());
        assert_eq!(
            chain.block_file_magic(),
            ChainName::Regtest.block_file_magic()
        );
    }
}
