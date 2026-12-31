//! `getchainparams`: the parameters of the chain selected.

pub use bitcoin2050_consensus::signet_message_start;
use bitcoin2050_consensus::{Bip94, MinimumDifficultyBlocks, NetworkParameters, Retargeting};

use crate::chain::ChainName;
use crate::rpc::addresses::bech32_human_readable_part;
use crate::rpc::json::hex_string;
use crate::tools::args::chain_options::SignetOptions;
use crate::tools::univalue::JsonValue;

/// The indentation of the output.
const OUTPUT_INDENT_SPACES: usize = 2;
const MESSAGE_START_BYTES: usize = 4;
/// The chain the options selected, with what its signet options give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedChain {
    pub chain: ChainName,
    /// `-signetchallenge` and `-signetseednode`, for a signet.
    pub signet: SignetOptions,
}

/// The parameters `getchainparams` shows, gathered from where they are kept.
struct ShownParameters {
    chain: ChainName,
    genesis_hex: String,
    network: &'static NetworkParameters,
    signet_challenge: Option<Vec<u8>>,
    default_port: u16,
    message_start: [u8; MESSAGE_START_BYTES],
    dns_seeds: Vec<Vec<u8>>,
    bech32_hrp: &'static str,
}

/// `getchainparams`' text.
///
/// # Errors
///
/// The text when an argument is given.
pub fn chain_parameters_text(
    arguments: &[Vec<u8>],
    selected: &SelectedChain,
) -> Result<String, String> {
    if !arguments.is_empty() {
        return Err("getchainparams does not take arguments".to_owned());
    }
    let shown = shown_parameters(selected);
    let text = parameters_json(&shown).write_pretty(OUTPUT_INDENT_SPACES);
    Ok(String::from_utf8_lossy(&text).into_owned())
}

fn shown_parameters(selected: &SelectedChain) -> ShownParameters {
    match selected.chain {
        ChainName::Signet => signet_parameters(&selected.signet),
        chain => {
            let parameters = chain.parameters();
            ShownParameters {
                chain: selected.chain,
                genesis_hex: parameters.genesis_block_hash().as_hash().to_display_hex(),
                network: parameters.consensus(),
                signet_challenge: None,
                default_port: parameters.default_port(),
                message_start: parameters.message_start(),
                dns_seeds: seeds_of(chain.dns_seeds()),
                bech32_hrp: bech32_human_readable_part(chain),
            }
        }
    }
}

/// A signet: the challenge given or the default one; the default seeds only with the default
/// challenge, those given replacing them; the message start drawn from the challenge.
fn signet_parameters(options: &SignetOptions) -> ShownParameters {
    let parameters = ChainName::Signet.parameters();
    let default_challenge = parameters.signet_challenge().unwrap_or_default().to_vec();
    let challenge = options.challenge.clone().unwrap_or(default_challenge);
    let dns_seeds = match (&options.seeds, &options.challenge) {
        (Some(seeds), _) => seeds.clone(),
        (None, Some(_)) => Vec::new(),
        (None, None) => seeds_of(parameters.dns_seeds()),
    };
    ShownParameters {
        chain: ChainName::Signet,
        genesis_hex: parameters.genesis_block_hash().as_hash().to_display_hex(),
        network: parameters.consensus(),
        message_start: signet_message_start(&challenge),
        signet_challenge: Some(challenge),
        default_port: parameters.default_port(),
        dns_seeds,
        bech32_hrp: bech32_human_readable_part(ChainName::Signet),
    }
}

fn seeds_of(seeds: &[&str]) -> Vec<Vec<u8>> {
    seeds.iter().map(|seed| seed.as_bytes().to_vec()).collect()
}

fn number(value: &dyn std::fmt::Display) -> JsonValue {
    JsonValue::Number(value.to_string())
}

fn text(value: impl AsRef<[u8]>) -> JsonValue {
    JsonValue::Text(value.as_ref().to_vec())
}

/// An object of `members`, in their order.
fn object_of(members: Vec<(&str, JsonValue)>) -> JsonValue {
    let members = members
        .into_iter()
        .map(|(key, value)| (key.as_bytes().to_vec(), value))
        .collect();
    JsonValue::Object(members)
}

fn parameters_json(shown: &ShownParameters) -> JsonValue {
    let network = shown.network;
    let is_test_chain = shown.chain != ChainName::Mainnet;
    let halving_interval = network.subsidy_halving_interval_blocks();
    let mut members = vec![
        ("chain", text(shown.chain.text())),
        ("test_chain", JsonValue::Bool(is_test_chain)),
        ("genesis", text(&shown.genesis_hex)),
        ("subsidy_halving_interval", number(&halving_interval)),
    ];
    if let Some(challenge) = &shown.signet_challenge {
        let signet = object_of(vec![("challenge", text(hex_string(challenge)))]);
        members.push(("signet", signet));
    }
    members.push(("pow", proof_of_work_json(network)));
    members.push(("net", net_json(shown)));
    let addresses = object_of(vec![("bech32_hrp", text(shown.bech32_hrp))]);
    members.push(("addresses", addresses));
    object_of(members)
}

/// `pow`: the limit, and for a chain that retargets its spacing, its period and whether a block may
/// fall to the minimum difficulty (`bip94` when BIP94 applies too).
fn proof_of_work_json(network: &NetworkParameters) -> JsonValue {
    let limit = network.proof_of_work_limit().to_string();
    let mut members = vec![("limit", text(limit))];
    if network.retargeting() == Retargeting::Enabled {
        let mindiff_blocks = match (network.minimum_difficulty_blocks(), network.bip94()) {
            (MinimumDifficultyBlocks::Forbidden, _) => "no",
            (MinimumDifficultyBlocks::AllowedAfterTwiceTheSpacing, Bip94::NotEnforced) => "yes",
            (MinimumDifficultyBlocks::AllowedAfterTwiceTheSpacing, Bip94::Enforced) => "bip94",
        };
        let spacing = network.target_spacing_seconds();
        let interval = network.difficulty_adjustment_interval_blocks();
        members.push(("target_spacing", number(&spacing)));
        members.push(("difficulty_retarget_interval", number(&interval)));
        members.push(("mindiff_blocks", text(mindiff_blocks)));
    }
    object_of(members)
}

fn net_json(shown: &ShownParameters) -> JsonValue {
    let seeds = shown.dns_seeds.iter().map(text).collect();
    object_of(vec![
        ("default_port", number(&shown.default_port)),
        ("magic", text(hex_string(&shown.message_start))),
        ("dns_seeds", JsonValue::Array(seeds)),
    ])
}
