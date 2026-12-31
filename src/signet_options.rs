//! A signet of one's own (BIP325): `-signetchallenge` and `-signetseednode`, read once for the daemon and
//! for the programs beside it, and the chain they name.

use std::fmt;
use std::hash::{Hash, Hasher};

use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_p2p::network::{Network as PeerNetwork, NetworkMagic, OwnNetwork};

use crate::chain::ChainName;
use crate::rpc::json::hex_string;

/// The directory of the default signet's data, and the start of the name of the others'.
pub const SIGNET_DIRECTORY: &str = "signet";

/// A signet other than the default one, or the default one with other seeds.
///
/// It lives as long as the program, which follows one chain from its start to its end: a chain is copied
/// everywhere, and this one is as light to copy as those written in the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnSignet(&'static SignetFacts);

/// What each layer of the node needs to know of a signet.
#[derive(Debug, PartialEq, Eq)]
struct SignetFacts {
    parameters: ChainParameters,
    peer_network: OwnNetwork,
    directory: String,
}

impl Hash for OwnSignet {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.peer_network.hash(state);
    }
}

impl OwnSignet {
    /// The signet of `parameters`.
    fn of_parameters(parameters: ChainParameters) -> OwnSignet {
        let peer_network = OwnNetwork {
            magic: NetworkMagic::from_bytes(parameters.message_start()),
            genesis_header: PeerNetwork::Signet.genesis_header(),
            proof_of_work_limit_big_endian: PeerNetwork::Signet.proof_of_work_limit_big_endian(),
        };
        let facts = SignetFacts {
            parameters,
            peer_network,
            directory: directory_of(&parameters),
        };
        OwnSignet(Box::leak(Box::new(facts)))
    }

    /// Its parameters.
    #[must_use]
    pub const fn parameters(self) -> &'static ChainParameters {
        &self.0.parameters
    }

    /// The network its peers speak.
    #[must_use]
    pub const fn peer_network(self) -> &'static OwnNetwork {
        &self.0.peer_network
    }

    /// The directory of its data, under the data directory.
    #[must_use]
    pub const fn directory(self) -> &'static str {
        self.0.directory.as_str()
    }

    /// Whether it is the default signet, only looked for through other seeds: what is known of that chain
    /// holds here.
    #[must_use]
    pub fn is_the_default_chain(self) -> bool {
        let default_signet = ChainParameters::SIGNET;
        self.0.parameters.with_dns_seeds(default_signet.dns_seeds()) == default_signet
    }
}

/// `signet` for the default one; for another, its message start behind: the data of two signets never
/// share a directory.
fn directory_of(parameters: &ChainParameters) -> String {
    let message_start = parameters.message_start();
    if message_start == ChainParameters::SIGNET.message_start() {
        return SIGNET_DIRECTORY.to_owned();
    }
    format!("{SIGNET_DIRECTORY}-{}", hex_string(&message_start))
}

/// Why the options of a signet are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignetOptionsError {
    /// The challenge is not written in hexadecimal.
    ChallengeNotHex {
        /// The text given.
        given: String,
    },
    /// The challenge is given more than once.
    SeveralChallenges,
}

impl fmt::Display for SignetOptionsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignetOptionsError::ChallengeNotHex { given } => {
                write!(formatter, "-signetchallenge must be hex, not '{given}'.")
            }
            SignetOptionsError::SeveralChallenges => {
                formatter.write_str("-signetchallenge cannot be multiple values.")
            }
        }
    }
}

impl std::error::Error for SignetOptionsError {}

/// What `-signetchallenge` and `-signetseednode` give a signet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignetOptions {
    /// The challenge, when one is given.
    pub challenge: Option<Vec<u8>>,
    /// The seeds, when some are given, as written.
    pub seeds: Option<Vec<Vec<u8>>>,
}

impl SignetOptions {
    /// The options whose values are `challenges`, at most one, in hexadecimal, and `seeds`.
    ///
    /// # Errors
    ///
    /// [`SignetOptionsError`].
    pub fn read<Text: AsRef<[u8]>>(
        challenges: &[Text],
        seeds: &[Text],
    ) -> Result<SignetOptions, SignetOptionsError> {
        let challenge = match challenges {
            [] => None,
            [text] => Some(challenge_of_text(text.as_ref())?),
            [_, _, ..] => return Err(SignetOptionsError::SeveralChallenges),
        };
        let seeds: Vec<Vec<u8>> = seeds.iter().map(|seed| seed.as_ref().to_vec()).collect();
        Ok(SignetOptions {
            challenge,
            seeds: Some(seeds).filter(|seeds| !seeds.is_empty()),
        })
    }

    /// The signet they name: the default one when none is given.
    #[must_use]
    pub fn chain(&self) -> ChainName {
        if self.challenge.is_none() && self.seeds.is_none() {
            return ChainName::Signet;
        }
        let mut parameters = match &self.challenge {
            Some(challenge) => ChainParameters::signet_of_challenge(Vec::leak(challenge.clone())),
            None => ChainParameters::SIGNET,
        };
        if let Some(seeds) = &self.seeds {
            parameters = parameters.with_dns_seeds(for_the_whole_run(seeds));
        }
        ChainName::OwnSignet(OwnSignet::of_parameters(parameters))
    }
}

fn challenge_of_text(text: &[u8]) -> Result<Vec<u8>, SignetOptionsError> {
    try_parse_hex(text).ok_or_else(|| SignetOptionsError::ChallengeNotHex {
        given: String::from_utf8_lossy(text).into_owned(),
    })
}

/// `seeds` as texts that live as long as the program.
fn for_the_whole_run(seeds: &[Vec<u8>]) -> &'static [&'static str] {
    let mut texts: Vec<&'static str> = Vec::with_capacity(seeds.len());
    for seed in seeds {
        texts.push(String::leak(String::from_utf8_lossy(seed).into_owned()));
    }
    Vec::leak(texts)
}

/// Hex pairs, spaces allowed between them: `None` for an odd digit or a character that is not hex;
/// empty text gives no byte.
#[must_use]
pub fn try_parse_hex(text: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let mut characters = text.iter();
    while let Some(first) = characters.next() {
        if is_space(*first) {
            continue;
        }
        let second = characters.next()?;
        let high = hex_digit_value(*first)?;
        let low = hex_digit_value(*second)?;
        bytes.push(high << 4 | low);
    }
    Some(bytes)
}

/// Space, form feed, line feed, carriage return, tabs.
fn is_space(character: u8) -> bool {
    matches!(character, b' ' | b'\x0c' | b'\n' | b'\r' | b'\t' | b'\x0b')
}

fn hex_digit_value(character: u8) -> Option<u8> {
    let digit = char::from(character).to_digit(16)?;
    u8::try_from(digit).ok()
}

#[cfg(test)]
mod tests {
    use bitcoin2050_consensus::ChainParameters;
    use bitcoin2050_p2p::network::Network as PeerNetwork;

    use super::{OwnSignet, SignetOptions, SignetOptionsError};
    use crate::chain::ChainName;

    /// `OP_TRUE`, in hexadecimal: the challenge that any block satisfies.
    const CHALLENGE_OF_EVERYONE: &str = "51";

    fn chain_of(challenges: &[&str], seeds: &[&str]) -> ChainName {
        SignetOptions::read(challenges, seeds).unwrap().chain()
    }

    fn own_signet_of(challenges: &[&str], seeds: &[&str]) -> OwnSignet {
        match chain_of(challenges, seeds) {
            ChainName::OwnSignet(own_signet) => own_signet,
            other => panic!("not a signet of one's own: {other:?}"),
        }
    }

    #[test]
    fn passing_a_challenge_names_a_signet_with_its_network_and_its_directory() {
        let own_signet = own_signet_of(&[CHALLENGE_OF_EVERYONE], &["203.0.113.7:39333"]);

        assert_eq!(own_signet.directory(), "signet-54d26fbd");
        assert_eq!(
            own_signet.parameters().signet_challenge(),
            Some(&[0x51][..])
        );
        assert_eq!(own_signet.parameters().dns_seeds(), ["203.0.113.7:39333"]);
        assert_eq!(
            PeerNetwork::Own(own_signet.peer_network())
                .magic()
                .as_bytes(),
            &[0x54, 0xd2, 0x6f, 0xbd]
        );
    }

    #[test]
    fn breaking_a_challenge_that_is_not_hex_or_given_twice_is_refused_in_its_own_words() {
        let not_hex = SignetOptions::read(&["5"], &[]).unwrap_err();
        let twice = SignetOptions::read(&["51", "51"], &[]).unwrap_err();

        assert_eq!(
            not_hex,
            SignetOptionsError::ChallengeNotHex {
                given: "5".to_owned()
            }
        );
        assert_eq!(
            not_hex.to_string(),
            "-signetchallenge must be hex, not '5'."
        );
        assert_eq!(twice, SignetOptionsError::SeveralChallenges);
        assert_eq!(
            twice.to_string(),
            "-signetchallenge cannot be multiple values."
        );
    }

    /// Without its options, the signet is the default one, and other seeds alone keep all that is known
    /// of it.
    #[test]
    fn neutral_without_a_challenge_the_signet_is_the_default_one() {
        assert_eq!(chain_of(&[], &[]), ChainName::Signet);

        let with_other_seeds = own_signet_of(&[], &["sig.example.org"]);
        assert!(with_other_seeds.is_the_default_chain());
        assert_eq!(with_other_seeds.directory(), "signet");
        assert_eq!(
            with_other_seeds.parameters().minimum_chain_work(),
            ChainParameters::SIGNET.minimum_chain_work()
        );
        assert!(!own_signet_of(&[CHALLENGE_OF_EVERYONE], &[]).is_the_default_chain());
    }

    /// The same options, read again, name the same chain; another challenge, another one.
    #[test]
    fn inverse_the_same_challenge_names_the_same_chain() {
        let named = chain_of(&[CHALLENGE_OF_EVERYONE], &[]);
        assert_eq!(chain_of(&[" 51 "], &[]), named);
        assert_ne!(chain_of(&["5151"], &[]), named);
        assert_ne!(ChainName::Signet, named);
    }

    /// Every layer reads one chain: the peers' network, the block files and the parameters agree.
    #[test]
    fn derived_every_layer_agrees_on_a_signet_of_ones_own() {
        let chain = chain_of(&[CHALLENGE_OF_EVERYONE], &[]);
        let parameters = chain.parameters();

        assert!(chain.is_signet());
        assert_eq!(chain.text(), "signet");
        assert_eq!(
            chain.p2p_network().magic().as_bytes(),
            &parameters.message_start()
        );
        assert_eq!(
            chain.block_file_magic().as_bytes(),
            &parameters.message_start()
        );
        assert_eq!(
            chain.p2p_network().genesis_block_hash(),
            parameters.genesis_block_hash()
        );
    }
}
