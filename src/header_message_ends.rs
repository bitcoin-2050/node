//! Where the `headers` messages of a whole chain end, known before they come: the hash of every 2,000th
//! block. With it, a node that walks the headers from the first asks for several messages at once,
//! instead of waiting for each answer to know where the next one starts.
//!
//! A hint, and nothing more: no header is taken or refused for it. Every rule is checked as without it;
//! a peer whose chain passes elsewhere, or a list that ends, is asked for one message at a time.
//!
//! The list is made with `getblockhash`, at heights 2,000, 4,000 and so on.

use std::sync::OnceLock;

use bitcoin2050_primitives::BlockHash;

use crate::chain::ChainName;

/// A height and its block hash on each line.
const MAINNET_LIST: &str = include_str!("header_message_ends/mainnet.txt");

/// The last header of each whole message of the headers of `chain`, from the first block on; none for
/// a chain without a list.
#[must_use]
pub fn known_message_ends(chain: ChainName) -> &'static [BlockHash] {
    static MAINNET: OnceLock<Vec<BlockHash>> = OnceLock::new();
    match chain {
        ChainName::Mainnet => MAINNET.get_or_init(|| hashes_of_list(MAINNET_LIST)),
        ChainName::Testnet3
        | ChainName::Testnet4
        | ChainName::Signet
        | ChainName::Regtest
        | ChainName::TunedRegtest(_)
        | ChainName::OwnSignet(_)
        | ChainName::Own(_) => &[],
    }
}

/// The hashes of `list`, up to the first line that holds none: what comes after would stand at another
/// height.
fn hashes_of_list(list: &str) -> Vec<BlockHash> {
    let mut block_hashes = Vec::new();
    for line in list.lines() {
        let Some((_height, displayed_hash)) = line.split_once(' ') else {
            break;
        };
        let Ok(block_hash) = displayed_hash.parse() else {
            break;
        };
        block_hashes.push(block_hash);
    }
    block_hashes
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
    use bitcoin2050_snapshot::{Network, pinned_anchors};

    use super::{MAINNET_LIST, hashes_of_list, known_message_ends};
    use crate::chain::ChainName;

    /// Every line of the list is read: a height, one message further each time, and a hash.
    #[test]
    fn passing_the_list_goes_one_message_further_at_each_line() {
        let block_hashes = known_message_ends(ChainName::Mainnet);

        assert_eq!(block_hashes.len(), MAINNET_LIST.lines().count());
        for (position, line) in MAINNET_LIST.lines().enumerate() {
            let expected_height = (position + 1) * MAX_HEADERS_PER_MESSAGE;
            let (height, displayed_hash) = line.split_once(' ').unwrap();
            assert_eq!(height, expected_height.to_string());
            assert_eq!(block_hashes[position].to_string(), displayed_hash);
        }
    }

    /// Past a line that holds no hash, the others would stand at another height: they are left.
    #[test]
    fn breaking_a_damaged_line_ends_the_list_before_it() {
        let (first_line, _) = MAINNET_LIST.split_once('\n').unwrap();
        for damaged in ["4000", "4000 00ff", "", "4000 not-a-hash"] {
            let list = format!("{first_line}\n{damaged}\n{first_line}\n");

            assert_eq!(hashes_of_list(&list).len(), 1, "{damaged:?}");
        }
    }

    #[test]
    fn neutral_the_other_chains_have_no_list() {
        for chain in [ChainName::Testnet4, ChainName::Signet, ChainName::Regtest] {
            assert_eq!(known_message_ends(chain), []);
        }
    }

    /// Each hash carries the work of its height: from the first blocks' 32 zero bits up, no line is of
    /// another chain, nor a hash written the other way round.
    #[test]
    fn inverse_every_hash_starts_with_the_zeros_of_its_work() {
        assert!(MAINNET_LIST.lines().count() > 400);
        for line in MAINNET_LIST.lines() {
            let (height, displayed_hash) = line.split_once(' ').unwrap();
            let least_zeros = match height.parse::<u32>().unwrap() {
                0..100_000 => 8,
                100_000..400_000 => 11,
                _ => 17,
            };
            let zeros = displayed_hash
                .bytes()
                .take_while(|digit| *digit == b'0')
                .count();

            assert!(zeros >= least_zeros, "{height}: {displayed_hash}");
        }
    }

    /// The blocks whose sets of coins the node knows by heart are on the list, at their height.
    #[test]
    fn derived_the_blocks_of_the_known_snapshots_are_on_the_list() {
        let block_hashes = known_message_ends(ChainName::Mainnet);
        let mut found = 0;
        for anchor in pinned_anchors(Network::Mainnet) {
            let height = usize::try_from(anchor.base_height()).unwrap();
            if !height.is_multiple_of(MAX_HEADERS_PER_MESSAGE) {
                continue;
            }
            let position = height / MAX_HEADERS_PER_MESSAGE - 1;
            assert_eq!(
                block_hashes[position],
                anchor.base_block_hash(),
                "height {height}"
            );
            found += 1;
        }

        assert!(found >= 3, "{found} snapshots");
    }
}
