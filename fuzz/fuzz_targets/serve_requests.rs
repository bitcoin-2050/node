//! `served_chain`, the node's answers to the requests a peer sends it (`getheaders`, `getdata`), on
//! any payload.

#![no_main]

use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::served_chain::{ActiveChainView, HeadersAnswer, ServedChain};
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage};
use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};
use libfuzzer_sys::fuzz_target;

/// Blocks of the chain served: enough for a locator to find a fork inside it.
const SERVED_BLOCK_COUNT: u32 = 50;
/// Blocks of it that are active: the rest are headers known beyond the tip.
const ACTIVE_BLOCK_COUNT: usize = 40;

/// A chain of headers, each on the one before it; no proof of work is needed to serve.
fn served_headers() -> Vec<BlockHeader> {
    let mut headers: Vec<BlockHeader> = Vec::new();
    for nonce in 0..SERVED_BLOCK_COUNT {
        let previous_block_hash = headers
            .last()
            .map_or(BlockHash::from_hash(Hash256::ZERO), BlockHeader::block_hash);
        headers.push(BlockHeader {
            version: 1,
            previous_block_hash,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_296_688_602,
            bits: 0x207f_ffff,
            nonce,
        });
    }
    headers
}

fuzz_target!(|input: &[u8]| {
    let Some((selector, payload)) = input.split_first() else {
        return;
    };
    let command_text = if selector % 2 == 0 {
        "getheaders"
    } else {
        "getdata"
    };
    let Ok(command) = CommandName::from_text(command_text) else {
        return;
    };
    let frame = MessageFrame {
        command,
        payload: payload.to_vec(),
    };
    let Ok(message) = NetworkMessage::decode(&frame) else {
        return;
    };
    let headers = served_headers();
    let served = ServedChain::new(ChainWork::ZERO, None);
    let shared_headers: ChunkedHeaders = headers.clone().into();
    served.publish(ActiveChainView {
        heights: SharedBlockHeights::recording(&shared_headers),
        headers: shared_headers,
        positions: vec![None; ACTIVE_BLOCK_COUNT],
        active_tip_work: ChainWork::from_u128(1),
    });
    match message {
        NetworkMessage::GetHeaders(request) => {
            let HeadersAnswer::Headers { headers: sent, .. } = served.answer_getheaders(&request)
            else {
                return;
            };
            assert!(sent.len() <= MAX_HEADERS_PER_MESSAGE, "at most 2,000");
            for pair in sent.windows(2) {
                if let [first, second] = pair {
                    assert_eq!(second.previous_block_hash, first.block_hash(), "a chain");
                }
            }
            for header in &sent {
                assert!(headers.contains(header), "only headers of the chain served");
            }
        }
        NetworkMessage::GetData(entries) => {
            let Ok(answers) = served.answer_getdata(entries.entries(), selector % 4 == 1) else {
                return;
            };
            assert!(
                answers.len() <= entries.entries().len(),
                "one answer per entry at most"
            );
        }
        _ => {}
    }
});
