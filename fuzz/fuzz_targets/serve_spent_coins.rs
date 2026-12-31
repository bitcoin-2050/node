//! A peer's request for the spent coins of a block (BIP-455), made of any bytes: it is answered or
//! refused, never a crash.

#![no_main]

use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::served_chain::{ActiveChainView, ServedChain};
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::storage::undo::BlockUndo;
use bitcoin2050::swiftsync::serving::{
    SpentCoinsAnswer, SpentCoinsSilence, UndoSource, spent_coins_message,
};
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage};
use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};
use bitcoin2050_swiftsync::{
    CoinEncodeError, GetSpentCoins, SpentCoinsEncodeError, SpentCoinsMessage,
};
use libfuzzer_sys::fuzz_target;

/// The payload of `getbspent`: a block hash and a cutoff height (BIP-455).
const GET_SPENT_COINS_PAYLOAD_BYTES: usize = 32 + 4;
/// Blocks of the chain served.
const SERVED_BLOCK_COUNT: u32 = 8;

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

/// A served chain whose spent coins are read from an interfaces' chain with no storage: every
/// answer is silence, reached through the whole serving path.
fn served_chain() -> ServedChain {
    let headers = served_headers();
    let positions = vec![None; headers.len()];
    let served = ServedChain::new(ChainWork::ZERO, None);
    let shared_headers: ChunkedHeaders = headers.into();
    served.publish(ActiveChainView {
        heights: SharedBlockHeights::recording(&shared_headers),
        headers: shared_headers,
        positions,
        active_tip_work: ChainWork::from_u128(1),
    });
    let published = PublishedChain::new(ChainName::Regtest, None);
    served.share_spent_coins(UndoSource::of_active_chain(published));
    served
}

fn check_request(payload: &[u8]) {
    let Ok(request) = GetSpentCoins::decode(payload) else {
        assert_ne!(
            payload.len(),
            GET_SPENT_COINS_PAYLOAD_BYTES,
            "36 bytes always read"
        );
        return;
    };
    assert_eq!(payload.len(), GET_SPENT_COINS_PAYLOAD_BYTES);
    assert_eq!(
        request.encode(),
        payload,
        "the round trip gives back the bytes read"
    );
    let answer = served_chain().answer_getbspent(&request);
    assert!(
        matches!(answer, SpentCoinsAnswer::Silent(_)),
        "nothing is stored to answer from: {answer:?}"
    );
}

fn check_answer(request_payload: &[u8], record: &[u8]) {
    let Ok(request) = GetSpentCoins::decode(request_payload) else {
        return;
    };
    let Ok(undo) = BlockUndo::decode(record) else {
        return;
    };
    let built = spent_coins_message(request.block_hash, &undo, request.cutoff);
    let message = match built {
        Ok(message) => message,
        Err(silence) => {
            let is_allowed_refusal = matches!(
                silence,
                SpentCoinsSilence::CoinRefused(SpentCoinsEncodeError::Coin(
                    CoinEncodeError::HeightBeyondCode(_)
                )) | SpentCoinsSilence::AboveMessageLimit { .. }
            );
            assert!(
                is_allowed_refusal,
                "an answer refused for another reason: {silence}"
            );
            return;
        }
    };
    let frame = frame_of(&message);
    assert!(frame.is_some(), "not a bspent frame: {message:?}");
    let Some(frame) = frame else {
        return;
    };
    assert_eq!(frame.command.as_text(), "bspent");
    let decoded = SpentCoinsMessage::decode(&frame.payload);
    assert!(decoded.is_ok(), "the strict decoder reads it: {decoded:?}");
    let Ok(decoded) = decoded else {
        return;
    };
    let expected =
        SpentCoinsMessage::of_spent_coins(request.block_hash, &undo.spent_coins, request.cutoff);
    assert_eq!(
        decoded, expected,
        "the coins of the record, as the cutoff keeps them"
    );
    assert_eq!(
        decoded.encode().ok().as_ref(),
        Some(&frame.payload),
        "encodes back to the bytes sent"
    );
}

/// The frame of a message the node builds whole.
fn frame_of(message: &NetworkMessage) -> Option<&MessageFrame> {
    match message {
        NetworkMessage::Unknown(frame) => Some(frame),
        _ => None,
    }
}

fuzz_target!(|input: &[u8]| {
    check_request(input);
    let Some((request_payload, record)) = input.split_at_checked(GET_SPENT_COINS_PAYLOAD_BYTES)
    else {
        return;
    };
    check_answer(request_payload, record);
});
