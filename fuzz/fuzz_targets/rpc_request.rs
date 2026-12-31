//! The RPC and REST interfaces on any request body or path, answered as the node's server answers
//! them (`rpc::server::answer_request`).

#![no_main]

use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::rpc::auth::RpcCredentials;
use bitcoin2050::rpc::context::RpcContext;
use bitcoin2050::rpc::http::{HttpMethod, HttpRequest, HttpStatus, HttpVersion};
use bitcoin2050::rpc::server::{RestInterface, answer_request};
use bitcoin2050::rpc::table::MethodTable;
use bitcoin2050::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use bitcoin2050::services::requests::LocalRequests;
use libfuzzer_sys::fuzz_target;

/// The method that waits for a tip that never comes in this target.
const WAITING_METHOD: &[u8] = b"waitfornewblock";

fn context() -> RpcContext {
    let genesis = ChainName::Regtest.p2p_network().genesis_header();
    let chain = PublishedChain::new(ChainName::Regtest, None);
    let entry = ChainEntry {
        block_hash: genesis.block_hash(),
        header: genesis,
        height: 0,
        chain_work: ChainWork::of_bits(genesis.bits),
        transaction_count: 1,
        block_position: None,
        undo_position: None,
        place: ChainPlace::Active,
    };
    chain.publish_all(&[entry], Vec::new());
    let requests = LocalRequests::new();
    let (events, _closed) = std::sync::mpsc::channel();
    requests.attach(events);
    RpcContext::new(chain, requests, None, None)
}

fn request(data: &[u8]) -> HttpRequest {
    let is_rest = data.first().is_some_and(|byte| byte & 1 == 1);
    let rest = data.get(1..).unwrap_or_default();
    let authorization = format!("Basic {}", encode_base64("user:pass"));
    if is_rest {
        return HttpRequest {
            method: HttpMethod::Get,
            target: format!("/rest/{}", String::from_utf8_lossy(rest)),
            version: HttpVersion::ONE_ONE,
            headers: Vec::new(),
            body: Vec::new(),
        };
    }
    HttpRequest {
        method: HttpMethod::Post,
        target: "/".to_owned(),
        version: HttpVersion::ONE_ONE,
        headers: vec![("Authorization".to_owned(), authorization)],
        body: rest.to_vec(),
    }
}

/// Base64 of a short ASCII text (RFC 4648), for the fixed credentials.
fn encode_base64(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in text.as_bytes().chunks(3) {
        let mut group = [0_u8; 3];
        for (slot, byte) in group.iter_mut().zip(chunk) {
            *slot = *byte;
        }
        let value = u32::from(group[0]) << 16 | u32::from(group[1]) << 8 | u32::from(group[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                let digit = usize::try_from(value >> (18 - 6 * index) & 63).unwrap_or(0);
                encoded.push(char::from(ALPHABET.get(digit).copied().unwrap_or(b'A')));
            } else {
                encoded.push('=');
            }
        }
    }
    encoded
}

fuzz_target!(|data: &[u8]| {
    if data
        .windows(WAITING_METHOD.len())
        .any(|window| window.eq_ignore_ascii_case(WAITING_METHOD))
    {
        return;
    }
    let context = context();
    let mut credentials = RpcCredentials::none();
    if credentials.add_user_password("user", "pass").is_err() {
        return;
    }
    let request = request(data);
    let reply = answer_request(
        &context,
        &credentials,
        &MethodTable::standard(),
        RestInterface::Enabled,
        &request,
    );
    if request.method == HttpMethod::Post && reply.status != HttpStatus::NoContent {
        let parsed: serde_json::Value =
            serde_json::from_slice(&reply.body).unwrap_or(serde_json::Value::Null);
        assert!(parsed.is_object() || parsed.is_array());
    }
});
