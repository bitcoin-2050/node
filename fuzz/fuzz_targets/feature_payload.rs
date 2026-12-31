//! The BIP434 `feature` payload decoder (`bitcoin2050::negotiation`) on any bytes.

#![no_main]

use bitcoin2050::negotiation::{
    MAX_FEATURE_DATA_BYTES, MAX_FEATURE_ID_BYTES, MIN_FEATURE_ID_BYTES, decode_feature_payload,
    encode_feature_payload,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|payload: &[u8]| {
    let Ok(advertisement) = decode_feature_payload(payload) else {
        return;
    };
    let identifier_length = advertisement.identifier.len();
    assert!((MIN_FEATURE_ID_BYTES..=MAX_FEATURE_ID_BYTES).contains(&identifier_length));
    assert!(advertisement.data.len() <= MAX_FEATURE_DATA_BYTES);
    let encoded = encode_feature_payload(&advertisement.identifier, &advertisement.data);
    assert_eq!(encoded, payload, "the round trip gives back the bytes read");
});
