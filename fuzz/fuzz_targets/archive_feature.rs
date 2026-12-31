//! The archive's `feature` data (BIP434) on any bytes, as the node reads it from a peer's `feature`
//! carrying our identifier (`bitcoin2050::archive::negotiated`).

#![no_main]

use bitcoin2050::archive::negotiated::announced_archive;
use bitcoin2050::negotiation::FeatureAdvertisement;
use bitcoin2050_partial_archives::{FEATURE_IDENTIFIER, MAX_FEATURE_DATA_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let advertisement = FeatureAdvertisement {
        identifier: FEATURE_IDENTIFIER.to_vec(),
        data: data.to_vec(),
    };
    let Some(announcement) = announced_archive(&advertisement) else {
        return;
    };
    assert!(data.len() <= MAX_FEATURE_DATA_BYTES);
    for class in &announcement.served_classes {
        assert!(*class < announcement.class_count);
    }
    let encoded = announcement.encode();
    assert_eq!(
        encoded.as_deref(),
        Ok(data),
        "the round trip gives back the bytes read"
    );
});
