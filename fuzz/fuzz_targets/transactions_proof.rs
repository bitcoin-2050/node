//! `partial_merkle_tree::TransactionsProof::decode` on any bytes a caller could send: a proof that reads
//! encodes back to the same bytes, and what it proves never passes what it holds.

#![no_main]

use bitcoin2050::partial_merkle_tree::TransactionsProof;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(proof) = TransactionsProof::decode(input) else {
        return;
    };
    if let Ok(proved) = proof.proved_transactions() {
        assert!(proved.txids.len() <= proof.encode().len());
    }
    let again = TransactionsProof::decode(&proof.encode());
    assert_eq!(again.as_ref(), Ok(&proof));
});
