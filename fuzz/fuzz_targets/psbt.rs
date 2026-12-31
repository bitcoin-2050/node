//! A partially signed transaction comes from another signer: any bytes at all.
//!
//! What is read writes back and reads the same, joins itself without a change, shows as JSON, and can be
//! finished, whatever its fields say.

#![no_main]

use bitcoin2050::chain::ChainName;
use bitcoin2050::psbt::Psbt;
use bitcoin2050::psbt::decode::decode_psbt;
use bitcoin2050::random::NodeRandom;
use bitcoin2050::rpc::psbt_json::psbt_json;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(mut psbt) = decode_psbt(input) else {
        return;
    };
    let _shown = psbt_json(&psbt, ChainName::Regtest);
    // Inputs that ask for a height and for a time make no transaction: nothing can be written.
    let Ok(written) = psbt.encode() else {
        return;
    };
    let read_again = decode_psbt(&written).expect("what is written is read");
    check_written_the_same(&read_again, &written);
    check_joined_with_itself(&read_again, &written);
    let mut random = NodeRandom::from_system().expect("the system gives randomness");
    let _signed = psbt.extract(&mut random);
    let finished = psbt.encode().expect("finishing keeps the lock times");
    decode_psbt(&finished).expect("a finished one is read");
});

fn check_written_the_same(psbt: &Psbt, written: &[u8]) {
    let written_again = psbt.encode().expect("it was written once");
    assert_eq!(written_again, written);
}

fn check_joined_with_itself(psbt: &Psbt, written: &[u8]) {
    let mut joined = psbt.clone();
    joined.combine(psbt).expect("the same transaction");
    check_written_the_same(&joined, written);
}
