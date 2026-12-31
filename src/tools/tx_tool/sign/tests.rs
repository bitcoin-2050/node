//! Tests of what an input already carries kept by signing (partial signatures merged), in the five
//! families.

use std::io::Cursor;

use crate::script_forms::pushes_before_a_failure;
use crate::tools::tx_tool::{TxToolEnvironment, run};

/// Keys 1, 2 and 3 (WIF, mainnet) and their compressed public keys.
const KEY_ONE_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const KEY_TWO_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74NMTptX4";
const KEY_THREE_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S";
const FUNDING_TXID: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
/// Two of the three keys, in their order (`OP_2 <1> <2> <3> OP_3 OP_CHECKMULTISIG`).
const TWO_OF_THREE: &str = "52210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817982102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee52102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f953ae";
const TWO_OF_THREE_P2SH: &str = "a91415fc0754e73eb85d1cbce08786fadb7320ecb8dc87";
const TWO_OF_THREE_P2WSH: &str =
    "002012c2ffbc6ec1cf5d746dfbd49b1063356212ea55f43023ffc0145934af20c572";
/// The transaction to sign: one input spending the funding output, one output.
const UNSIGNED: &str = "0200000001ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac00000000";
/// The P2SH input signed with key 3 only.
const P2SH_SIGNED_BY_THREE: &str = "0200000001ffeeddccbbaa99887766554433221100ffeeddccbbaa9988776655443322110000000000b50047304402203d156783fdd5a1a362c118199c899e43d20355a35e7cf2555a7390e0826145f702206fbc27d8505b9eb38909e59d6024f1e7fb9bb757e8ac308b37acd2672c2b889d01004c6952210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817982102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee52102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f953aeffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac00000000";
/// That input signed again with key 1, the redeem script not given: complete, the signatures in the
/// keys' order.
const P2SH_THEN_SIGNED_BY_ONE: &str = "0200000001ffeeddccbbaa99887766554433221100ffeeddccbbaa9988776655443322110000000000fc0047304402202628c2e3fed0760dab3a8057e241d03a3dbfa783ba2b371bf23232164a93cc1702207f5f0941a09e37054d18a6931a8618a37de0fe80d4e50005b7ce901de17ce2a70147304402203d156783fdd5a1a362c118199c899e43d20355a35e7cf2555a7390e0826145f702206fbc27d8505b9eb38909e59d6024f1e7fb9bb757e8ac308b37acd2672c2b889d014c6952210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817982102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee52102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f953aeffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac00000000";
/// The P2WSH input signed with key 2 only.
const P2WSH_SIGNED_BY_TWO: &str = "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac04004730440220116b3924e4b003491f30bd434b5dda3971103c0e0e9265cc565d780676965b00022065caab77decd3a817527d42189133bb7ac20a1a6f2f865da2828b7e72fe8bfd301006952210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817982102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee52102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f953ae00000000";
/// That input signed again with key 3, the witness script not given.
const P2WSH_THEN_SIGNED_BY_THREE: &str = "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac04004730440220116b3924e4b003491f30bd434b5dda3971103c0e0e9265cc565d780676965b00022065caab77decd3a817527d42189133bb7ac20a1a6f2f865da2828b7e72fe8bfd301473044022009c571ec56689e7e9dd41a83c61859c511e4df5a8dbfa86d0e0f1f7bd9e0ab6602205c53c7ce4fbee761322dce0f5d8bc0aff533119b6243dd1405ef9310b1ed806f016952210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817982102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee52102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f953ae00000000";

/// `bitcoin2050-tx <transaction> set=privatekeys:… set=prevtxs:… sign=ALL`: the hex printed, the
/// line feed taken off.
fn signed(
    transaction: &str,
    keys: &[&str],
    script_pubkey: &str,
    redeem_script: Option<&str>,
) -> String {
    let quoted_keys: Vec<String> = keys.iter().map(|key| format!("\"{key}\"")).collect();
    let keys_register = format!("set=privatekeys:[{}]", quoted_keys.join(","));
    let redeem_member = redeem_script.map_or_else(String::new, |script| {
        format!(",\"redeemScript\":\"{script}\"")
    });
    let previous_register = format!(
        "set=prevtxs:[{{\"txid\":\"{FUNDING_TXID}\",\"vout\":0,\"scriptPubKey\":\"{script_pubkey}\"{redeem_member},\"amount\":1}}]"
    );
    let words: Vec<Vec<u8>> = [transaction, &keys_register, &previous_register, "sign=ALL"]
        .iter()
        .map(|word| word.as_bytes().to_vec())
        .collect();
    let mut stdin = Cursor::new(Vec::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut environment = TxToolEnvironment {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let exit_code = run(&words, &mut environment);
    assert_eq!(exit_code, 0, "{}", String::from_utf8_lossy(&stderr));
    String::from_utf8(stdout).unwrap().trim_end().to_owned()
}

/// Key 3's signature is read back from the scriptSig, the redeem script too: key 1 adds its
/// signature before it, in the keys' order.
#[test]
fn passing_a_partial_p2sh_multisig_is_completed_by_the_missing_key() {
    let partial = signed(
        UNSIGNED,
        &[KEY_THREE_WIF],
        TWO_OF_THREE_P2SH,
        Some(TWO_OF_THREE),
    );
    assert_eq!(partial, P2SH_SIGNED_BY_THREE);
    let complete = signed(&partial, &[KEY_ONE_WIF], TWO_OF_THREE_P2SH, None);
    assert_eq!(complete, P2SH_THEN_SIGNED_BY_ONE);
}

/// The witness script is read back from the witness, and key 2's signature with it.
#[test]
fn inverse_a_partial_p2wsh_multisig_is_completed_without_its_witness_script() {
    let partial = signed(
        UNSIGNED,
        &[KEY_TWO_WIF],
        TWO_OF_THREE_P2WSH,
        Some(TWO_OF_THREE),
    );
    assert_eq!(partial, P2WSH_SIGNED_BY_TWO);
    let complete = signed(&partial, &[KEY_THREE_WIF], TWO_OF_THREE_P2WSH, None);
    assert_eq!(complete, P2WSH_THEN_SIGNED_BY_THREE);
}

/// Without a key, a partially signed input keeps what it carries.
#[test]
fn neutral_signing_a_partial_input_without_keys_keeps_its_signatures() {
    let again = signed(P2WSH_SIGNED_BY_TWO, &[], TWO_OF_THREE_P2WSH, None);
    assert_eq!(again, P2WSH_SIGNED_BY_TWO);
    let complete_again = signed(
        P2SH_THEN_SIGNED_BY_ONE,
        &[KEY_TWO_WIF],
        TWO_OF_THREE_P2SH,
        None,
    );
    assert_eq!(complete_again, P2SH_THEN_SIGNED_BY_ONE);
}

/// A pay-to-pubkey-hash input whose scriptSig is not a signature, and no key
#[test]
fn breaking_an_unsignable_input_loses_what_is_not_a_signature() {
    let with_op_true = UNSIGNED.replace("0000000000ffffffff", "000000000151ffffffff");
    let pay_to_key_one = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";
    let outcome = signed(&with_op_true, &[], pay_to_key_one, None);
    assert_eq!(outcome, UNSIGNED);
}

/// The stack a scriptSig leaves is that of its pushes.
#[test]
fn derived_a_script_signatures_stack_is_its_pushes() {
    let pushes = [0x00, 0x4f, 0x51, 0x60, 0x02, 0xab, 0xcd, 0x4c, 0x01, 0xef];
    let stack = pushes_before_a_failure(&pushes);
    assert_eq!(
        stack,
        vec![
            vec![],
            vec![0x81],
            vec![1],
            vec![16],
            vec![0xab, 0xcd],
            vec![0xef]
        ]
    );
    assert_eq!(pushes_before_a_failure(&[0x51, 0x76, 0x51]), vec![vec![1]]);
    let mut oversized = vec![0x4d, 0x09, 0x02];
    oversized.extend(std::iter::repeat_n(0_u8, 521));
    assert_eq!(pushes_before_a_failure(&oversized), Vec::<Vec<u8>>::new());
    assert_eq!(
        pushes_before_a_failure(&[0x02, 0xab]),
        Vec::<Vec<u8>>::new()
    );
}
