//! Tests of the Miniscript satisfaction, in the five families.

use std::io::Cursor;

use super::is_public_key_encoding;
use crate::rpc::json::{decode_hex, hex_string};
use crate::tools::tx_tool::{TxToolEnvironment, run};
use crate::wallet::hashes::sha256;

/// Keys 1, 2 and 3 (WIF, mainnet).
const KEY_ONE_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
const KEY_TWO_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74NMTptX4";
const KEY_THREE_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU74sHUHy8S";
const FUNDING_TXID: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// One command line and what it prints.
struct KnownCase {
    name: &'static str,
    witness_script: &'static str,
    keys: &'static [&'static str],
    lock_time: u32,
    sequence: u32,
    signed: &'static str,
}

const KNOWN_CASES: [KnownCase; 20] = [
    KnownCase {
        name: "and_v_both",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac",
        keys: &[KEY_ONE_WIF, KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0347304402203d37dd821d2ac9ecbaef4dc258d6aa0dee6ea23f111ad00470acb18c8184a2ce02200ec18678f2be000cc02513b22b2c79a70ece6dee7a90330cbd82a85d51fe7088014730440220391aa6f40b33b363deb0ca23305cc11d7685e011de0399cb11fb66f1dec9b9ab0220224c99d7666fbf065e04227a2f49ef955edf3fc0c9466cc68f490dc25abe1be70146210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac00000000",
    },
    KnownCase {
        name: "and_v_missing",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac",
        keys: &[KEY_ONE_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0146210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac00000000",
    },
    KnownCase {
        name: "or_d_key",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7364029000b268",
        keys: &[KEY_ONE_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac02473044022053c7d7e85b076fd6ec9bd2439370c937809cf8a5bec63aa7ec3dbc72832ba06f0220434874ef6e552c465031b0366da6615f7b5f9b6ec74e028172020fc2b1b40744012a210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7364029000b26800000000",
    },
    KnownCase {
        name: "or_d_older_only",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7364029000b268",
        keys: &[],
        lock_time: 0,
        sequence: 144,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000900000000180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac012a210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7364029000b26800000000",
    },
    KnownCase {
        name: "thresh_one_three",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7c2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac937c2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac935287",
        keys: &[KEY_ONE_WIF, KEY_THREE_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac04473044022067ad94d610397ac07d9593d67c14a9cfa8c57cd14dd5963edc75a73aa63f334702203f84040eb286b7aba7ec2dbac27fb9242bbd3d49c8ea53857729755f79ecb11a010047304402204b86b3f78e020b3b61bb999f332b2b51ae5973093f6e8d3b6cdd4b000efecf5e02203cafd58b7572cb2b9fe65bb33e8af8d88e6b5db951452514bae6269fa9923e55016f210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7c2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac937c2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac93528700000000",
    },
    KnownCase {
        name: "thresh_all",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7c2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac937c2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac935287",
        keys: &[KEY_ONE_WIF, KEY_TWO_WIF, KEY_THREE_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac04473044022067ad94d610397ac07d9593d67c14a9cfa8c57cd14dd5963edc75a73aa63f334702203f84040eb286b7aba7ec2dbac27fb9242bbd3d49c8ea53857729755f79ecb11a0147304402200fb2ff87213196bd1aea9daad4d6bce68f185fb91a5ce43cf63c74fc749dd3a3022075bc08db146c6efa09e9778af23db8c308f6de0cf6990bcbfc2a0083dc4e1c7101006f210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7c2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac937c2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac93528700000000",
    },
    KnownCase {
        name: "or_i_right",
        witness_script: "63210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac672102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac68",
        keys: &[KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0347304402207edecd6c8774c0784c542944c02b3129ad642725ee9fc8029fec7d54e3abb86a02202f619d7c9611e1f73b078b8a9b3a79ec9dab67b9f805424334478c4a946f9cfc01004963210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac672102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac6800000000",
    },
    KnownCase {
        name: "or_i_both",
        witness_script: "63210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac672102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac68",
        keys: &[KEY_ONE_WIF, KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0347304402207edecd6c8774c0784c542944c02b3129ad642725ee9fc8029fec7d54e3abb86a02202f619d7c9611e1f73b078b8a9b3a79ec9dab67b9f805424334478c4a946f9cfc01004963210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac672102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac6800000000",
    },
    KnownCase {
        name: "andor_xy",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac642102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac672102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac68",
        keys: &[KEY_ONE_WIF, KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac03473044022002ec010e30d20531631db782d676175c624fe0f8a39d92c63f5aa9f19a6a25ae022006c8e798cbf8acf83de19f2300d5d1186b571789c7c10e62a565a4904c03ac2301473044022065e65316de1644aaec79a483dbaccf508f3bd373bdee92adf9c8d7acebaf1f6902207d407b116272a2ffe7fecd80a5d3b1cf08a05a2c138d83a8fc2ea988fd1a25b0016c210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac642102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac672102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac6800000000",
    },
    KnownCase {
        name: "andor_z",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac642102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac672102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac68",
        keys: &[KEY_THREE_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0347304402207419ae7b691f2046dc59e97aa018405d81e06be44cbc1560d1de810b35f9b4720220527caf8295de8f269e69d219fbc323892e4a6cd01d85d615f6361054874bc24e01006c210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac642102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac672102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac6800000000",
    },
    KnownCase {
        name: "after_met",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad0164b1",
        keys: &[KEY_ONE_WIF],
        lock_time: 100,
        sequence: 4_294_967_294,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000feffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0247304402207790cf063fb5154a145e72e6c63ab508d73d3a3cfc3954d676d81869e97728aa022016d1951169a214e2ea44df745f1815c0521b7ae52529b37e4115d88d4ecbd5da0126210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad0164b164000000",
    },
    KnownCase {
        name: "after_unmet",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad0164b1",
        keys: &[KEY_ONE_WIF],
        lock_time: 99,
        sequence: 4_294_967_294,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000feffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0126210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad0164b163000000",
    },
    KnownCase {
        name: "multi_in_and_v",
        witness_script: "51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817982102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee552af2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac",
        keys: &[KEY_TWO_WIF, KEY_THREE_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0447304402206a278f08a5945464dc92d6f368d88854edfc2c7597905761881d0817016ef193022070fa49e5295593aaf8842782f21bbcd0009a13a377ea57b97eedbd6e28917f1b010047304402202d473592adbf5cbfdf5779087f0bae3fea5f06fa6d86b689b9f52d3c6c53b97e022065d46fd62c1ebad1f7a2f9417c79753b44b899bdb43fe195a28dc9fc0d49bda5016a51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817982102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee552af2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac00000000",
    },
    KnownCase {
        name: "pkh_and_pk",
        witness_script: "76a914751e76e8199196d454941c45d1b3a323f1433bd688ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac",
        keys: &[KEY_ONE_WIF, KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac044730440220391a9f9941f85b6671b583b24b4c71df32d20e409eacde9d6724bd267b2285e402200a578f72a700a08a13ca93bfb91dfbad2d86fa0547c48e1e11657b25b183b7ad0147304402201a7fbe59c60a307cfae56ca2c2c4023db3f0bd6798ce247e383cd6599a14b79a02202b7ced22d9ae37ed4e32553a6c75caf09cb469fffc411059f4d97a8eb23f2abe01210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817983c76a914751e76e8199196d454941c45d1b3a323f1433bd688ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac00000000",
    },
    KnownCase {
        name: "sha256_no_preimage",
        witness_script: "82012088a820000000000000000000000000000000000000000000000000000000000000000088210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac",
        keys: &[KEY_ONE_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac014a82012088a820000000000000000000000000000000000000000000000000000000000000000088210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac00000000",
    },
    KnownCase {
        name: "not_miniscript",
        witness_script: "5175210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac",
        keys: &[KEY_ONE_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac01255175210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac00000000",
    },
    KnownCase {
        name: "uncompressed_key_not_miniscript",
        witness_script: "410479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179879be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac",
        keys: &[KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0166410479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179879be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac00000000",
    },
    KnownCase {
        name: "or_b",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7c2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac9b",
        keys: &[KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac034730440220395b8739fb136422e187ecb844826646516c67d35c4b30cba215960bded9750c02207876b0a0f983120ef764941912b1df0af4d25a2269d60562d9c7e6c920568758010048210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7c2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac9b00000000",
    },
    KnownCase {
        name: "and_b",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7c2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac9a",
        keys: &[KEY_ONE_WIF, KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0347304402203f6fde89b842d7123773e7f85d25d5859d3603523f50ab7c661717049a99c01402206bce7bb779d60fc6717ad398eaa00e5c74174efa719e26bceff5074eb11be1610147304402200992225147f9c79b4e1cf167e72d0a2d48901c6b4d5c9ec68c9dcfc288aaeca5022024e82bff802efa06475c1a97503de5274b1a3531aba1d88648a1387884ce96f50148210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac7c2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac9a00000000",
    },
    KnownCase {
        name: "wrap_j_or_c",
        witness_script: "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac642102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ad68",
        keys: &[KEY_TWO_WIF],
        lock_time: 0,
        sequence: 4_294_967_295,
        signed: "02000000000101ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211000000000000ffffffff0180f0fa02000000001976a914759d6677091e973b9e9d99f19c68fbf43e3f05f988ac0148210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac642102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ad6800000000",
    },
];

fn known_case(name: &str) -> &'static KnownCase {
    KNOWN_CASES.iter().find(|case| case.name == name).unwrap()
}

/// `bitcoin2050-tx -create nversion=2 locktime=… in=…:0:… outaddr=… set=privatekeys:… set=prevtxs:…
/// sign=ALL`, the keys in `keys`' order: the hex printed.
fn signed_with(case: &KnownCase, keys: &[&str]) -> String {
    let script = decode_hex(case.witness_script).unwrap();
    let program = hex_string(&sha256(&script));
    let quoted_keys: Vec<String> = keys.iter().map(|key| format!("\"{key}\"")).collect();
    let words = [
        "-create".to_owned(),
        "nversion=2".to_owned(),
        format!("locktime={}", case.lock_time),
        format!("in={FUNDING_TXID}:0:{}", case.sequence),
        "outaddr=0.5:1BitcoinEaterAddressDontSendf59kuE".to_owned(),
        format!("set=privatekeys:[{}]", quoted_keys.join(",")),
        format!(
            "set=prevtxs:[{{\"txid\":\"{FUNDING_TXID}\",\"vout\":0,\"scriptPubKey\":\"0020{program}\",\"redeemScript\":\"{}\",\"amount\":1}}]",
            case.witness_script
        ),
        "sign=ALL".to_owned(),
    ];
    let words: Vec<Vec<u8>> = words.iter().map(|word| word.as_bytes().to_vec()).collect();
    let mut stdin = Cursor::new(Vec::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut environment = TxToolEnvironment {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let exit_code = run(&words, &mut environment);
    assert_eq!(
        exit_code,
        0,
        "{}: {}",
        case.name,
        String::from_utf8_lossy(&stderr)
    );
    String::from_utf8(stdout).unwrap().trim_end().to_owned()
}

fn assert_signed(names: &[&str]) {
    for name in names {
        let case = known_case(name);
        assert_eq!(signed_with(case, case.keys), case.signed, "{name}");
    }
}

/// Every fragment the signer meets, satisfied with the choice between branches.
#[test]
fn passing_satisfiable_scripts_are_signed() {
    assert_signed(&[
        "and_v_both",
        "or_d_key",
        "thresh_one_three",
        "thresh_all",
        "or_i_right",
        "or_i_both",
        "andor_xy",
        "andor_z",
        "after_met",
        "multi_in_and_v",
        "pkh_and_pk",
        "or_b",
        "and_b",
    ]);
}

/// A key missing, a lock not met, a preimage unknown, a satisfaction without any signature
#[test]
fn breaking_unsatisfiable_scripts_leave_the_witness_script_alone() {
    assert_signed(&[
        "and_v_missing",
        "or_d_older_only",
        "after_unmet",
        "sha256_no_preimage",
    ]);
}

/// A script that is not Miniscript (an `OP_DROP`, an uncompressed key, a `V` expression at the top)
/// is not signed.
#[test]
fn neutral_scripts_that_are_not_miniscript_are_not_signed() {
    assert_signed(&[
        "not_miniscript",
        "uncompressed_key_not_miniscript",
        "wrap_j_or_c",
    ]);
}

/// The keys' order in the register changes nothing.
#[test]
fn inverse_the_keys_order_does_not_change_the_witness() {
    let case = known_case("thresh_one_three");
    assert_eq!(
        signed_with(case, &[KEY_THREE_WIF, KEY_ONE_WIF]),
        case.signed
    );
}

/// A key is known by its first byte and its length.
#[test]
fn derived_public_keys_are_told_by_their_bytes() {
    assert!(is_public_key_encoding(&[0x02; 33]));
    assert!(!is_public_key_encoding(&[0x04; 33]));
    assert!(!is_public_key_encoding(&[0x02; 32]));
}
