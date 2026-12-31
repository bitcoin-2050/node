# The tables that nodes check themselves against

From [Bitcoin Core](https://github.com/bitcoin/bitcoin), at commit `f0de87f` (version 32.1). Values alone are taken from its tests, no code: the arguments, and the answer each must have.

| File | Source | SHA-256 |
| --- | --- | --- |
| `aggregate_keys.json` | the values written in `src/test/bip328_tests.cpp` | `e4ac003c5282101babbe0dff24fc5d0e9193b6cd54f4c4b46cdd8022a18c1701` |
| `amounts.json` | the values written in `src/test/rpc_tests.cpp` | `7b804b173e5d3138b6519df466b7758c598ce09acc7a3ef00c31d2a7bebbbeca` |
| `arguments_given.json` | the values written in `src/test/getarg_tests.cpp` | `9fe4465ee74b96b1d02bb7f551c399c00356d211e41ebacf445eb8914a1d5fe8` |
| `base_32.json` | the values written in `src/test/base32_tests.cpp` | `afc09c244ab57982dcec68701efbdadfde28d975725bb3baf04144ad8f63705b` |
| `base_64.json` | the values written in `src/test/base64_tests.cpp` | `00a06354186a07470e47dafedfdb6ce10d6ccea7273af114ac8ff10a58e95801` |
| `bech32.json` | the values written in `src/test/bech32_tests.cpp` | `eea515b8fe8d9d98c8582b4912532f5c009cd7d159042648bb2282356489c55e` |
| `data_formats.json` | the values written in `src/test/rest_tests.cpp` | `d9bc9ee9f14c9aad0578d15d44c5b75668f2b15c7fd8bd8b28e249b536c0eb35` |
| `described_payment.json` | the values written in `src/wallet/test/psbt_wallet_tests.cpp` | `83dd43c272ff608af3df20d7746cd288a21949210cdf438f6bc5eddb01c0b1f0` |
| `descriptors.json` | the values written in `src/test/descriptor_tests.cpp` | `f44a001c680316f644532c1336587ba8fc83acd85f51bb0a11ab4b8aa12d7db7` |
| `doubles.json` | the values written in `src/test/serfloat_tests.cpp` | `824fa8c921555bbf7d03197808fd61e553a59c7fcf058121b629e7243a3df797` |
| `extended_keys.json` | the values written in `src/test/bip32_tests.cpp` | `03ef3cac2f4a98662298b5dd74deed8dac241a5972937f0cfaa454a9a97d5f60` |
| `fee_fractions.json` | the values written in `src/test/feefrac_tests.cpp` | `bb58d8de9511ec9dafbb6db64e046efe1a9aaffc93f3c919533ca60937c3109a` |
| `hashes.json` | the values written in `src/test/crypto_tests.cpp` | `214ba48ac7b4a8a7ee9d9b4bba674268950d4621d92d96e4adf06e4faafd04f8` |
| `key_io_invalid.json` | `src/test/data/key_io_invalid.json`, unchanged | `c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d` |
| `key_io_valid.json` | `src/test/data/key_io_valid.json`, unchanged | `90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe` |
| `largest_input_weights.json` | the values written in `src/wallet/test/feebumper_tests.cpp` | `533e6258912863f097a98e5c497e8d2b3ddf4a81e77980df6d965c2be0350648` |
| `lock_times_of_payments.json` | the values written in `src/test/psbt_tests.cpp` | `6eda753a843a951459e1fd770e7b065e265699f79f471d17d479679fd51b9974` |
| `murmur_hash3.json` | the values written in `src/test/hash_tests.cpp` | `7d9770cda580b0baa362d3c8c0b2c33236d0e4faa12d48936f304af0bc4d48bd` |
| `network_addresses.json` | the values written in `src/test/netbase_tests.cpp` | `8a279f7fc0c4139355354300a7bdab01e9c5f3a0688178f888e925bde8194e8f` |
| `options_of_programs.json` | the values written in `src/test/argsman_tests.cpp` | `0e7ee877a18d470d01f4ce67f99adc5001c52ad05942ca0c08eb6b93e10ac603` |
| `peers_kept.json` | the values written in `src/test/net_peer_eviction_tests.cpp` | `321ef8ed1f0579425824ea140bfbe6b9e40431b580e7d1bdc2f151ff66162108` |
| `query_parameters.json` | the values written in `src/test/httpserver_tests.cpp` | `7b4f3343b41e0214c0166ad32ce2e6dc2da32e8ba9ded79d431ccb34810c7c75` |
| `rpc_bip67.json` | `test/functional/data/rpc_bip67.json`, unchanged | `00bf144e50dd8385fcd2d49d4deeda762af6d60920ea183a61ac606717adb065` |
| `rpc_decodescript.json` | `test/functional/data/rpc_decodescript.json`, unchanged | `98c4efe691650e0c063726fdf244142ee9af7aa13e90773b30fec5ebfa8b5316` |
| `rpc_getblockstats.json` | `test/functional/data/rpc_getblockstats.json`, unchanged | `97fa82aaf2e430e4d3e0cba71decc9438b8f87602015e4055ed241bbdb4e360a` |
| `rpc_psbt.json` | `test/functional/data/rpc_psbt.json`, unchanged | `ec2ad6233093ac84389af075157a60c6f341f9a760f3f8a63039034a19937075` |
| `script_texts.json` | the values written in `src/test/script_parse_tests.cpp` | `2d55feeb3ed98b858da4c72ed0e34b13a145c8b39bae2d7272bf7729716d6648` |
| `settings.json` | the values written in `src/test/settings_tests.cpp` | `a84e0bfc864940cdf996639e866866a0cf79fbe4b1b0ca6b945872da648f3a6e` |
| `shown_addresses.json` | the values written in `src/test/net_tests.cpp` | `ed06eda99d78517f8d214096e8c0d598b9a1ffaf989d487f1cbcbdde3bc3059c` |
| `siphash.json` | `src/test/data/siphash.json`, unchanged | `6cfe9214060bc70ccbb1710e9bcdb78c7d08a9403a5a0cd4b2a05803f814f478` |
| `taproot_depths.json` | the values written in `src/test/script_standard_tests.cpp` | `71036d1a63f56e4d527ec3a047bc921677c073a99a74a05f42575f86e99fcdd0` |
| `texts.json` | the values written in `src/test/util_tests.cpp` | `44249ef610ba41d057ff50fd583cc8eec4eae4f44f4754890651fd2db0f9e577` |
| `tor_replies.json` | the values written in `src/test/torcontrol_tests.cpp` | `9ae2749b797e31dd7388dcc5665c01a3cea7bdf2d82406be7180e1f0d849bba8` |
| `urls.json` | the values written in `src/test/common_url_tests.cpp` | `0c5f4c902abff712e45eff0b66a6139f488d427c44b5ce83dba8ec05008f3a47` |
| `univalue/` | the 55 files of `src/univalue/test`, unchanged; the three whose bytes are no text are named `.raw` | |

They are under the MIT license:

> The MIT License (MIT)
> 
> Copyright (c) 2009-2026 The Bitcoin Core developers Copyright (c) 2009-2026 Bitcoin Developers
> 
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
> 
> The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
> 
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
