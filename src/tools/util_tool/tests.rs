//! Tests of `bitcoin2050-util`, in the five families.

use bitcoin2050_consensus::{U256, decode_compact};
use bitcoin2050_primitives::{BlockHeader, ByteReader};

use super::chain_params::signet_message_start;
use super::grind::grind_nonce;
use super::{UtilToolEnvironment, run};
use crate::chain::ChainName;
use crate::rpc::json::decode_hex;

struct Outcome {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

fn run_with(words: &[&str]) -> Outcome {
    let words: Vec<Vec<u8>> = words.iter().map(|word| word.as_bytes().to_vec()).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut environment = UtilToolEnvironment {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let exit_code = run(&words, &mut environment);
    Outcome {
        exit_code,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

/// Regtest's genesis header with its nonce set to 0.
const REGTEST_GENESIS_NONCE_ZERO: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2000000000";

/// The parameters of testnet4.
const KNOWN_TESTNET4: &str = r#"{
  "chain": "testnet4",
  "test_chain": true,
  "genesis": "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
  "subsidy_halving_interval": 210000,
  "pow": {
    "limit": "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "target_spacing": 600,
    "difficulty_retarget_interval": 2016,
    "mindiff_blocks": "bip94"
  },
  "net": {
    "default_port": 48333,
    "magic": "1c163f28",
    "dns_seeds": [
      "seed.testnet4.bitcoin.sprovoost.nl.",
      "seed.testnet4.wiz.biz."
    ]
  },
  "addresses": {
    "bech32_hrp": "tb"
  }
}
"#;

/// The parameters of regtest.
const KNOWN_REGTEST: &str = r#"{
  "chain": "regtest",
  "test_chain": true,
  "genesis": "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
  "subsidy_halving_interval": 150,
  "pow": {
    "limit": "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
  },
  "net": {
    "default_port": 18444,
    "magic": "fabfb5da",
    "dns_seeds": [
      "dummySeed.invalid."
    ]
  },
  "addresses": {
    "bech32_hrp": "bcrt"
  }
}
"#;

/// The parameters of a signet with a challenge of its own.
const KNOWN_SIGNET_CHALLENGE_51: &str = r#"{
  "chain": "signet",
  "test_chain": true,
  "genesis": "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
  "subsidy_halving_interval": 210000,
  "signet": {
    "challenge": "51"
  },
  "pow": {
    "limit": "00000377ae000000000000000000000000000000000000000000000000000000",
    "target_spacing": 600,
    "difficulty_retarget_interval": 2016,
    "mindiff_blocks": "no"
  },
  "net": {
    "default_port": 38333,
    "magic": "54d26fbd",
    "dns_seeds": [
    ]
  },
  "addresses": {
    "bech32_hrp": "tb"
  }
}
"#;

fn decoded_header(hex: &str) -> BlockHeader {
    let bytes = decode_hex(hex).unwrap();
    BlockHeader::decode(&mut ByteReader::new(&bytes)).unwrap()
}

fn meets_its_target(header: &BlockHeader) -> bool {
    let target = decode_compact(header.bits).value;
    U256::from_little_endian_bytes(*header.block_hash().as_hash().as_bytes()) <= target
}

#[test]
fn passing_getchainparams_answers_the_text() {
    for (chain, expected) in [
        ("testnet4", KNOWN_TESTNET4),
        ("signet", KNOWN_SIGNET_CHALLENGE_51),
    ] {
        let outcome = run_with(&[
            &format!("-chain={chain}"),
            "-signetchallenge=51",
            "getchainparams",
        ]);
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(outcome.stdout, expected, "{chain}");
        assert_eq!(outcome.stderr, "");
    }
}

#[test]
fn passing_grind_gives_the_header_with_a_nonce_that_meets_its_target() {
    let outcome = run_with(&["-regtest", "grind", REGTEST_GENESIS_NONCE_ZERO]);
    assert_eq!(outcome.exit_code, 0);
    let ground_hex = outcome.stdout.strip_suffix('\n').unwrap();
    let ground = decoded_header(ground_hex);
    let given = decoded_header(REGTEST_GENESIS_NONCE_ZERO);
    assert!(meets_its_target(&ground));
    assert_eq!(BlockHeader { nonce: 0, ..ground }, given);
}

/// The texts and exit codes for each refusal.
#[test]
fn breaking_each_refusal_gets_the_text_and_code() {
    let header_without_target = REGTEST_GENESIS_NONCE_ZERO.replace("ffff7f20", "00000000");
    let negative_target = REGTEST_GENESIS_NONCE_ZERO.replace("ffff7f20", "01008003");
    let overflowing_target = REGTEST_GENESIS_NONCE_ZERO.replace("ffff7f20", "010000ff");
    let short_header = &REGTEST_GENESIS_NONCE_ZERO[..158];
    let cases: [(&[&str], &str); 10] = [
        (&[], "Error: must specify a command\n"),
        (
            &["foo"],
            "Error parsing command line arguments: Invalid command 'foo'\n",
        ),
        (&["grind"], "Must specify block header to grind\n"),
        (
            &["grind", "00", "00"],
            "Must specify block header to grind\n",
        ),
        (&["grind", "0"], "Could not decode block header\n"),
        (&["grind", short_header], "Could not decode block header\n"),
        (
            &["grind", &header_without_target],
            "Could not satisfy difficulty target\n",
        ),
        (
            &["grind", &negative_target],
            "Could not satisfy difficulty target\n",
        ),
        (
            &["grind", &overflowing_target],
            "Could not satisfy difficulty target\n",
        ),
        (
            &["getchainparams", "x"],
            "getchainparams does not take arguments\n",
        ),
    ];
    for (words, message) in cases {
        let outcome = run_with(words);
        assert_eq!(outcome.exit_code, 1, "{words:?}");
        assert_eq!(outcome.stderr, message, "{words:?}");
        assert_eq!(outcome.stdout, "", "{words:?}");
    }
    let chain_error = run_with(&["-regtest", "-testactivationheight=x", "grind", "00"]);
    assert_eq!(
        chain_error.stderr,
        "Error: Invalid format (x) for -testactivationheight=name@height.\n"
    );
}

/// The help comes before the chain is checked and before the command runs: a command, even a wrong
/// chain option, changes nothing to it.
#[test]
fn neutral_the_help_ignores_the_command_and_the_chain_options() {
    let plain = run_with(&["-help"]);
    let with_more = run_with(&[
        "-regtest",
        "-testactivationheight=x",
        "-help",
        "grind",
        "00",
    ]);
    assert_eq!(plain.exit_code, 0);
    assert_eq!(with_more.exit_code, 0);
    assert_eq!(plain.stdout, with_more.stdout);
    assert!(plain.stdout.contains("\nUsage:  bitcoin2050-util [options] [command]\nor:     bitcoin2050-util [options] grind <hex-block-header>\n"));
    assert!(plain.stdout.contains("\nCommands:\n\n  getchainparams\n       Tell what this program knows of a chain\n\n  grind\n       Find the number that makes a header a block\n"));
}

/// Giving the default challenge is still giving one
#[test]
fn inverse_the_default_challenge_given_keeps_the_magic_and_drops_the_seeds() {
    let default_challenge = ChainName::Signet.parameters().signet_challenge().unwrap();
    assert_eq!(
        signet_message_start(default_challenge),
        ChainName::Signet.parameters().message_start()
    );
    let challenge_hex = crate::rpc::json::hex_string(default_challenge);
    let outcome = run_with(&[
        "-signet",
        &format!("-signetchallenge={challenge_hex}"),
        "getchainparams",
    ]);
    assert!(
        outcome
            .stdout
            .contains("\"magic\": \"0a03cf40\",\n    \"dns_seeds\": [\n    ]")
    );
}

#[test]
fn derived_the_other_chains_have_the_seeds_of_the_node() {
    let regtest = run_with(&["-regtest", "getchainparams"]).stdout;
    assert_eq!(regtest, KNOWN_REGTEST);
    let mainnet = run_with(&["getchainparams"]).stdout;
    assert!(mainnet.contains("\"seed.mainnet.achownodes.xyz.\"\n    ]"));
    assert!(mainnet.starts_with("{\n  \"chain\": \"main\",\n  \"test_chain\": false,"));
    let given = decoded_header(REGTEST_GENESIS_NONCE_ZERO);
    let mut smallest_nonce = 0_u32;
    while !meets_its_target(&BlockHeader {
        nonce: smallest_nonce,
        ..given
    }) {
        smallest_nonce += 1;
    }
    assert_eq!(grind_nonce(&given, 1), Some(smallest_nonce));
}

/// A directory of its own for the file of a chain, removed with the test.
struct ChainDirectory(std::path::PathBuf);

impl ChainDirectory {
    fn new(name: &str) -> ChainDirectory {
        let directory = crate::test_folders::own_folder()
            .join(format!("util-newchain-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        ChainDirectory(directory)
    }

    fn file(&self) -> String {
        self.0.join("our.chain").display().to_string()
    }
}

impl Drop for ChainDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// `newchain` with these options, for a chain quick to make.
fn run_newchain(file: &str, options: &[&str], name: &str) -> Outcome {
    let output = format!("-output={file}");
    let mut words = vec![
        output.as_str(),
        "-firstbits=2001ffff",
        "-secondsbetweenblocks=1",
        "-blocksbetweenadjustments=10",
    ];
    words.extend(options);
    words.extend(["newchain", name]);
    run_with(&words)
}

/// One command makes the chain; the next ones are in its answer.
#[test]
fn passing_newchain_writes_a_file_that_the_programs_follow() {
    let directory = ChainDirectory::new("written");
    let file = directory.file();

    let made = run_newchain(&file, &["-reward=12.5", "-port=21001"], "our-town");
    let shown = run_with(&[&format!("-chainfile={file}"), "getchainparams"]);

    assert_eq!((made.exit_code, made.stderr.as_str()), (0, ""));
    for part in [
        format!("bitcoin2050d -chainfile={file}\n"),
        format!("bitcoin2050-cli -chainfile={file} createwallet savings\n"),
        format!("bitcoin2050-cli -chainfile={file} -generate 1 100000\n"),
        "-addnode=<address>:21001".to_owned(),
        "Its coins are worth nothing".to_owned(),
    ] {
        assert!(made.stdout.contains(&part), "{part}: {}", made.stdout);
    }
    let text = std::fs::read_to_string(&file).unwrap();
    for line in ["name=our-town", "reward=12.50000000", "rpc_port=21000"] {
        assert!(
            text.lines().any(|written| written == line),
            "{line}: {text}"
        );
    }
    assert_eq!(shown.exit_code, 0, "{}", shown.stderr);
    assert!(shown.stdout.contains(r#""chain": "our-town""#));
    assert!(shown.stdout.contains(r#""bech32_hrp": "ourtown""#));
}

/// Each refusal says what is wrong, and leaves no file behind.
#[test]
fn breaking_a_chain_that_cannot_be_made_is_refused_and_leaves_no_file() {
    let directory = ChainDirectory::new("refused");
    let file = directory.file();
    let cases: [(&[&str], &str, &str); 7] = [
        (
            &[],
            "main",
            "`main` is the name of a chain that exists already\n",
        ),
        (
            &["-reward=seven"],
            "our-town",
            "-reward=seven: a number of coins is expected, 21 million at most, with eight decimals at most\n",
        ),
        (
            &["-blocksbetweenhalvings=0"],
            "our-town",
            "the reward is halved every zero blocks\n",
        ),
        (
            &["-port=8333"],
            "our-town",
            "the port 8333 is that of a chain that exists already\n",
        ),
        (
            &["-addressstart=bc"],
            "our-town",
            "addresses in `bc1…` are those of a chain that exists already\n",
        ),
        (
            &["-firstbits=1700ffff"],
            "our-town",
            "the first difficulty is so high that the first block alone would take hours: start lower, it adjusts by itself\n",
        ),
        (
            &[],
            "Our Town",
            "the name: from 1 to 20 small letters, digits and dashes are expected, the first one a letter\n",
        ),
    ];
    for (options, name, refusal) in cases {
        let outcome = run_newchain(&file, options, name);

        assert_eq!(outcome.exit_code, 1, "{options:?}");
        assert_eq!(outcome.stderr, refusal, "{options:?}");
        assert!(!std::path::Path::new(&file).exists(), "{options:?}");
    }
}

/// The file of a chain that lives is all it has: no command ever writes over it.
#[test]
fn neutral_a_file_already_there_is_left_as_it_is() {
    let directory = ChainDirectory::new("kept");
    let file = directory.file();
    std::fs::write(&file, "the only copy").unwrap();

    let outcome = run_newchain(&file, &[], "our-town");

    assert_eq!(outcome.exit_code, 1);
    assert_eq!(
        outcome.stderr,
        format!("{file} is there already: a chain keeps its file as long as it lives\n")
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "the only copy");
}

#[test]
fn breaking_the_words_of_newchain_in_another_order_are_refused() {
    let late_option = run_with(&["newchain", "our-town", "-reward=1"]);
    let no_name = run_with(&["newchain"]);
    let elsewhere = run_with(&["-reward=1", "getchainparams"]);

    assert_eq!(
        late_option.stderr,
        "-reward=1 comes too late: the options go before newchain, the name of the chain after it\n"
    );
    assert_eq!(
        no_name.stderr,
        "newchain takes one name, that of the chain\n"
    );
    assert_eq!(
        elsewhere.stderr,
        "The -reward option cannot be used with the 'getchainparams' command.\n"
    );
}
