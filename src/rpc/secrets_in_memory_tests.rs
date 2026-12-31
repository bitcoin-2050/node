//! What a call was given and what it showed are looked for in the whole memory of this program once it is answered: a passphrase, a private key, its text.
//! Nothing of them is left.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::thread;

use bitcoin2050_primitives::TransactionEncoding;
use zeroize::{Zeroize, Zeroizing, zeroize_stack};

use crate::chain::ChainName;
use crate::peer_pool::PeerEvent;
use crate::random::NodeRandom;
use crate::rpc::auth::RpcCredentials;
use crate::rpc::context::{RpcContext, regtest_chain_at_genesis};
use crate::rpc::http::{HttpMethod, HttpRequest, HttpVersion};
use crate::rpc::json::{Json, hex_string};
use crate::rpc::script_display::descriptor_checksum;
use crate::rpc::server::{RestInterface, RpcServer, ServerSettings, answer_request};
use crate::rpc::table::MethodTable;
use crate::rpc::test_client::encode_base64;
use crate::script_signing::memory_search_test_support::Masked;
use crate::services::requests::{CoinLookup, LocalRequest};
use crate::wallet::context::WalletContext;
use crate::wallet::keys::PrivateKey;
use crate::wallet::keys::extended::ExtendedPrivateKey;
use crate::wallet::keys::secret_text::SecretText;
use crate::wallet::model::test_support::{foreign_script, payment};
use crate::wallet::options::WalletOptions;
use crate::wallet::script::{pay_to_taproot, pay_to_witness_public_key_hash};

/// What a test itself may leave on the stack before the call.
const STACK_OF_A_TEST_BYTES: usize = 256 * 1024;
/// The start of a block given back to the system may be written over: what is looked for comes after it.
const SOUGHT_FROM: usize = 16;
/// The letters that every extended key of a chain starts with, and those of its chain code: what follows is of the private key.
const LETTERS_BEFORE_THE_KEY: usize = 80;
/// 32 bytes drawn, as many times as it takes for a passphrase that no other text of the program is as long as.
const DRAWS_OF_A_PASSPHRASE: usize = 16;
const PASSPHRASE_BYTES: usize = 32 * DRAWS_OF_A_PASSPHRASE;
const LONGEST_CALL_BYTES: usize = 4_096;
const LONGEST_REPLY_BYTES: usize = 64 * 1024;
const NO_ERROR: &str = "\"error\":null";

/// A node that answers calls on a port of its own, its wallets in a folder of its own.
struct AnsweringNode {
    server: Option<RpcServer>,
    directory: PathBuf,
}

impl Drop for AnsweringNode {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.stop();
        }
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

/// What the node says of the coins that a call asks for: it has none of them.
fn know_no_coin(events: &mpsc::Receiver<PeerEvent>) {
    while let Ok(PeerEvent::Local(request)) = events.recv() {
        if let LocalRequest::CoinLookup(CoinLookup::Several { outpoints, reply }) = *request {
            reply.send(vec![None; outpoints.len()]).unwrap();
        }
    }
}

/// The body of a call.
type Call = Zeroizing<Vec<u8>>;

impl AnsweringNode {
    fn new(name: &str) -> AnsweringNode {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-shown-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        let options = WalletOptions {
            keypool_size: 2,
            ..WalletOptions::default()
        };
        let wallets = WalletContext::new(ChainName::Regtest, &directory, None, options).unwrap();
        let (events_sender, events) = mpsc::channel();
        let mut context = RpcContext::for_tests_on(regtest_chain_at_genesis(), events_sender);
        context.wallets = Some(Arc::new(wallets));
        let mut credentials = RpcCredentials::none();
        credentials.add_user_password("user", "pass").unwrap();
        // It ends with the server, which holds the other end.
        thread::spawn(move || know_no_coin(&events));
        let settings = ServerSettings::with_port(0, RestInterface::Disabled);
        let server = RpcServer::start(settings, credentials, Arc::new(context)).unwrap();
        AnsweringNode {
            server: Some(server),
            directory,
        }
    }

    /// Has `call` answered, and sees that the answer has `expected`. What this side of the connection had of both is wiped. The connection is still open:
    /// the thread that answered waits for the next call.
    fn answer(&self, call: Call, expected: &str) -> TcpStream {
        let mut client = self.send(&call);
        drop(call);
        let mut reply = Zeroizing::new(vec![0; LONGEST_REPLY_BYTES]);
        let mut read_bytes = 0;
        while !reply[..read_bytes].ends_with(b"}\n") {
            let more_bytes = client.read(&mut reply[read_bytes..]).unwrap();
            assert!(more_bytes > 0, "the node closed the connection");
            read_bytes += more_bytes;
        }
        let text = std::str::from_utf8(&reply[..read_bytes]).unwrap();
        assert!(text.contains(expected), "{expected} is not in {text}");
        client
    }

    fn send(&self, call: &[u8]) -> TcpStream {
        let address = self.server.as_ref().unwrap().local_address();
        let mut client = TcpStream::connect(address).unwrap();
        let head = format!(
            "POST / HTTP/1.1\r\nHost: node\r\nAuthorization: Basic {}\r\nContent-Length: {}\r\n\r\n",
            encode_base64(b"user:pass"),
            call.len()
        );
        client.write_all(head.as_bytes()).unwrap();
        client.write_all(call).unwrap();
        client
    }

    /// A wallet that `passphrase` opens.
    fn with_encrypted_wallet(name: &str, passphrase: &str) -> AnsweringNode {
        let node = AnsweringNode::new(name);
        let before = "\"w\",false,false,\"";
        node.answer(call("createwallet", before, passphrase, "\""), NO_ERROR);
        node
    }

    fn open(&self, passphrase: &str) {
        let opening = call("walletpassphrase", "\"", passphrase, "\",60");
        self.answer(opening, NO_ERROR);
    }

    fn lock(&self) {
        self.answer(call("walletlock", "", "", ""), NO_ERROR);
    }
}

/// The call of `method` whose parameters are `before`, `secret` and `after`.
fn call(method: &str, before: &str, secret: &str, after: &str) -> Call {
    let mut body = Zeroizing::new(Vec::with_capacity(LONGEST_CALL_BYTES));
    let start = r#"{"method":""#;
    let middle = r#"","params":["#;
    let end = r#"],"id":1}"#;
    for part in [start, method, middle, before, secret, after, end] {
        body.extend_from_slice(part.as_bytes());
    }
    body
}

fn drawn() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(NodeRandom::from_system().unwrap().next_32_bytes())
}

/// A long passphrase, and what it is looked for by.
#[inline(never)]
fn new_passphrase() -> (Masked, Zeroizing<String>) {
    let mut bytes = Zeroizing::new(Vec::with_capacity(PASSPHRASE_BYTES));
    for _ in 0..DRAWS_OF_A_PASSPHRASE {
        bytes.extend_from_slice(&drawn()[..]);
    }
    let passphrase = Zeroizing::new(hex_string(&bytes));
    let sought = Masked::starting(&passphrase.as_bytes()[PASSPHRASE_BYTES..]);
    (sought, passphrase)
}

/// A private key as it is looked for: by its bytes, by its text.
struct SoughtKey {
    bytes: Masked,
    text: Masked,
}

impl SoughtKey {
    /// At how many places its bytes and its text are.
    fn places(&self) -> [usize; 2] {
        [self.bytes.places_in_memory(), self.text.places_in_memory()]
    }

    /// The same once the thread that answered is done with them.
    fn places_left(&self) -> [usize; 2] {
        [
            self.bytes.places_once_settled(0),
            self.text.places_once_settled(0),
        ]
    }
}

/// A private key, and the text that a descriptor or a command has of it.
#[inline(never)]
fn new_private_key() -> (SoughtKey, SecretText) {
    let secret = drawn();
    let key = PrivateKey::from_bytes(&secret, true).unwrap();
    let text = key.to_wif(ChainName::Regtest);
    let sought = SoughtKey {
        bytes: Masked::starting(&secret[SOUGHT_FROM..]),
        text: Masked::starting(&text.as_bytes()[SOUGHT_FROM..]),
    };
    (sought, text)
}

/// A master key, and its text.
#[inline(never)]
fn new_master_key() -> (SoughtKey, SecretText) {
    let master = ExtendedPrivateKey::from_seed(&drawn()[..]).unwrap();
    let text = master.encode(ChainName::Regtest);
    let sought = SoughtKey {
        bytes: Masked::starting(&master.private_key.secret_bytes()[SOUGHT_FROM..]),
        text: Masked::starting(&text.as_bytes()[LETTERS_BEFORE_THE_KEY..]),
    };
    (sought, text)
}

/// Given by its place, then by its name, then with a name that the command does not have.
#[test]
fn breaking_a_passphrase_given_to_a_call_is_nowhere_once_it_is_answered() {
    let (sought, passphrase) = new_passphrase();
    let node = AnsweringNode::with_encrypted_wallet("passphrase", &passphrase);
    let named = |last_name: &str| {
        let parts = [
            r#"{"method":"walletpassphrase","params":{"passphrase":""#,
            &passphrase,
            r#"",""#,
            last_name,
            r#"":60},"id":1}"#,
        ];
        Zeroizing::new(parts.concat().into_bytes())
    };
    let calls = [named("timeout"), named("time")];

    node.open(&passphrase);
    node.lock();
    drop(passphrase);
    let to_come = calls.len();
    assert_eq!(sought.places_once_settled(to_come), to_come);
    let [by_name, misnamed] = calls;
    node.answer(by_name, NO_ERROR);
    node.lock();
    node.answer(misnamed, "Unknown named parameter time");

    assert_eq!(sought.places_once_settled(0), 0);
}

/// Has a call of `method` answered, to which a new private key is given between `before` and `after`, and looks for the key.
fn give_a_key(node: &AnsweringNode, method: &str, before: &str, after: &str, expected: &str) {
    let (sought, text) = new_private_key();
    let given = call(method, before, &text, after);
    drop(text);
    zeroize_stack::<STACK_OF_A_TEST_BYTES>();
    assert_eq!(sought.places(), [0, 1], "the call alone has it");

    let connection = node.answer(given, expected);

    assert_eq!(sought.places_left(), [0, 0], "{method} {before}");
    drop(connection);
}

#[test]
fn breaking_a_private_key_given_to_a_call_is_nowhere_once_it_is_answered() {
    let node = AnsweringNode::new("given-key");
    let after_the_key = "\",\"text\"";
    give_a_key(
        &node,
        "signmessagewithprivkey",
        "\"",
        after_the_key,
        NO_ERROR,
    );
    give_a_key(&node, "getdescriptorinfo", "\"wpkh(", ")\"", NO_ERROR);
}

/// The message says which key it could not read, or which words are no descriptor: the key is in them.
#[test]
fn breaking_a_private_key_that_an_error_repeats_is_nowhere_once_it_is_answered() {
    let node = AnsweringNode::new("repeated-key");
    let not_read = "wpkh(): key '";
    let no_function = "is not a valid descriptor function";
    give_a_key(&node, "getdescriptorinfo", "\"wpkh(", "x)\"", not_read);
    give_a_key(&node, "getdescriptorinfo", "\"nothing(", ")\"", no_function);
}

/// Added to a wallet, shown by each command that shows it, and derived from; then the wallet is locked.
#[test]
fn breaking_a_private_key_that_a_wallet_showed_is_nowhere_once_it_is_locked() {
    let (_, passphrase) = new_passphrase();
    let node = AnsweringNode::with_encrypted_wallet("shown-key", &passphrase);
    let (sought, text) = new_master_key();
    let adding = call("addhdkey", "\"", &text, "\"");
    drop(text);
    zeroize_stack::<STACK_OF_A_TEST_BYTES>();
    assert_eq!(sought.places(), [0, 1], "the call alone has it");
    node.open(&passphrase);
    node.answer(adding, NO_ERROR);

    for (method, params) in [
        ("listdescriptors", "true"),
        ("gethdkeys", "{\"private\":true}"),
        ("derivehdkey", "\"m/0h\",{\"private\":true}"),
    ] {
        node.open(&passphrase);
        let connection = node.answer(call(method, params, "", ""), "tprv");
        node.lock();

        assert_eq!(sought.places_left(), [0, 0], "{method}");
        drop(connection);
    }
}

/// An import that is refused answers with a list: the error is in it, and repeats what was given.
#[test]
fn breaking_a_private_key_in_an_import_refused_is_nowhere_once_it_is_answered() {
    let (_, passphrase) = new_passphrase();
    let node = AnsweringNode::with_encrypted_wallet("refused-import", &passphrase);
    node.open(&passphrase);
    let (sought, text) = new_private_key();
    let descriptor = Zeroizing::new(["nothing(", &text, ")"].concat());
    drop(text);
    let checksum = format!(
        "#{}\",\"timestamp\":\"now\"}}]",
        descriptor_checksum(&descriptor)
    );
    let importing = call("importdescriptors", "[{\"desc\":\"", &descriptor, &checksum);
    drop(descriptor);
    zeroize_stack::<STACK_OF_A_TEST_BYTES>();
    assert_eq!(sought.places(), [0, 1], "the call alone has it");

    let connection = node.answer(importing, "is not a valid descriptor function");

    assert_eq!(sought.places_left(), [0, 0]);
    drop(connection);
}

/// A payment signed with a key that is given, a coin by its hash and a coin by its taproot output. The curve is handed copies of the key on the stack of the
/// thread that answers, which then waits: what follows in the call has written over them.
#[test]
fn breaking_a_private_key_that_signed_a_payment_is_nowhere_once_it_is_answered() {
    for is_taproot in [false, true] {
        let (sought, signing) = call_that_signs(is_taproot);
        zeroize_stack::<STACK_OF_A_TEST_BYTES>();
        assert_eq!(sought.places(), [0, 1], "the call alone has it");
        let (end_the_wait, wait) = mpsc::channel::<()>();
        let (tell, is_answered) = mpsc::channel();

        let worker = thread::spawn(move || {
            tell.send(answered_on_this_thread(signing)).unwrap();
            wait.recv().ok();
        });

        assert!(is_answered.recv().unwrap(), "the payment is not whole");
        assert_eq!(sought.places_left(), [0, 0], "taproot: {is_taproot}");
        drop(end_the_wait);
        worker.join().unwrap();
    }
}

/// Whether the call that signs, answered here, gives a payment that is whole. What it was given and what it gives are let go of.
#[inline(never)]
fn answered_on_this_thread(mut signing: Call) -> bool {
    let (events_sender, events) = mpsc::channel();
    let context = RpcContext::for_tests_on(regtest_chain_at_genesis(), events_sender);
    thread::spawn(move || know_no_coin(&events));
    let mut credentials = RpcCredentials::none();
    credentials.add_user_password("user", "pass").unwrap();
    let password = format!("Basic {}", encode_base64(b"user:pass"));
    let request = HttpRequest {
        method: HttpMethod::Post,
        target: "/".to_owned(),
        version: HttpVersion::ONE_ONE,
        headers: vec![("Authorization".to_owned(), password)],
        body: std::mem::take(&mut *signing),
    };
    let table = MethodTable::standard();
    let reply = answer_request(
        &context,
        &credentials,
        &table,
        RestInterface::Disabled,
        &request,
    );
    let text = String::from_utf8_lossy(&reply.body);
    text.contains("\"complete\":true")
}

/// The call that signs, with a new key, a payment of one coin that this key holds.
#[inline(never)]
fn call_that_signs(is_taproot: bool) -> (SoughtKey, Call) {
    let (sought, text) = new_private_key();
    let key = PrivateKey::from_wif(&text, ChainName::Regtest)
        .unwrap()
        .public_key();
    let script = if is_taproot {
        pay_to_taproot(&key.x_only())
    } else {
        pay_to_witness_public_key_hash(&key.key_id().0)
    };
    let transaction = payment(&[], &[(foreign_script(), 1_000)]);
    let place = transaction.inputs[0].previous_output;
    let before = format!(
        "\"{}\",[\"",
        hex_string(&transaction.encode(TransactionEncoding::WithWitness))
    );
    let after = format!(
        "\"],[{{\"txid\":\"{}\",\"vout\":{},\"scriptPubKey\":\"{}\",\"amount\":0.001}}]",
        place.txid.as_hash().to_display_hex(),
        place.output_index,
        hex_string(&script)
    );
    (
        sought,
        call("signrawtransactionwithkey", &before, &text, &after),
    )
}

/// The room of an answer moves as it grows, when something stands behind it: each place that it leaves is wiped.
#[test]
fn derived_an_answer_that_grows_leaves_no_copy_of_its_secret() {
    const FENCE_BYTES: [usize; 5] = [1 << 9, 1 << 10, 1 << 11, 1 << 12, 1 << 13];
    let (sought, passphrase) = new_passphrase();
    let ordinary = Json::Array(vec![Json::string(&"x".repeat(600)); 40]);
    let value = Json::Array(vec![
        ordinary.clone(),
        Json::Secret(SecretText::of_parts(&[&passphrase])),
        ordinary,
    ]);
    drop(passphrase);
    // Free places of each size, each of them between two that are not.
    let mut fences: Vec<Option<Vec<u8>>> = Vec::new();
    for size_bytes in FENCE_BYTES.into_iter().cycle().take(100) {
        fences.push(Some(vec![1; size_bytes]));
    }
    fences.iter_mut().step_by(2).for_each(|fence| *fence = None);

    let mut answer = value.to_answer("\n");
    assert_eq!(sought.places_in_memory(), 2, "the value and the answer");
    answer.zeroize();
    drop(value);

    assert_eq!(sought.places_in_memory(), 0);
}
