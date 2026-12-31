//! What a peer, a client or an option can make the node spend.

mod support;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::clock::Instant;
use bitcoin2050::peer::{
    OutgoingMessage, PeerLink, PeerMessage, TransportChoice, write_until_closed,
};
use bitcoin2050::served_chain::{ActiveChainView, ServedChain};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::zmq::socket::{MAX_SUBSCRIBERS, PubSocket};
use bitcoin2050::zmq::zmtp::GREETING_BYTES;
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::message::{
    InventoryEntry, InventoryKind, InventoryList, NetworkMessage, PingNonce,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::constants::{
    COIN_SATS, MAX_BLOCK_WEIGHT_UNITS, MAX_MONEY_SATS, MAX_SCRIPT_SIZE_BYTES, WITNESS_SCALE_FACTOR,
};
use bitcoin2050_primitives::{BlockHeader, ByteReader};
use bitcoin2050_script::sigops::MAX_BLOCK_SIGOPS_COST;
use bitcoin2050_zmtp::{FrameKind, write_frame};
use support::{RegtestChain, TestDirectory};

/// The default `-maxsendbuffer`, in bytes: past it, the node stops answering a peer's `getdata`
/// until the peer has read.
const SEND_BUFFER_BYTES: usize = 1_000 * 1_000;
/// The most entries one `getdata` may carry.
const MAX_GETDATA_ENTRIES: usize = 50_000;
/// `getdata` messages of one entry each sent by the peer that never reads.
const UNREAD_GETDATA_COUNT: usize = 5_000;
/// How long the node's link reads the requests before the queue is weighed.
const READING_WINDOW: Duration = Duration::from_secs(10);

/// What the node holds for one peer at most while answering its `getdata` of blocks of
/// `block_size_bytes`.
fn getdata_backlog_bound_bytes(block_size_bytes: usize) -> usize {
    SEND_BUFFER_BYTES + block_size_bytes
}

/// A served chain of regtest's genesis block alone, stored in `directory`, the inventory entry that
/// asks for it with its witnesses, and the block's size.
fn stored_genesis(directory: &TestDirectory) -> (ServedChain, InventoryEntry, usize) {
    let chain = RegtestChain::new();
    let genesis_bytes = chain.block_bytes()[0].clone();
    let header = BlockHeader::decode(&mut ByteReader::new(&genesis_bytes)).unwrap();
    let block_hash = header.block_hash();
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    storage.add_header(0, header);
    let position = storage.store_block(&block_hash, &genesis_bytes, 1).unwrap();
    let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
    served.publish(ActiveChainView {
        heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
            &vec![header].into(),
        ),
        headers: vec![header].into(),
        positions: vec![Some(position)],
        active_tip_work: ChainWork::from_u128(1),
    });
    let entry = InventoryEntry {
        kind: InventoryKind::WITNESS_BLOCK,
        hash: *block_hash.as_hash(),
    };
    (served, entry, genesis_bytes.len())
}

fn payload_bytes_of(messages: &[NetworkMessage]) -> usize {
    messages
        .iter()
        .map(|message| message.to_frame().payload.len())
        .sum()
}

/// One `getdata` naming the same block 50,000 times is answered whole, every copy of the block held
/// in memory before the first is sent.
#[test]
fn breaking_one_getdata_naming_a_block_many_times_is_answered_within_the_send_buffer() {
    let directory = TestDirectory::new("getdata-one-message");
    let (served, entry, block_size_bytes) = stored_genesis(&directory);
    let entries = vec![entry; MAX_GETDATA_ENTRIES];

    let answers = served.answer_getdata(&entries, false).unwrap();

    let answered_bytes = payload_bytes_of(&answers);
    assert!(
        answered_bytes <= getdata_backlog_bound_bytes(block_size_bytes),
        "{} block messages, {answered_bytes} bytes held at once for one getdata",
        answers.len()
    );
}

/// A peer that sends `getdata` and never reads gets every answer queued for its writer, without
/// bound.
#[test]
fn breaking_a_peer_that_never_reads_gets_no_more_queued_than_the_send_buffer() {
    let directory = TestDirectory::new("getdata-unread");
    let (served, entry, block_size_bytes) = stored_genesis(&directory);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let node_address = listener.local_addr().unwrap();
    let mut requester = PeerLink::connect_with(
        node_address,
        Network::Regtest,
        Duration::from_secs(5),
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    let (stream, requester_address) = listener.accept().unwrap();
    let mut node_side = PeerLink::accept(
        stream,
        requester_address,
        Network::Regtest,
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    node_side.serve_from(served);
    let (writer_queue, queued) = mpsc::channel::<OutgoingMessage>();
    let _writer = node_side.hand_sending_to(writer_queue).unwrap();
    let request = NetworkMessage::GetData(InventoryList::new(vec![entry]).unwrap());
    // From a thread of its own: no system has to hold them all before the node reads.
    let (_test_is_over, over) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        let sent = (0..UNREAD_GETDATA_COUNT).try_for_each(|_| requester.send(&request));
        // The connection stays open until the test is over, which then tells it by hanging up.
        over.recv().ok();
        drop((sent, requester));
    });

    let window_end = Instant::now() + READING_WINDOW;
    while Instant::now() < window_end {
        node_side.receive_before(window_end).unwrap();
    }

    let queued_messages: Vec<NetworkMessage> =
        queued.try_iter().map(|outgoing| outgoing.message).collect();
    let queued_bytes = payload_bytes_of(&queued_messages);
    assert!(
        queued_bytes <= getdata_backlog_bound_bytes(block_size_bytes),
        "{} block messages, {queued_bytes} bytes queued for a peer that reads nothing",
        queued_messages.len()
    );
}

/// The node's side of a link to a requester over the loopback, serving `served`, its writer thread
/// started, and the requester's side.
fn served_link_pair(served: ServedChain) -> (PeerLink, PeerLink) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let node_address = listener.local_addr().unwrap();
    let requester = PeerLink::connect_with(
        node_address,
        Network::Regtest,
        Duration::from_secs(5),
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    let (stream, requester_address) = listener.accept().unwrap();
    let mut node_side = PeerLink::accept(
        stream,
        requester_address,
        Network::Regtest,
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    node_side.serve_from(served);
    let (writer_queue, queued) = mpsc::channel::<OutgoingMessage>();
    let writer = node_side.hand_sending_to(writer_queue).unwrap();
    std::thread::spawn(move || write_until_closed(writer, &queued));
    (node_side, requester)
}

/// Runs the node's side of a link until `stop` says so: it reads and answers.
fn serve_until_stopped(
    mut node_side: PeerLink,
    stop: mpsc::Receiver<()>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while stop.try_recv().is_err() {
            let slice_end = Instant::now() + SERVING_SLICE;
            if node_side.receive_before(slice_end).is_err() {
                return;
            }
        }
    })
}

/// How long the node's side reads before it looks whether to stop.
const SERVING_SLICE: Duration = Duration::from_millis(50);
/// How long a requester waits for all the blocks it asked for.
const DELIVERY_WAIT: Duration = Duration::from_secs(60);
/// Entries naming one block in the `getdata` of a requester that reads: past the send buffer many
/// times over, so that the answer pauses and resumes.
const READ_GETDATA_ENTRIES: usize = 10_000;

/// The block messages `requester` reads before `deadline`, at most `expected`.
fn blocks_read(requester: &mut PeerLink, expected: usize, deadline: Instant) -> usize {
    let mut block_count = 0;
    while block_count < expected && Instant::now() < deadline {
        if let Some(PeerMessage::Block(_)) = requester.receive_before(deadline).unwrap() {
            block_count += 1;
        }
    }
    block_count
}

/// A `getdata` of one block is answered with that block, whole.
#[test]
fn neutral_a_getdata_of_one_block_is_answered_with_that_block() {
    let directory = TestDirectory::new("getdata-one-block");
    let (served, entry, block_size_bytes) = stored_genesis(&directory);

    let answers = served.answer_getdata(&[entry], false).unwrap();

    assert_eq!(answers.len(), 1);
    assert_eq!(payload_bytes_of(&answers), block_size_bytes);
}

/// A requester that reads gets every block its `getdata` named, well past the send buffer, the
/// answers resuming as it reads.
#[test]
fn inverse_a_peer_that_reads_gets_every_block_it_asked_for() {
    let directory = TestDirectory::new("getdata-read");
    let (served, entry, _) = stored_genesis(&directory);
    let (node_side, mut requester) = served_link_pair(served);
    let (stop, stopped) = mpsc::channel();
    let serving = serve_until_stopped(node_side, stopped);
    let entries = vec![entry; READ_GETDATA_ENTRIES];

    requester
        .send(&NetworkMessage::GetData(
            InventoryList::new(entries).unwrap(),
        ))
        .unwrap();
    let block_count = blocks_read(
        &mut requester,
        READ_GETDATA_ENTRIES,
        Instant::now() + DELIVERY_WAIT,
    );

    stop.send(()).unwrap();
    serving.join().unwrap();
    assert_eq!(block_count, READ_GETDATA_ENTRIES);
}

/// How long the node's side reads in the test of the order of answers.
const ORDER_WINDOW: Duration = Duration::from_secs(2);

/// While a `getdata`'s entries wait for the peer to read, no later message of the peer is
/// processed: a `ping` sent behind them gets no `pong` before they are answered.
#[test]
fn derived_a_ping_behind_unanswered_getdata_waits_for_them() {
    let directory = TestDirectory::new("getdata-order");
    let (served, entry, _) = stored_genesis(&directory);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut requester = PeerLink::connect_with(
        listener.local_addr().unwrap(),
        Network::Regtest,
        Duration::from_secs(5),
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    let (stream, requester_address) = listener.accept().unwrap();
    let mut node_side = PeerLink::accept(
        stream,
        requester_address,
        Network::Regtest,
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    node_side.serve_from(served);
    let (writer_queue, queued) = mpsc::channel::<OutgoingMessage>();
    let _writer = node_side.hand_sending_to(writer_queue).unwrap();
    let entries = vec![entry; READ_GETDATA_ENTRIES];
    requester
        .send(&NetworkMessage::GetData(
            InventoryList::new(entries).unwrap(),
        ))
        .unwrap();
    requester.send(&NetworkMessage::Ping(PingNonce(1))).unwrap();

    let window_end = Instant::now() + ORDER_WINDOW;
    while Instant::now() < window_end {
        node_side.receive_before(window_end).unwrap();
    }

    let has_pong = queued
        .try_iter()
        .any(|outgoing| matches!(outgoing.message, NetworkMessage::Pong(_)));
    assert!(!has_pong, "a pong left before the getdata was answered");
}

/// The largest script a coin can hold and still be spent: `MAX_SCRIPT_SIZE`; a larger output is
/// unspendable and never enters the set.
const MAX_SPENDABLE_SCRIPT_BYTES: u64 = 10_000;

/// The coins cache counts every script by its own size.
#[test]
fn breaking_a_coin_with_the_largest_spendable_script_counts_at_least_its_script() {
    let script = vec![0x51_u8; usize::try_from(MAX_SPENDABLE_SCRIPT_BYTES).unwrap()];
    let one_coin = bitcoin2050::coins_cache::CoinsHeld {
        coin_count: 1,
        coins_peak: 1,
        script_heap_bytes: bitcoin2050_validation::prepared_set::estimated_script_heap_bytes(
            script.capacity(),
        ),
    };
    let one_coin_bytes = bitcoin2050::coins_cache::kept_coins_bytes(one_coin);

    assert!(
        one_coin_bytes >= MAX_SPENDABLE_SCRIPT_BYTES,
        "one coin of a {MAX_SPENDABLE_SCRIPT_BYTES}-byte script counted {one_coin_bytes} bytes"
    );
}

/// Connections opened past the subscriber limit in the ZMQ test.
const CONNECTIONS_PAST_THE_LIMIT: usize = 36;
/// The ZMQ test's high-water mark: any, nothing is published.
const TEST_HIGH_WATER_MARK: usize = 1_000;

/// A thread serves each connection accepted, and only that thread compares the subscribers with
/// `MAX_SUBSCRIBERS`. The newcomer takes the place of an older connection that subscribed to nothing,
/// whose thread must have ended by then: there are never more threads than places, however many come.
#[test]
fn breaking_connections_past_the_subscriber_limit_get_no_thread_of_their_own() {
    let loopback: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    let socket = PubSocket::bind(loopback, TEST_HIGH_WATER_MARK).unwrap();
    let connection_count = MAX_SUBSCRIBERS + CONNECTIONS_PAST_THE_LIMIT;

    // Silent connections, each evicting an older one past the limit: a thread is spawned for the
    // newcomer and the evicted one's is told to end.
    let mut connections = Vec::with_capacity(connection_count);
    for _ in 0..connection_count {
        connections.push(TcpStream::connect(socket.local_address().unwrap()).unwrap());
    }
    // The evicted threads end after their stream is shut: the peak is watched until they settle.
    let deadline = Instant::now() + THREADS_SETTLE;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }

    let peak = socket.peak_serving_threads();
    socket.stop();
    // Fewer would mean that nobody was served, and the limit not reached.
    assert_eq!(peak, MAX_SUBSCRIBERS);
}

/// How long the threads of evicted connections are given to end.
const THREADS_SETTLE: Duration = Duration::from_secs(3);

/// How long the test waits for a place given back to be taken by a new connection.
const PLACE_BACK_WAIT: Duration = Duration::from_secs(10);
/// How long a connection that should be refused is given to show a greeting.
const REFUSED_GREETING_WAIT: Duration = Duration::from_millis(500);

/// Whether the ZMQ socket greets a connection to `address` within `wait`.
fn is_greeted_within(address: SocketAddr, wait: Duration) -> bool {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(wait)).unwrap();
    let mut greeting = [0_u8; GREETING_BYTES];
    stream.read_exact(&mut greeting).is_ok()
}

/// Real subscribers (to every topic) hold every place: a newcomer cannot evict one, and is refused;
/// once a subscriber leaves, its place is given back and the newcomer is served.
#[test]
fn inverse_a_connection_closed_gives_its_place_back() {
    let loopback: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    let socket = PubSocket::bind(loopback, TEST_HIGH_WATER_MARK).unwrap();

    let mut held: Vec<TcpStream> = (0..MAX_SUBSCRIBERS)
        .map(|_| subscribe_to_every_topic(socket.local_address().unwrap()))
        .collect();
    // Every place is a real subscriber: none is silent, so none can be evicted.
    let full = Instant::now() + PLACE_BACK_WAIT;
    while socket.silent_places() != 0 || socket.taken_places() != MAX_SUBSCRIBERS {
        assert!(
            Instant::now() < full,
            "the subscribers did not fill every place"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let is_refused_when_full =
        !is_greeted_within(socket.local_address().unwrap(), REFUSED_GREETING_WAIT);

    held.pop().unwrap().shutdown(Shutdown::Both).unwrap();
    let deadline = Instant::now() + PLACE_BACK_WAIT;
    let mut is_served_again = false;
    while !is_served_again && Instant::now() < deadline {
        is_served_again = is_greeted_within(socket.local_address().unwrap(), REFUSED_GREETING_WAIT);
    }

    socket.stop();
    assert!(is_refused_when_full, "a newcomer evicted a real subscriber");
    assert!(
        is_served_again,
        "the place of the subscriber that left was not given back"
    );
}

/// A subscriber to every topic, past its handshake: it holds its place, for it is no longer silent.
fn subscribe_to_every_topic(address: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(&bitcoin2050_zmtp::greeting()).unwrap();
    let mut publisher_greeting = [0_u8; GREETING_BYTES];
    stream.read_exact(&mut publisher_greeting).unwrap();
    let mut ready = vec![5];
    ready.extend_from_slice(b"READY");
    ready.push(11);
    ready.extend_from_slice(b"Socket-Type");
    ready.extend_from_slice(&3_u32.to_be_bytes());
    ready.extend_from_slice(b"SUB");
    let mut frames = Vec::new();
    write_frame(&mut frames, FrameKind::Command, &ready);
    // ZMTP 3.0's subscription to every topic: one byte, 1, then no prefix.
    write_frame(&mut frames, FrameKind::LastMessagePart, &[1]);
    stream.write_all(&frames).unwrap();
    stream
}

/// The protocol constants that the libraries hold: a rule belongs in one place, and the node takes these from
/// them. Named here as the code names them: one that changes its name there does not compile here.
const CONSTANTS_OF_THE_LIBRARIES: [(&str, u64); 6] = [
    ("MAX_MONEY", MAX_MONEY_SATS.unsigned_abs()),
    ("COIN_SATS", COIN_SATS.unsigned_abs()),
    ("WITNESS_SCALE_FACTOR", WITNESS_SCALE_FACTOR),
    ("MAX_BLOCK_WEIGHT", MAX_BLOCK_WEIGHT_UNITS),
    ("MAX_BLOCK_SIGOPS", MAX_BLOCK_SIGOPS_COST),
    ("MAX_SCRIPT_SIZE", MAX_SCRIPT_SIZE_BYTES as u64),
];

/// Other ways to write one of them again.
const OTHER_WRITINGS: [&str; 5] = [
    "const SATS_PER_COIN",
    "const MAX_INVENTORY_ENTRIES",
    "2_100_000_000_000_000",
    "/ 100_000_000",
    "% 100_000_000",
];

/// Every `.rs` file under `directory`, recursively.
fn rust_files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in std::fs::read_dir(&current).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    files
}

/// The files of the program, those of its tests aside.
fn program_files() -> Vec<PathBuf> {
    let mut files = rust_files_under(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    files.retain(|path| !path.to_string_lossy().ends_with("tests.rs"));
    files
}

/// The places of `files` that hold `text`, the tests at the end of a file aside.
fn places_of(text: &str, files: &[PathBuf]) -> Vec<String> {
    let mut places = Vec::new();
    for file in files {
        let source = std::fs::read_to_string(file).unwrap();
        let program = source.lines().take_while(|line| *line != "mod tests {");
        for (line_index, line) in program.enumerate() {
            if line.contains(text) {
                places.push(format!("{}:{}", file.display(), line_index + 1));
            }
        }
    }
    places
}

/// The constants that the libraries hold are written nowhere else in the node, neither under their name nor as a bare
/// number.
#[test]
fn derived_each_protocol_constant_is_defined_once_in_the_node() {
    let files = program_files();
    let mut written_again = Vec::new();
    for (name, _) in CONSTANTS_OF_THE_LIBRARIES {
        written_again.extend(places_of(&format!("const {name}"), &files));
        assert_ne!(
            places_of(name, &files),
            Vec::<String>::new(),
            "{name}: no longer used"
        );
    }
    for writing in OTHER_WRITINGS {
        written_again.extend(places_of(writing, &files));
    }

    assert_eq!(written_again, Vec::<String>::new());
}

/// The start of the definition of the protocol limits that the node holds itself.
const LIMITS_OF_THE_NODE: [&str; 2] = ["const COINBASE_MATURITY", "const MAX_BLOCKS_IN_"];

#[test]
fn derived_each_other_protocol_limit_is_defined_once_in_the_node() {
    let files = program_files();
    for definition in LIMITS_OF_THE_NODE {
        let places = places_of(definition, &files);
        assert_eq!(places.len(), 1, "{definition}: {places:?}");
    }
}

/// The usual umask of a login shell: group and others may read what is created.
#[cfg(unix)]
const USUAL_UMASK: &str = "022";
/// The permission bits of the group and of the others.
#[cfg(unix)]
const GROUP_AND_OTHER_BITS: u32 = 0o077;

/// The node sets the umask to 0077 before anything else, so that its wallet files, dumps and logs
/// are its owner's only.
#[cfg(unix)]
#[test]
fn breaking_a_wallet_created_by_the_wallet_tool_is_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new("wallet-mode");
    let data_directory = format!("-datadir={}", directory.path.display());
    let outcome = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("umask {USUAL_UMASK} && exec \"$0\" \"$@\""))
        .arg(env!("CARGO_BIN_EXE_bitcoin2050-wallet"))
        .args([
            data_directory.as_str(),
            "-regtest",
            "-wallet=savings",
            "create",
        ])
        .output()
        .unwrap();
    assert!(outcome.status.success(), "{outcome:?}");

    let wallet_file = directory.path.join("regtest/savings/wallet.dat");
    let mode = std::fs::metadata(&wallet_file)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(
        mode & GROUP_AND_OTHER_BITS,
        0,
        "{} has mode {mode:o}",
        wallet_file.display()
    );
}

/// Runs `bitcoin2050-wallet` under the usual umask.
#[cfg(unix)]
fn run_wallet_tool_under_usual_umask(words: &[&str]) -> std::process::Output {
    Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("umask {USUAL_UMASK} && exec \"$0\" \"$@\""))
        .arg(env!("CARGO_BIN_EXE_bitcoin2050-wallet"))
        .args(words)
        .output()
        .unwrap()
}

/// Runs `bitcoin2050-wallet`: Windows has no umask.
#[cfg(windows)]
fn run_wallet_tool_under_usual_umask(words: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bitcoin2050-wallet"))
        .args(words)
        .output()
        .unwrap()
}

/// A dump holds every record, private keys included, and is its owner's only.
#[cfg(unix)]
#[test]
fn breaking_a_wallet_dump_is_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new("wallet-dump-mode");
    let data_directory = format!("-datadir={}", directory.path.display());
    let dump_path = directory.path.join("savings.dump");
    let dump_file = format!("-dumpfile={}", dump_path.display());
    let created = run_wallet_tool_under_usual_umask(&[
        data_directory.as_str(),
        "-regtest",
        "-wallet=savings",
        "create",
    ]);
    assert!(created.status.success(), "{created:?}");

    let dumped = run_wallet_tool_under_usual_umask(&[
        data_directory.as_str(),
        "-regtest",
        "-wallet=savings",
        dump_file.as_str(),
        "dump",
    ]);

    assert!(dumped.status.success(), "{dumped:?}");
    let mode = std::fs::metadata(&dump_path).unwrap().permissions().mode();
    assert_eq!(
        mode & GROUP_AND_OTHER_BITS,
        0,
        "{} has mode {mode:o}",
        dump_path.display()
    );
}

/// A file already at the dump's path is refused with the message and left as it was, never written
/// through.
#[test]
fn neutral_a_dump_onto_an_existing_file_leaves_it_untouched() {
    let directory = TestDirectory::new("wallet-dump-exists");
    let data_directory = format!("-datadir={}", directory.path.display());
    let dump_path = directory.path.join("savings.dump");
    let dump_file = format!("-dumpfile={}", dump_path.display());
    std::fs::write(&dump_path, b"kept").unwrap();
    let created = run_wallet_tool_under_usual_umask(&[
        data_directory.as_str(),
        "-regtest",
        "-wallet=savings",
        "create",
    ]);
    assert!(created.status.success(), "{created:?}");

    let dumped = run_wallet_tool_under_usual_umask(&[
        data_directory.as_str(),
        "-regtest",
        "-wallet=savings",
        dump_file.as_str(),
        "dump",
    ]);

    assert!(!dumped.status.success());
    let stderr = String::from_utf8_lossy(&dumped.stderr);
    assert!(
        stderr.contains(
            "already exists. If you are sure this is what you want, move it out of the way first."
        ),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&dump_path).unwrap(), b"kept");
}
