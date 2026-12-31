//! The active chainstate's download as the background chainstate's lender.

mod support;

use std::thread;
use std::time::Duration;

use bitcoin2050::address_book::{AddressBook, StrangerDialing};
use bitcoin2050::block_download::{
    BatchRoom, DownloadError, DownloadOptions, HeaderChainBlocks, PoolDownload,
};
use bitcoin2050::block_rules::CheckedDownloadError;
use bitcoin2050::chain::ChainName;
use bitcoin2050::clock::Instant;
use bitcoin2050::header_rules::network_parameters_of;
use bitcoin2050::lent_blocks::LentBlocks;
use bitcoin2050::lent_download::LentDownload;
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050::peer_pool::{CandidateOrder, PeerId, PeerPool, PoolOptions};
use bitcoin2050::sync::{BLOCK_DOWNLOAD_WINDOW, BLOCK_TIMEOUT, REQUEST_GROUP_BLOCKS};
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};
use bitcoin2050_validation::chain::{BatchLimits, BatchSource};
use support::{PeerBehaviour, RegtestChain, serve};

/// The first block the active download fetches; the history is every block before it.
const ACTIVE_FIRST_HEIGHT: u32 = 60;
/// Batches of at most this many blocks.
const BLOCKS_PER_BATCH: usize = 10;
/// Batch memory large enough never to close a batch of the test chains.
const BATCH_MEMORY_BYTES: usize = 1 << 30;
/// How long a test waits before it judges the history's download stuck.
const HISTORY_PATIENCE: Duration = Duration::from_secs(60);
/// How long one wait for the pool's next event lasts while a test awaits a connection.
const PEER_WAIT: Duration = Duration::from_millis(50);

const BATCH_LIMITS: BatchLimits = BatchLimits {
    target_bytes: usize::MAX,
    max_blocks: BLOCKS_PER_BATCH,
};

/// A pool of one connection to the test peer at `address`.
fn pool_of(address: std::net::SocketAddr) -> PeerPool {
    let mut book = AddressBook::with_default_port(ChainName::Regtest.default_port())
        .with_stranger_dialing(StrangerDialing::Never);
    book.add_operator_address(address);
    let options = PoolOptions {
        chain: ChainName::Regtest,
        outbound_peers: std::num::NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(60),
        start_height: 0,
    };
    let mut pool = PeerPool::new(options, book, CandidateOrder::OperatorFirst);
    pool.fill_connections();
    pool
}

/// The header chain of `chain`, from its genesis block.
fn header_chain_of(chain: &RegtestChain) -> HeaderChain {
    let mut header_chain = HeaderChain::new(ChainName::Regtest.p2p_network());
    let mut headers = Vec::new();
    for bytes in chain.block_bytes().iter().skip(1) {
        headers.push(BlockHeader::decode(&mut ByteReader::new(bytes)).unwrap());
    }
    header_chain.append(&headers).unwrap();
    header_chain
}

/// The blocks of `header_chain` from `first_height` to `last_height`.
fn blocks_between(
    header_chain: &HeaderChain,
    first_height: u32,
    last_height: u32,
) -> HeaderChainBlocks<'_> {
    HeaderChainBlocks {
        chain: ChainName::Regtest,
        header_chain,
        network: network_parameters_of(ChainName::Regtest),
        first_height,
        block_count: usize::try_from(last_height - first_height + 1).unwrap(),
    }
}

fn download_options() -> DownloadOptions {
    DownloadOptions::new(BLOCK_DOWNLOAD_WINDOW, REQUEST_GROUP_BLOCKS, BLOCK_TIMEOUT)
}

/// The block hashes `download` hands over, batch after batch, and its failure if one came.
fn active_hashes(
    download: &mut PoolDownload<'_>,
) -> (Vec<BlockHash>, Option<CheckedDownloadError>) {
    let mut handed_over = Vec::new();
    while let Some(next) = download.next_batch() {
        match next {
            Ok(batch) => handed_over.extend_from_slice(batch.block_hashes()),
            Err(failure) => return (handed_over, Some(failure)),
        }
    }
    (handed_over, None)
}

/// The block hashes the borrower hands over, batch after batch, and its failure if one came.
fn borrowed_hashes(
    mut download: LentDownload<'_>,
) -> (Vec<BlockHash>, Option<CheckedDownloadError>) {
    let mut handed_over = Vec::new();
    while let Some(next) = download.next_batch() {
        match next {
            Ok(batch) => handed_over.extend_from_slice(batch.batch.block_hashes()),
            Err(failure) => return (handed_over, Some(failure)),
        }
    }
    (handed_over, None)
}

fn hashes_between(
    header_chain: &HeaderChain,
    first_height: u32,
    last_height: u32,
) -> Vec<BlockHash> {
    (first_height..=last_height)
        .map(|height| header_chain.hash_at(height).unwrap())
        .collect()
}

/// The active download fetches its blocks, then keeps tending its peer, lending its budget, until
/// the borrower of the history is done.
#[test]
fn passing_the_active_download_lends_its_peers_spare_budget_to_the_history() {
    let chain = RegtestChain::with_spends();
    let header_chain = header_chain_of(&chain);
    let tip_height = chain.tip_height();
    let (address, peer) = serve(&chain, PeerBehaviour::Honest);
    let mut pool = pool_of(address);
    let loan = LentBlocks::new();

    let (active, history) = thread::scope(|scope| {
        let history_blocks = blocks_between(&header_chain, 1, ACTIVE_FIRST_HEIGHT - 1);
        let borrower = LentDownload::along_header_chain(
            loan.clone(),
            history_blocks,
            BATCH_LIMITS,
            BatchRoom::of_memory(BATCH_MEMORY_BYTES),
        );
        let history = scope.spawn(move || borrowed_hashes(borrower));
        let active_blocks = blocks_between(&header_chain, ACTIVE_FIRST_HEIGHT, tip_height);
        let mut download = PoolDownload::along_header_chain(
            &mut pool,
            active_blocks,
            download_options(),
            BATCH_LIMITS,
        )
        .lending_to(loan.clone());
        let active = active_hashes(&mut download);
        let started = Instant::now();
        while !history.is_finished() {
            assert!(
                started.elapsed() < HISTORY_PATIENCE,
                "the history never came"
            );
            download.tend();
        }
        (active, history.join().unwrap())
    });
    drop(pool);
    let record = peer.join();

    assert_eq!(
        active,
        (
            hashes_between(&header_chain, ACTIVE_FIRST_HEIGHT, tip_height),
            None
        )
    );
    assert_eq!(
        history,
        (
            hashes_between(&header_chain, 1, ACTIVE_FIRST_HEIGHT - 1),
            None
        )
    );
    assert_eq!(
        record.sent_block_count,
        usize::try_from(tip_height).unwrap()
    );
}

/// A sender the borrower names, for a copy it refused, is left by the lender for that very cause,
/// as the active download leaves the senders of its own bad copies.
#[test]
fn breaking_a_sender_the_borrower_refused_is_left_for_its_cause() {
    let chain = RegtestChain::with_spends();
    let header_chain = header_chain_of(&chain);
    let tip_height = chain.tip_height();
    let (address, peer) = serve(&chain, PeerBehaviour::Honest);
    let mut pool = pool_of(address);
    let loan = LentBlocks::new();
    let cause = DropCause::Download(DownloadError::HeightOverflow);
    let sender = wait_for_peer(&mut pool);
    let mut download = PoolDownload::along_header_chain(
        &mut pool,
        blocks_between(&header_chain, ACTIVE_FIRST_HEIGHT, tip_height),
        download_options(),
        BATCH_LIMITS,
    )
    .lending_to(loan.clone());

    loan.refuse_sender(sender, cause.clone());
    let (_handed_over, failure) = active_hashes(&mut download);
    drop(download);

    assert!(matches!(
        failure,
        Some(CheckedDownloadError::Download(DownloadError::NoPeerLeft))
    ));
    let last_dropped = pool.dropped_peers().last().unwrap();
    assert_eq!(last_dropped.cause, cause);
    drop(pool);
    peer.join();
}

/// The pool's first connected peer, once it is connected.
fn wait_for_peer(pool: &mut PeerPool) -> PeerId {
    let started = Instant::now();
    loop {
        if let Some(connected) = pool.connected_outbound_peers().first().copied() {
            return connected;
        }
        assert!(started.elapsed() < HISTORY_PATIENCE, "no peer connected");
        // The pool bookkeeps every event itself: this loop only awaits the connection.
        let _event = pool.next_event(Instant::now() + PEER_WAIT);
    }
}

/// A loan nobody wants anything from changes nothing of the active download: the same blocks, the
/// same order, as without a loan.
#[test]
fn neutral_an_empty_loan_leaves_the_active_download_as_it_was() {
    let chain = RegtestChain::with_spends();
    let header_chain = header_chain_of(&chain);
    let tip_height = chain.tip_height();
    let mut handed_over_by_case = Vec::new();
    for loan in [None, Some(LentBlocks::new())] {
        let (address, peer) = serve(&chain, PeerBehaviour::Honest);
        let mut pool = pool_of(address);
        let mut download = PoolDownload::along_header_chain(
            &mut pool,
            blocks_between(&header_chain, 1, tip_height),
            download_options(),
            BATCH_LIMITS,
        );
        if let Some(lent) = loan {
            download = download.lending_to(lent);
        }
        handed_over_by_case.push(active_hashes(&mut download));
        drop(download);
        drop(pool);
        peer.join();
    }

    assert_eq!(handed_over_by_case[0], handed_over_by_case[1]);
    assert_eq!(
        handed_over_by_case[0],
        (hashes_between(&header_chain, 1, tip_height), None)
    );
}

/// The borrower's close, the other side of its wanting: once the loan is closed, the lender lends
/// nothing, and its peer sends only the active download's blocks.
#[test]
fn inverse_a_closed_loan_is_lent_nothing_and_the_peer_sends_only_the_active_blocks() {
    let chain = RegtestChain::with_spends();
    let header_chain = header_chain_of(&chain);
    let tip_height = chain.tip_height();
    let (address, peer) = serve(&chain, PeerBehaviour::Honest);
    let mut pool = pool_of(address);
    let loan = LentBlocks::new();
    loan.want(1, header_chain.hash_at(1).unwrap());
    loan.close();
    let mut download = PoolDownload::along_header_chain(
        &mut pool,
        blocks_between(&header_chain, ACTIVE_FIRST_HEIGHT, tip_height),
        download_options(),
        BATCH_LIMITS,
    )
    .lending_to(loan.clone());

    let active = active_hashes(&mut download);
    drop(download);
    drop(pool);
    let record = peer.join();

    assert_eq!(
        active,
        (
            hashes_between(&header_chain, ACTIVE_FIRST_HEIGHT, tip_height),
            None
        )
    );
    assert_eq!(
        record.sent_block_count,
        usize::try_from(tip_height - ACTIVE_FIRST_HEIGHT + 1).unwrap()
    );
}

/// The pool connected to the test peers at `addresses`.
fn pool_of_several(addresses: &[std::net::SocketAddr]) -> PeerPool {
    let mut book = AddressBook::with_default_port(ChainName::Regtest.default_port())
        .with_stranger_dialing(StrangerDialing::Never);
    for address in addresses {
        book.add_operator_address(*address);
    }
    let options = PoolOptions {
        chain: ChainName::Regtest,
        outbound_peers: std::num::NonZeroUsize::new(addresses.len()).unwrap(),
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(60),
        start_height: 0,
    };
    let mut pool = PeerPool::new(options, book, CandidateOrder::OperatorFirst);
    pool.fill_connections();
    pool
}

/// A peer keeps a historical block, every later one delivered: another peer is asked for it.
#[test]
fn breaking_a_peer_that_keeps_a_historical_block_does_not_stop_the_history() {
    const FIRST_HEIGHT_KEPT: u32 = 20;
    let chain = RegtestChain::with_spends();
    let header_chain = header_chain_of(&chain);
    let tip_height = chain.tip_height();
    let (silent_address, silent) = serve(&chain, PeerBehaviour::StopsAt(FIRST_HEIGHT_KEPT));
    let (honest_address, honest) = serve(&chain, PeerBehaviour::Honest);
    let mut pool = pool_of_several(&[silent_address, honest_address]);
    while pool.outbound_block_source_peers().len() < 2 {
        let _event = pool.next_event(Instant::now() + PEER_WAIT);
    }
    let loan = LentBlocks::new();
    let endless_patience = HISTORY_PATIENCE * 10;
    let options = DownloadOptions::new(
        BLOCK_DOWNLOAD_WINDOW,
        REQUEST_GROUP_BLOCKS,
        endless_patience,
    );

    let history = thread::scope(|scope| {
        let borrower = LentDownload::along_header_chain(
            loan.clone(),
            blocks_between(&header_chain, 1, tip_height - 1),
            BATCH_LIMITS,
            BatchRoom::of_memory(BATCH_MEMORY_BYTES),
        );
        let history = scope.spawn(move || borrowed_hashes(borrower));
        let mut download = PoolDownload::along_header_chain(
            &mut pool,
            blocks_between(&header_chain, tip_height, tip_height),
            options,
            BATCH_LIMITS,
        )
        .lending_to(loan.clone());
        let started = Instant::now();
        while !history.is_finished() {
            if started.elapsed() > HISTORY_PATIENCE {
                // The borrower then ends with an error, which fails the test below.
                loan.close();
            }
            download.tend();
        }
        history.join().unwrap()
    });
    let peers_left = pool.dropped_peers().len();
    drop(pool);
    silent.join();
    honest.join();

    assert_eq!(
        history,
        (hashes_between(&header_chain, 1, tip_height - 1), None)
    );
    assert_eq!(peers_left, 0, "nobody is left for a block asked elsewhere");
}
