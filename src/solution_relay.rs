//! A block found here is announced by the thread that receives it. On a template of the node's own, its header, its coinbase
//! and its Merkle root are checked, a few microseconds, and every other rule was when the template was made; given whole, it is
//! too when the node knows each of its payments as checked. The follower then checks and connects it as any other block, when
//! its turn comes.
//!
//! One found on a block still being checked waits ([`WaitingBlock`]) until that one is the tip: the follower announces it at
//! that very moment, before anything else that the new tip asks of it. Never before, for a block on a wrong one is wrong.

use std::borrow::Cow;
use std::fmt;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderAncestry, HeaderContext, UnixTimeSeconds, check_header,
};
use bitcoin2050_p2p::message::{HeadersMessage, NetworkMessage};
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::block_rules::contextual_facts_along;
use crate::clock::Instant;
use crate::compact_block::{ReceivedTransaction, SentWhole, short_block_payload};
use crate::compact_relay::{
    COMPACT_BLOCK_COMMAND, bip152_message, compact_block_of_identified, random_compact_nonce,
};
use crate::follow::headers_ahead::what_follows;
use crate::header_rules::network_parameters_of;
use crate::logging::LogCategory;
use crate::mempool::service::SharedMempool;
use crate::mempool_runtime::unix_now_seconds;
use crate::mining::known_block::{BlockDoubt, PlaceOnTheTip, check_known_block};
use crate::mining::solution::{CoinbaseDoubt, Solution};
use crate::most_recent_block::MostRecentBlock;
use crate::peer::OutgoingMessage;
use crate::peer_pool::PeerId;
use crate::ready_peers::{FirstPush, FirstWord, ReadyPeer};
use crate::receipt_check::ReceivedCopy;
use crate::rpc::methods::mining::PublishedAncestry;
use crate::services::chain_view::{PublishedChain, TipReference};
use crate::services::requests::SubmitVerdict;
use crate::sync::log_announcement;
use crate::tip_announcement::Announcement;
use crate::work_ahead::LONGEST_CHECK;

/// A block announced before the follower knew of it.
#[derive(Debug)]
pub struct AnnouncedBlock {
    pub block_hash: BlockHash,
    pub height: u32,
    pub short_form: ShortFormSent,
    /// Who was given the short form.
    pub peers: Vec<PeerId>,
    /// Who was told by its header.
    pub told_by_header: Vec<PeerId>,
    /// Told once each short form is in its peer's socket.
    pub writes: Vec<Receiver<()>>,
}

impl AnnouncedBlock {
    /// How many peers were told, in either way, `after` the block was given: for the journal.
    #[must_use]
    pub fn told_text(&self, after: Duration) -> String {
        const MILLISECONDS_PER_SECOND: f64 = 1_000.0;
        let peer_count = self.peers.len().saturating_add(self.told_by_header.len());
        let peers = if peer_count == 1 { "peer" } else { "peers" };
        let after_ms = after.as_secs_f64() * MILLISECONDS_PER_SECOND;
        format!("told to {peer_count} {peers} after {after_ms:.3} ms")
    }
}

/// The short form of a block that the peers were given: whoever asks for it later is given the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortFormSent {
    pub nonce: u64,
    /// The places of the payments that were in it whole.
    pub sent_whole: Vec<usize>,
}

/// Why a block found here waits for its whole check: none says that the block is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAnnounced {
    /// On a signet, the coinbase holds a signature that the whole check alone looks at.
    OnASignet,
    /// The coinbase or the Merkle root is not what the template expects.
    Coinbase(CoinbaseDoubt),
    /// It was given whole, and something in it is not known to be checked.
    Whole(BlockDoubt),
    /// It does not extend the tip.
    NotOnTheTip,
    /// Its header breaks a rule: its proof of work, its difficulty, its time or its version.
    Header,
    /// The peers were told of another block at this height.
    NotTheFirst,
    /// The follower has not said whom to tell.
    NoPeerReady,
    /// The system gives no random number for the short ids.
    NoNonce,
}

impl fmt::Display for NotAnnounced {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            NotAnnounced::OnASignet => "the chain is a signet",
            NotAnnounced::Coinbase(doubt) => return write!(formatter, "{doubt}"),
            NotAnnounced::Whole(doubt) => return write!(formatter, "{doubt}"),
            NotAnnounced::NotOnTheTip => "it does not extend the tip",
            NotAnnounced::Header => "its header breaks a rule",
            NotAnnounced::NotTheFirst => "the peers were told of another block at this height",
            NotAnnounced::NoPeerReady => "the node does not know yet whom to tell",
            NotAnnounced::NoNonce => "the system gives no random number",
        };
        formatter.write_str(reason)
    }
}

/// A block found here, as it was given.
#[derive(Debug, Clone)]
pub enum FoundHere {
    /// By its header and its coinbase, on a work of the node's own.
    OnAWork(Box<Solution>),
    Whole(ReceivedCopy),
}

impl FoundHere {
    #[must_use]
    pub fn header(&self) -> &BlockHeader {
        match self {
            FoundHere::OnAWork(solution) => &solution.header,
            FoundHere::Whole(copy) => &copy.decoded.block().header,
        }
    }

    /// The whole block, put together if it was not given whole.
    #[must_use]
    pub fn into_copy(self) -> ReceivedCopy {
        match self {
            FoundHere::OnAWork(solution) => {
                ReceivedCopy::new(solution.block_bytes(), solution.identified_block())
            }
            FoundHere::Whole(copy) => copy,
        }
    }
}

/// Whether the payments of a block given whole can be looked up in the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentsToLookUp {
    /// The block under has still to leave it: a payment there may be of that block, or against it.
    NotYet,
    Now,
}

/// A block found here on one that is not the tip yet.
#[derive(Debug, Clone)]
pub struct WaitingBlock {
    pub found: FoundHere,
    /// When it was given.
    pub came_at: Instant,
}

impl WaitingBlock {
    /// Whether it can be announced now that `parent` is the tip.
    #[must_use]
    pub fn is_ready_on(&self, parent: &BlockHash, payments: PaymentsToLookUp) -> bool {
        let has_payments_to_look_up = match &self.found {
            // The node checked them when it made the work.
            FoundHere::OnAWork(_) => false,
            FoundHere::Whole(copy) => copy.decoded.block().transactions.len() > 1,
        };
        let is_answered = !has_payments_to_look_up || payments == PaymentsToLookUp::Now;
        self.found.header().previous_block_hash == *parent && is_answered
    }
}

/// Announces the blocks that waited for `parent`, which is the tip of `chain` now, and keeps each for the peers that ask for
/// it. `mempool` is given once `parent` has left it: before, a block given whole with payments goes on waiting.
#[must_use]
pub fn announce_those_that_waited(
    chain: &PublishedChain,
    parent: &BlockHash,
    mempool: Option<&SharedMempool>,
) -> Vec<AnnouncedBlock> {
    let payments = match mempool {
        Some(_) => PaymentsToLookUp::Now,
        None => PaymentsToLookUp::NotYet,
    };
    let mut told = Vec::new();
    for waiting in chain.ready_peers().take_waiting(parent, payments) {
        let WaitingBlock { found, came_at } = waiting;
        let block_hash = found.header().block_hash();
        match announce(chain, mempool, &found) {
            Ok(announced) => {
                let told_text = announced.told_text(came_at.elapsed());
                keep_for_the_peers(chain, &found.into_copy(), &announced.short_form);
                crate::log_info!(
                    "Block found here {block_hash}: {told_text}, as soon as the block under it was checked"
                );
                told.push(announced);
            }
            Err(reason) => crate::log_info!(
                "Block found here {block_hash}: not told as soon as the block under it was checked ({reason})"
            ),
        }
    }
    told
}

/// Announces `found`, on the tip of `chain`: its short form to the peers that wait for one, then its header to the others. A
/// block that any peer has the header of is asked for before the follower has connected it, and is given at once
/// ([`crate::most_recent_block::MostRecentBlockCache::get_found_here`]) as soon as [`keep_for_the_peers`] has it.
///
/// # Errors
///
/// [`NotAnnounced`]: the block is announced by the follower instead, after its whole check.
pub fn announce(
    chain: &PublishedChain,
    mempool: Option<&SharedMempool>,
    found: &FoundHere,
) -> Result<AnnouncedBlock, NotAnnounced> {
    if chain.chain().is_signet() {
        return Err(NotAnnounced::OnASignet);
    }
    let height = check_place(chain, found.header())?;
    let announced = match found {
        FoundHere::OnAWork(solution) => {
            solution.check_coinbase().map_err(NotAnnounced::Coinbase)?;
            tell(chain, height, &ShortForm::of_a_solution(solution))
        }
        FoundHere::Whole(copy) => {
            check_whole(chain, mempool, copy, height)?;
            let coinbase = coinbase_of(copy).ok_or(NotAnnounced::Whole(BlockDoubt::BreaksARule))?;
            tell(chain, height, &ShortForm::of_a_whole_block(copy, &coinbase))
        }
    }?;
    give_to_the_miners(chain, found.header(), height);
    Ok(announced)
}

/// The miners leave the tip for the block of `header`, at `height`, which the peers were just told of: what they work on is
/// followed already, and the follower may be long to read this block.
fn give_to_the_miners(chain: &PublishedChain, header: &BlockHeader, height: u32) {
    let block = TipReference {
        block_hash: header.block_hash(),
        height,
    };
    let ancestry = OnTheTip {
        chain,
        header,
        height,
    };
    let network = network_parameters_of(chain.chain());
    let given_until = Instant::now() + LONGEST_CHECK;
    if let Some(found) = what_follows(block, &ancestry, network, given_until) {
        chain.publish_block_found_here(header.previous_block_hash, found);
    }
}

/// The follower's `verdict` on the block `block_hash`, found here: whatever kept it from being the tip, even a fault of this copy
/// alone that marks no block invalid, the miners who were given it leave it at once.
pub fn leave_unless_accepted(
    chain: &PublishedChain,
    block_hash: &BlockHash,
    verdict: &SubmitVerdict,
) {
    if *verdict != SubmitVerdict::Accepted {
        chain.leave_block_found_here(block_hash);
    }
}

/// The active chain with one header more.
struct OnTheTip<'chain> {
    chain: &'chain PublishedChain,
    header: &'chain BlockHeader,
    height: u32,
}

impl HeaderAncestry for OnTheTip<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        if height.value() == self.height {
            return Some(AncestorHeader::from_header(self.header));
        }
        PublishedAncestry { chain: self.chain }.header_at(height)
    }
}

/// What the peers are first told of a block.
struct ShortForm<'block> {
    header: &'block BlockHeader,
    coinbase: &'block ReceivedTransaction,
    other_witness_ids: Cow<'block, [[u8; 32]]>,
    /// The payments that go whole with it, for few peers have them yet.
    sent_whole: Vec<SentWhole<'block>>,
}

impl<'block> ShortForm<'block> {
    fn of_a_solution(solution: &'block Solution) -> ShortForm<'block> {
        ShortForm {
            header: &solution.header,
            coinbase: &solution.coinbase,
            other_witness_ids: Cow::Borrowed(solution.work.witness_ids()),
            sent_whole: solution.work.sent_whole(),
        }
    }

    fn of_a_whole_block(
        copy: &'block ReceivedCopy,
        coinbase: &'block ReceivedTransaction,
    ) -> ShortForm<'block> {
        let others = copy.decoded.identifiers().get(1..).unwrap_or_default();
        let witness_ids = others.iter().map(|ids| *ids.wtxid.as_hash().as_bytes());
        ShortForm {
            header: &copy.decoded.block().header,
            coinbase,
            other_witness_ids: Cow::Owned(witness_ids.collect()),
            sent_whole: Vec::new(),
        }
    }
}

fn coinbase_of(copy: &ReceivedCopy) -> Option<ReceivedTransaction> {
    let coinbase = copy.decoded.block().transactions.first()?;
    Some(ReceivedTransaction::from_transaction(coinbase.clone()))
}

/// Whether each payment of a block given whole is known as checked, on the tip at `height` less one.
fn check_whole(
    chain: &PublishedChain,
    mempool: Option<&SharedMempool>,
    copy: &ReceivedCopy,
    height: u32,
) -> Result<(), NotAnnounced> {
    let network = network_parameters_of(chain.chain());
    let facts = contextual_facts_along(&PublishedAncestry { chain }, network, height)
        .map_err(|_unknown_ancestor| NotAnnounced::Whole(BlockDoubt::BreaksARule))?;
    let place = PlaceOnTheTip {
        chain: chain.chain(),
        height,
        facts,
    };
    let is_coinbase_alone = copy.decoded.block().transactions.len() == 1;
    // Read once the block under this one has left it: what it confirmed or made impossible is no payment to come.
    let held = mempool
        .filter(|_mempool| !is_coinbase_alone)
        .map(SharedMempool::read);
    check_known_block(copy, &place, held.as_deref()).map_err(NotAnnounced::Whole)
}

/// Tells the peers that wait for the block after the tip, if no other was told to them.
fn tell(
    chain: &PublishedChain,
    height: u32,
    block: &ShortForm<'_>,
) -> Result<AnnouncedBlock, NotAnnounced> {
    let nonce = random_compact_nonce().ok_or(NotAnnounced::NoNonce)?;
    let block_hash = block.header.block_hash();
    let parent = block.header.previous_block_hash;
    let ready_peers = match chain.ready_peers().claim(&parent, &block_hash) {
        FirstPush::ToPeers(ready_peers) => ready_peers,
        FirstPush::AlreadyMade => return Err(NotAnnounced::NotTheFirst),
        FirstPush::NotReady => return Err(NotAnnounced::NoPeerReady),
    };
    let payload = short_block_payload(
        block.header,
        nonce,
        block.coinbase,
        &block.other_witness_ids,
        &block.sent_whole,
    );
    let (peers, writes) = push(&ready_peers, &block_hash, &payload);
    let told_by_header = send_header(&ready_peers, block.header);
    let sent_whole = block.sent_whole.iter().map(|sent| sent.place).collect();
    Ok(AnnouncedBlock {
        block_hash,
        height,
        short_form: ShortFormSent { nonce, sent_whole },
        peers,
        told_by_header,
        writes,
    })
}

/// Keeps the block of `copy`, announced in `short_form`, for the peers that ask for it or lack some of its transactions: they
/// do, long before the follower has connected it.
pub fn keep_for_the_peers(chain: &PublishedChain, copy: &ReceivedCopy, short_form: &ShortFormSent) {
    let Some(recent) = chain.ready_peers().most_recent() else {
        return;
    };
    let block_hash = &copy.decoded.block().header.block_hash();
    let compact = compact_block_of_identified(&copy.decoded, short_form.nonce);
    let compact =
        compact.map(|compact| compact.with_sent_whole(sent_whole_of(copy, &short_form.sent_whole)));
    let kept =
        compact.map(|compact| MostRecentBlock::new(copy.bytes.clone(), &copy.decoded, compact));
    match kept {
        Some(Ok(kept)) => recent.replace_with_found_here(kept),
        // A block without a coinbase is none of ours.
        None => recent.give_up(block_hash),
        Some(Err(refusal)) => {
            recent.give_up(block_hash);
            crate::log_warning!("block {block_hash} not kept in memory: {refusal}");
        }
    }
}

/// The transactions that went whole with the announcement, as `copy` holds them: a peer that asks for the block after its
/// header is given the same ones.
fn sent_whole_of(copy: &ReceivedCopy, places: &[usize]) -> Vec<(usize, ReceivedTransaction)> {
    let transactions = &copy.decoded.block().transactions;
    places
        .iter()
        .filter_map(|place| {
            let transaction = transactions.get(*place)?.clone();
            Some((*place, ReceivedTransaction::from_transaction(transaction)))
        })
        .collect()
}

/// The header, where it stands: on the tip, with a proof of work; the height of its block.
fn check_place(chain: &PublishedChain, header: &BlockHeader) -> Result<u32, NotAnnounced> {
    let tip = chain
        .tip()
        .filter(|tip| tip.block_hash == header.previous_block_hash)
        .ok_or(NotAnnounced::NotOnTheTip)?;
    let ancestry = PublishedAncestry { chain };
    let context = HeaderContext {
        network: network_parameters_of(chain.chain()),
        parent_height: BlockHeight::new(tip.height),
        ancestry: &ancestry,
        current_time: UnixTimeSeconds::new(unix_now_seconds()),
    };
    check_header(header, &context).map_err(|_broken_rule| NotAnnounced::Header)?;
    tip.height.checked_add(1).ok_or(NotAnnounced::NotOnTheTip)
}

/// Those of `ready_peers` that are told by `first_word`.
fn told_by(ready_peers: &[ReadyPeer], first_word: FirstWord) -> impl Iterator<Item = &ReadyPeer> {
    ready_peers
        .iter()
        .filter(move |ready| ready.first_word == first_word)
}

/// Hands `payload` to the writer of each of `ready_peers` that waits for a block; those that took it, and what tells each write.
fn push(
    ready_peers: &[ReadyPeer],
    block_hash: &BlockHash,
    payload: &[u8],
) -> (Vec<PeerId>, Vec<Receiver<()>>) {
    let mut peers = Vec::with_capacity(ready_peers.len());
    let mut writes = Vec::with_capacity(ready_peers.len());
    for ready in told_by(ready_peers, FirstWord::ShortBlock) {
        let Ok(message) = bip152_message(COMPACT_BLOCK_COMMAND, payload.to_vec()) else {
            break;
        };
        let (writing, write) = channel();
        let outgoing = OutgoingMessage {
            message,
            writing: Some(writing),
        };
        // A peer that has just left needs no block.
        if ready.messages.push(outgoing).is_err() {
            continue;
        }
        crate::log_debug!(
            LogCategory::Net,
            "PeerManager::NewPoWValidBlock sending header-and-ids {block_hash} to peer={}",
            ready.peer.number()
        );
        peers.push(ready.peer);
        writes.push(write);
    }
    (peers, writes)
}

/// Hands `header` to the writer of each of `ready_peers` that did not ask for whole blocks at once; those that took it.
fn send_header(ready_peers: &[ReadyPeer], header: &BlockHeader) -> Vec<PeerId> {
    let mut peers = Vec::new();
    for ready in told_by(ready_peers, FirstWord::Header) {
        let headers = vec![*header];
        let Ok(message) = HeadersMessage::new(headers.clone()) else {
            break;
        };
        let outgoing = OutgoingMessage::new(NetworkMessage::Headers(message));
        // A peer that has just left needs no header.
        if ready.messages.push(outgoing).is_err() {
            continue;
        }
        log_announcement(&Announcement::Headers(headers), ready.peer);
        peers.push(ready.peer);
    }
    peers
}

/// Without any follower: all that is said here is said by the thread that has the block.
#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitcoin2050_block_template::coinbase::{build_coinbase, commit_to_witnesses};
    use bitcoin2050_block_template::units::Sats;
    use bitcoin2050_primitives::{BlockHash, Hash256, Transaction, TransactionEncoding, Witness};

    use super::*;
    use crate::chain::ChainName;
    use crate::compact_block::ReceivedTransaction;
    use crate::flow_control::SendQueue;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::mining::MiningService;
    use crate::mining::given_work::GivenWork;
    use crate::most_recent_block::MostRecentBlockCache;
    use crate::receipt_check::decode_submitted_block;
    use crate::rpc::context::chain_at_genesis;
    use crate::services::chain_view::{BlockBeingChecked, ChainEntry, MiningTip, WorkAheadUse};
    use crate::test_blocks::{genesis_hash, genesis_header, mined_block, spend_of_seed};

    const POOL_SCRIPT: [u8; 2] = [0x51, 0x51];
    /// The most significant byte of a hash that meets regtest's target.
    const LARGEST_FIRST_BYTE: u8 = 0x7f;

    /// Whether the hash of a header is under the target.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ProofOfWork {
        Done,
        Missing,
    }

    /// A chain at its genesis block, a work on it, one peer that waits for the next block and one that takes its header.
    struct Scene {
        chain: PublishedChain,
        work: Arc<GivenWork>,
        recent: MostRecentBlockCache,
        messages: Receiver<OutgoingMessage>,
        messages_by_header: Receiver<OutgoingMessage>,
    }

    impl Scene {
        fn on_chain(name: ChainName) -> Scene {
            let chain = chain_at_genesis(name);
            let mining = MiningService::at_genesis(ChainName::Regtest, None).unwrap();
            let recent = MostRecentBlockCache::new();
            let (sender, messages) = channel();
            let waiting = ReadyPeer {
                peer: PeerId::for_tests(1),
                first_word: FirstWord::ShortBlock,
                messages: SendQueue::new(sender),
            };
            let (sender_by_header, messages_by_header) = channel();
            let not_waiting = ReadyPeer {
                peer: PeerId::for_tests(2),
                first_word: FirstWord::Header,
                messages: SendQueue::new(sender_by_header),
            };
            let tip_hash = chain.tip().unwrap().block_hash;
            chain.ready_peers().keep_blocks_in(recent.clone());
            chain
                .ready_peers()
                .prepare(tip_hash, vec![not_waiting, waiting]);
            Scene {
                chain,
                work: mining.last_work().unwrap(),
                recent,
                messages,
                messages_by_header,
            }
        }

        fn solution(&self, proof_of_work: ProofOfWork) -> Solution {
            let template = self.work.template();
            let mut coinbase =
                build_coinbase(template.height, template.coinbase_value, &POOL_SCRIPT);
            commit_to_witnesses(&mut coinbase, template.witness_commitment_script.clone());
            let mut header = template.header;
            header.merkle_root = self.work.merkle_root_of(&coinbase.txid());
            work_on(&mut header, proof_of_work);
            Solution {
                work: Arc::clone(&self.work),
                header,
                coinbase: ReceivedTransaction::from_transaction(coinbase),
            }
        }

        fn tell(&self, solution: &Solution) -> Result<AnnouncedBlock, NotAnnounced> {
            let found = FoundHere::OnAWork(Box::new(solution.clone()));
            announce(&self.chain, None, &found)
        }

        fn is_somebody_told(&self) -> bool {
            let is_block_given = self.messages.try_recv().is_ok();
            let is_header_given = self.messages_by_header.try_recv().is_ok();
            is_block_given || is_header_given
        }
    }

    fn work_on(header: &mut BlockHeader, wanted: ProofOfWork) {
        let is_done = |hash: &BlockHash| hash.as_hash().as_bytes()[31] <= LARGEST_FIRST_BYTE;
        while is_done(&header.block_hash()) != (wanted == ProofOfWork::Done) {
            header.nonce += 1;
        }
    }

    #[test]
    fn passing_the_thread_that_has_the_block_tells_the_peers_itself() {
        let scene = Scene::on_chain(ChainName::Regtest);

        let announced = scene.tell(&scene.solution(ProofOfWork::Done)).unwrap();

        assert_eq!(announced.peers, [PeerId::for_tests(1)]);
        assert!(scene.is_somebody_told());
    }

    /// Each peer hears of the block once, in its own way.
    #[test]
    fn passing_a_peer_that_did_not_ask_for_blocks_is_given_the_header_and_nothing_else() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let solution = scene.solution(ProofOfWork::Done);

        let announced = scene.tell(&solution).unwrap();

        assert_eq!(announced.told_by_header, [PeerId::for_tests(2)]);
        let given: Vec<NetworkMessage> = scene
            .messages_by_header
            .try_iter()
            .map(|outgoing| outgoing.message)
            .collect();
        let expected = HeadersMessage::new(vec![solution.header]).unwrap();
        assert_eq!(given, [NetworkMessage::Headers(expected)]);
        assert_eq!(scene.messages.try_iter().count(), 1);
    }

    /// Each fault alone, before any good block: none of them is hidden by an announcement already made.
    #[test]
    fn breaking_a_block_with_any_fault_is_told_to_nobody_and_leaves_the_place_to_a_good_one() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let elsewhere = BlockHash::from_hash(Hash256::from_bytes([7; 32]));
        let without_work = scene.solution(ProofOfWork::Missing);
        let mut on_another = scene.solution(ProofOfWork::Done);
        on_another.header.previous_block_hash = elsewhere;
        work_on(&mut on_another.header, ProofOfWork::Done);
        let mut too_old = scene.solution(ProofOfWork::Done);
        too_old.header.time = 1;
        work_on(&mut too_old.header, ProofOfWork::Done);
        let mut with_another_root = scene.solution(ProofOfWork::Done);
        with_another_root.header.merkle_root = bitcoin2050_primitives::MerkleRoot::default();
        work_on(&mut with_another_root.header, ProofOfWork::Done);
        let faults = [
            (without_work, NotAnnounced::Header),
            (on_another, NotAnnounced::NotOnTheTip),
            (too_old, NotAnnounced::Header),
            (
                with_another_root,
                NotAnnounced::Coinbase(CoinbaseDoubt::OtherMerkleRoot),
            ),
        ];

        for (solution, expected) in faults {
            let refusal = scene.tell(&solution).unwrap_err();
            assert_eq!(refusal, expected);
            assert!(!scene.is_somebody_told(), "{expected}");
        }

        assert!(scene.tell(&scene.solution(ProofOfWork::Done)).is_ok());
        assert!(scene.is_somebody_told());
    }

    /// Its coinbase holds a signature that nothing here looks at.
    #[test]
    fn neutral_on_a_signet_the_block_waits_for_its_whole_check() {
        let scene = Scene::on_chain(ChainName::Signet);

        let refusal = scene.tell(&scene.solution(ProofOfWork::Done)).unwrap_err();

        assert_eq!(refusal, NotAnnounced::OnASignet);
        assert!(!scene.is_somebody_told());
    }

    #[test]
    fn inverse_a_second_block_at_the_same_height_is_told_to_nobody() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let first = scene.solution(ProofOfWork::Done);
        let mut second = first.clone();
        second.header.nonce += 1;
        work_on(&mut second.header, ProofOfWork::Done);
        assert!(scene.tell(&first).is_ok());
        assert!(scene.is_somebody_told());

        let refusal = scene.tell(&second).unwrap_err();

        assert_eq!(refusal, NotAnnounced::NotTheFirst);
        assert!(!scene.is_somebody_told());
    }

    /// The peers ask for its transactions before the follower has put it together.
    #[test]
    fn derived_whoever_asks_for_the_block_told_waits_for_it() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let solution = scene.solution(ProofOfWork::Done);
        let block_hash = solution.header.block_hash();
        let is_waited_for_before = scene.recent.is_pending(&block_hash);

        scene.tell(&solution).unwrap();

        assert!(!is_waited_for_before);
        assert!(scene.recent.is_pending(&block_hash));
    }

    /// The same block, given whole.
    fn whole(solution: &Solution) -> ReceivedCopy {
        FoundHere::OnAWork(Box::new(solution.clone())).into_copy()
    }

    /// A pool makes such a block of the header alone, before the node has any work on it.
    #[test]
    fn passing_a_block_given_whole_that_holds_its_coinbase_alone_is_told_at_once() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let copy = whole(&scene.solution(ProofOfWork::Done));

        let announced = announce(&scene.chain, None, &FoundHere::Whole(copy.clone())).unwrap();

        assert_eq!(announced.peers, [PeerId::for_tests(1)]);
        assert_eq!(announced.told_by_header, [PeerId::for_tests(2)]);
        assert_eq!(announced.height, 1);
        let given = scene.messages.try_recv().unwrap().message;
        let short_form =
            compact_block_of_identified(&copy.decoded, announced.short_form.nonce).unwrap();
        let expected = bip152_message(COMPACT_BLOCK_COMMAND, short_form.encode()).unwrap();
        assert_eq!(given, expected);
    }

    /// A block whose payment nobody checked goes through its whole check before anybody hears of it.
    #[test]
    fn breaking_a_block_given_whole_with_an_unknown_payment_is_told_to_nobody() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let mut block = whole(&scene.solution(ProofOfWork::Done))
            .decoded
            .block()
            .clone();
        // Without any witness, nothing is to commit to.
        block.transactions[0].outputs.truncate(1);
        block.transactions[0].inputs[0].witness = Witness::default();
        block.transactions.push(spend_of_seed(1));
        block.header.merkle_root = block.compute_merkle_root().root();
        work_on(&mut block.header, ProofOfWork::Done);
        let copy = decode_submitted_block(block.encode(TransactionEncoding::WithWitness)).unwrap();
        let mempool = SharedMempool::new(Mempool::new(MempoolOptions::default()));

        let refusal = announce(&scene.chain, Some(&mempool), &FoundHere::Whole(copy)).unwrap_err();

        assert_eq!(refusal, NotAnnounced::Whole(BlockDoubt::UnknownPayment));
        assert!(!scene.is_somebody_told());
    }

    /// A peer told by the header asks for the block long before the follower has it, and the follower may still be ending
    /// another: that is no reason to give nothing.
    #[test]
    fn derived_the_block_told_is_given_until_the_follower_has_connected_it() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let solution = scene.solution(ProofOfWork::Done);
        let block_hash = solution.header.block_hash();
        let copy = whole(&solution);
        let announced = scene.tell(&solution).unwrap();
        let is_given = || {
            let given = scene.recent.get_found_here(&block_hash, Duration::ZERO);
            given.is_some_and(|given| given.block_bytes() == copy.bytes)
        };

        keep_for_the_peers(&scene.chain, &copy, &announced.short_form);
        scene.recent.settle();
        let after_the_one_before = is_given();
        scene.recent.note_taken(block_hash);
        let once_taken = is_given();
        scene.recent.settle();

        assert_eq!([after_the_one_before, once_taken], [true, true]);
        assert!(!is_given(), "the chain says from now on");
    }

    /// How long a peer is watched for a word that must not come.
    const LISTENED_FOR: Duration = Duration::from_millis(100);

    /// A chain whose next block is being checked, and the peer that waits for the one after.
    struct OnABlockBeingChecked {
        chain: PublishedChain,
        under: BlockHeader,
        messages: Receiver<OutgoingMessage>,
    }

    impl OnABlockBeingChecked {
        fn new() -> OnABlockBeingChecked {
            let chain = chain_at_genesis(ChainName::Regtest);
            let under = mined_block(&genesis_header(), vec![coinbase_at(1)]).header;
            let (sender, messages) = channel();
            let waiting = ReadyPeer {
                peer: PeerId::for_tests(1),
                first_word: FirstWord::ShortBlock,
                messages: SendQueue::new(sender),
            };
            // As the follower does: whom to tell is known before the tip is told.
            chain
                .ready_peers()
                .prepare(under.block_hash(), vec![waiting]);
            OnABlockBeingChecked {
                chain,
                under,
                messages,
            }
        }

        fn find(&self, payments: &[Transaction]) -> BlockHash {
            let mut transactions = vec![coinbase_at(2)];
            transactions.extend_from_slice(payments);
            let block = mined_block(&self.under, transactions);
            let bytes = block.encode(TransactionEncoding::WithWitness);
            let found = FoundHere::Whole(decode_submitted_block(bytes).unwrap());
            let refusal = announce(&self.chain, None, &found).unwrap_err();
            assert_eq!(refusal, NotAnnounced::NotOnTheTip);
            self.chain.ready_peers().let_wait(WaitingBlock {
                found,
                came_at: Instant::now(),
            });
            block.header.block_hash()
        }

        /// The block under is checked: it is the tip, and those who wait for it are told.
        fn accept_the_one_under(&self) {
            accept(&self.chain, self.under);
        }

        fn told_on(&self, tip: &BlockHash, mempool: Option<&SharedMempool>) -> Vec<BlockHash> {
            let told = announce_those_that_waited(&self.chain, tip, mempool);
            told.iter().map(|told| told.block_hash).collect()
        }

        fn is_a_peer_told(&self) -> bool {
            self.messages.recv_timeout(LISTENED_FOR).is_ok()
        }
    }

    /// The block of `header`, on the genesis block, is checked: it is the tip.
    fn accept(chain: &PublishedChain, header: BlockHeader) {
        let genesis = chain.active_at(0).unwrap();
        let entry = ChainEntry {
            block_hash: header.block_hash(),
            header,
            height: 1,
            ..genesis
        };
        chain.publish_all(&[genesis, entry], Vec::new());
    }

    fn coinbase_at(height: u32) -> Transaction {
        build_coinbase(BlockHeight::new(height), Sats::new(1), &POOL_SCRIPT)
    }

    #[test]
    fn passing_a_block_that_waited_is_told_when_the_one_under_it_is_the_tip() {
        let scene = OnABlockBeingChecked::new();
        let under = scene.under.block_hash();
        let found = scene.find(&[]);
        let is_told_too_soon = scene.is_a_peer_told();
        scene.accept_the_one_under();

        let told = scene.told_on(&under, None);

        assert!(!is_told_too_soon);
        assert_eq!(told, [found]);
        assert!(scene.is_a_peer_told());
        assert_eq!(scene.told_on(&under, None), [], "told twice");
    }

    /// Even asked by mistake: the peers never hear of a block on one that is not accepted.
    #[test]
    fn breaking_a_block_on_one_that_is_not_the_tip_is_told_to_nobody() {
        let scene = OnABlockBeingChecked::new();
        scene.find(&[]);

        let on_the_tip_there_is = scene.told_on(&genesis_hash(), None);
        let on_the_one_not_accepted = scene.told_on(&scene.under.block_hash(), None);

        assert_eq!([on_the_tip_there_is, on_the_one_not_accepted], [[], []]);
        assert!(!scene.is_a_peer_told());
    }

    /// Before the block under has left the mempool, a payment there says nothing of what is still to pay.
    #[test]
    fn neutral_a_block_with_payments_waits_until_they_can_be_looked_up() {
        let scene = OnABlockBeingChecked::new();
        let under = scene.under.block_hash();
        let payment = spend_of_seed(1);
        let found = scene.find(std::slice::from_ref(&payment));
        let mut held = Mempool::new(MempoolOptions::default());
        held.hold_for_tests(&payment);
        let mempool = SharedMempool::new(held);
        scene.accept_the_one_under();

        let before = scene.told_on(&under, None);
        let is_told_before = scene.is_a_peer_told();
        let after = scene.told_on(&under, Some(&mempool));

        assert_eq!(before, []);
        assert!(!is_told_before);
        assert_eq!(after, [found]);
        assert!(scene.is_a_peer_told());
    }

    /// A pool that finds blocks on old ones all day holds the memory of a few.
    #[test]
    fn derived_the_last_blocks_that_wait_push_the_first_out() {
        let scene = OnABlockBeingChecked::new();
        let on_the_one_under = scene.find(&[]);
        let elsewhere = {
            let copy = whole(&Scene::on_chain(ChainName::Regtest).solution(ProofOfWork::Done));
            WaitingBlock {
                found: FoundHere::Whole(copy),
                came_at: Instant::now(),
            }
        };
        for _ in 0..7 {
            scene.chain.ready_peers().let_wait(elsewhere.clone());
        }
        let ready_peers = scene.chain.ready_peers();
        let taken = ready_peers.take_waiting(&scene.under.block_hash(), PaymentsToLookUp::Now);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].found.header().block_hash(), on_the_one_under);

        scene.find(&[]);
        for _ in 0..8 {
            ready_peers.let_wait(elsewhere.clone());
        }

        let pushed_out = ready_peers.take_waiting(&scene.under.block_hash(), PaymentsToLookUp::Now);
        assert_eq!(pushed_out.len(), 0);
    }

    /// What the miners are given to work on.
    fn mining_tip_of(chain: &PublishedChain) -> MiningTip {
        let now = Some(Instant::now());
        chain
            .wait_for_mining_tip(None, now, WorkAheadUse::Allowed)
            .unwrap()
    }

    /// The thread that follows the chain may be busy for long: the miners of the pool that found the block do not wait for it.
    #[test]
    fn passing_the_miners_work_on_the_block_found_as_soon_as_the_peers_are_told() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let solution = scene.solution(ProofOfWork::Done);
        scene.tell(&solution).unwrap();

        let MiningTip::BeingChecked(given) = mining_tip_of(&scene.chain) else {
            panic!("the miners stay on the block before");
        };

        assert_eq!(given.block.block_hash, solution.header.block_hash());
        assert_eq!(given.block.height, 1);
        assert_eq!(given.next_bits, solution.header.bits);
        assert!(given.minimum_time > 0);
    }

    /// Work on a block that nobody was told of would be work on a block that the node does not vouch for.
    #[test]
    fn breaking_a_block_not_told_is_given_to_no_miner() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let before = mining_tip_of(&scene.chain);

        scene
            .tell(&scene.solution(ProofOfWork::Missing))
            .unwrap_err();

        assert_eq!(mining_tip_of(&scene.chain), before);
    }

    #[test]
    fn breaking_the_miners_leave_the_block_found_when_the_follower_refuses_it() {
        let scene = Scene::on_chain(ChainName::Regtest);
        let before = mining_tip_of(&scene.chain);
        let solution = scene.solution(ProofOfWork::Done);
        scene.tell(&solution).unwrap();

        scene.chain.leave_block_found_here(&genesis_hash());
        let after_another_was_refused = mining_tip_of(&scene.chain);
        scene
            .chain
            .leave_block_found_here(&solution.header.block_hash());

        assert_ne!(after_another_was_refused, before);
        assert_eq!(mining_tip_of(&scene.chain), before);
    }

    /// A fault of the copy alone marks no block invalid: the miners would stay on it for as long as a check may last.
    #[test]
    fn breaking_the_miners_leave_the_block_found_at_any_verdict_but_accepted() {
        let refusals = [
            SubmitVerdict::Duplicate,
            SubmitVerdict::DuplicateInvalid,
            SubmitVerdict::Inconclusive,
            SubmitVerdict::rejected_for("bad-txnmrklroot"),
        ];
        for refusal in refusals {
            let scene = Scene::on_chain(ChainName::Regtest);
            let before = mining_tip_of(&scene.chain);
            let solution = scene.solution(ProofOfWork::Done);
            let block_hash = solution.header.block_hash();
            scene.tell(&solution).unwrap();

            leave_unless_accepted(&scene.chain, &block_hash, &SubmitVerdict::Accepted);
            let once_accepted = mining_tip_of(&scene.chain);
            leave_unless_accepted(&scene.chain, &block_hash, &refusal);

            assert_ne!(once_accepted, before, "{refusal}");
            assert_eq!(mining_tip_of(&scene.chain), before, "{refusal}");
        }
    }

    /// The miners are on a block of the node's own that is still to be read: what they find there is nobody's business before it is
    /// accepted, and never when it is refused.
    #[test]
    fn breaking_a_block_found_on_one_of_our_own_is_told_only_once_that_one_is_accepted() {
        for is_accepted in [true, false] {
            let scene = Scene::on_chain(ChainName::Regtest);
            let ours = scene.solution(ProofOfWork::Done);
            let ours_hash = ours.header.block_hash();
            scene.tell(&ours).unwrap();
            assert!(scene.is_somebody_told());
            // As the follower does before the tip is told.
            let (sender, messages) = channel();
            let waiting = ReadyPeer {
                peer: PeerId::for_tests(1),
                first_word: FirstWord::ShortBlock,
                messages: SendQueue::new(sender),
            };
            let next = mined_block(&ours.header, vec![coinbase_at(2)]);
            let next_hash = next.header.block_hash();
            let copy = decode_submitted_block(next.encode(TransactionEncoding::WithWitness));
            let found = FoundHere::Whole(copy.unwrap());

            let refusal = announce(&scene.chain, None, &found).unwrap_err();
            let came_at = Instant::now();
            let ready_peers = scene.chain.ready_peers();
            ready_peers.let_wait(WaitingBlock { found, came_at });
            ready_peers.prepare(ours_hash, vec![waiting]);
            if is_accepted {
                accept(&scene.chain, ours.header);
            } else {
                scene.chain.leave_block_found_here(&ours_hash);
            }
            let told = announce_those_that_waited(&scene.chain, &ours_hash, None);

            assert_eq!(refusal, NotAnnounced::NotOnTheTip);
            let is_next_told = told.iter().any(|one| one.block_hash == next_hash);
            assert_eq!(is_next_told, is_accepted);
            assert_eq!(messages.try_recv().is_ok(), is_accepted);
        }
    }

    /// A header read meanwhile is of a block that is not whole yet: the one found here comes first.
    #[test]
    fn neutral_a_header_of_the_same_height_does_not_take_the_miners_away() {
        let scene = Scene::on_chain(ChainName::Regtest);
        scene.tell(&scene.solution(ProofOfWork::Done)).unwrap();
        let given = mining_tip_of(&scene.chain);
        let MiningTip::BeingChecked(found) = given else {
            panic!("the miners stay on the block before");
        };

        let rival = BlockBeingChecked {
            block: TipReference {
                block_hash: BlockHash::from_hash(Hash256::from_bytes([9; 32])),
                height: 1,
            },
            ..found
        };
        scene.chain.publish_block_being_checked(Some(rival));

        assert_eq!(mining_tip_of(&scene.chain), given);
    }

    /// Once another block is the tip, the one found here is of the past.
    #[test]
    fn inverse_the_miners_follow_the_tip_that_beats_the_block_found() {
        let scene = Scene::on_chain(ChainName::Regtest);
        scene.tell(&scene.solution(ProofOfWork::Done)).unwrap();
        let rival = mined_block(&genesis_header(), vec![coinbase_at(1)]).header;

        accept(&scene.chain, rival);

        let expected = TipReference {
            block_hash: rival.block_hash(),
            height: 1,
        };
        assert_eq!(mining_tip_of(&scene.chain), MiningTip::Checked(expected));
    }
}
