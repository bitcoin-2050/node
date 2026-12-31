//! The coins that a call needs, asked of the follower many at a time. Asked one by one, a transaction of
//! many inputs would wait as many times for the follower's turn.

use bitcoin2050_primitives::{OutPoint, SerializedAmount, TransactionOutput};

use super::context::RpcContext;
use super::methods::{no_tip_yet, require_tip, warmup_of};
use super::protocol::RpcError;
use crate::services::requests::{AtTip, CoinLookup, CoinRecord, LocalRequest};

/// The coins asked of the follower at once: it answers between two of its other turns.
const COINS_PER_REQUEST: usize = 1_000;

/// The coins of the chain at `outpoints`, each in its place; `None` for one that is spent or never was.
/// The node's loop is asked: no wallet may be locked meanwhile, for the loop may be waiting for it.
///
/// # Errors
///
/// The warm-up, before the node follows its chain.
pub(crate) fn confirmed_coins(
    context: &RpcContext,
    outpoints: &[OutPoint],
) -> Result<Vec<Option<CoinRecord>>, RpcError> {
    let mut coins = Vec::with_capacity(outpoints.len());
    for asked in outpoints.chunks(COINS_PER_REQUEST) {
        let answered = context
            .requests
            .ask(|reply| {
                LocalRequest::CoinLookup(CoinLookup::Several {
                    outpoints: asked.to_vec(),
                    reply,
                })
            })
            .map_err(warmup_of)?;
        coins.extend(answered);
    }
    Ok(coins)
}

/// The coins of the chain at a few `outpoints`, each in its place, and the block they were looked for at.
/// The tip read before the question may be another: a block that connects meanwhile is waited for.
///
/// # Errors
///
/// The warm-up, before the node follows its chain.
pub(crate) fn confirmed_coins_at_tip(
    context: &RpcContext,
    outpoints: &[OutPoint],
) -> Result<AtTip<Vec<Option<CoinRecord>>>, RpcError> {
    let answered = context.requests.ask(|reply| {
        LocalRequest::CoinLookup(CoinLookup::SeveralAtTip {
            outpoints: outpoints.to_vec(),
            reply,
        })
    });
    answered.map_err(warmup_of)?.ok_or_else(no_tip_yet)
}

/// The coin of the chain at `outpoint`, and the block it was looked for at.
///
/// # Errors
///
/// The warm-up, before the node follows its chain.
pub(crate) fn confirmed_coin_at_tip(
    context: &RpcContext,
    outpoint: OutPoint,
) -> Result<AtTip<Option<CoinRecord>>, RpcError> {
    let answered = context
        .requests
        .ask(|reply| LocalRequest::Coin { outpoint, reply });
    answered.map_err(warmup_of)?.ok_or_else(no_tip_yet)
}

/// The coins at `outpoints`, each in its place: in the chain or made in the mempool, those that only the
/// mempool spends included, for whoever replaces that spend still needs them. No wallet may be locked
/// meanwhile, as for [`confirmed_coins`].
///
/// # Errors
///
/// The warm-up, before the node follows its chain.
pub(crate) fn coins_even_if_spent_in_mempool(
    context: &RpcContext,
    outpoints: &[OutPoint],
) -> Result<Vec<Option<TransactionOutput>>, RpcError> {
    let mut coins = vec![None; outpoints.len()];
    let mut places_in_chain = Vec::new();
    let mut outpoints_in_chain = Vec::new();
    {
        let mempool = context
            .mempool
            .as_ref()
            .map(|client| client.shared().read());
        for (place, (outpoint, coin)) in outpoints.iter().zip(&mut coins).enumerate() {
            let maker = mempool
                .as_ref()
                .and_then(|mempool| mempool.entry(&outpoint.txid));
            // A coin that a payment waiting spends was read in the chain when it came.
            let held = mempool
                .as_ref()
                .and_then(|mempool| mempool.confirmed_coin(outpoint));
            if let Some(maker) = maker {
                let index = usize::try_from(outpoint.output_index).unwrap_or(usize::MAX);
                *coin = maker.transaction.outputs.get(index).cloned();
            } else if let Some(held) = held {
                *coin = Some(output_of(held.amount_sats, held.script_pubkey.clone()));
            } else {
                places_in_chain.push(place);
                outpoints_in_chain.push(*outpoint);
            }
        }
    }
    if outpoints_in_chain.is_empty() {
        return Ok(coins);
    }
    require_tip(context)?;
    let confirmed = confirmed_coins(context, &outpoints_in_chain)?;
    for (place, record) in places_in_chain.into_iter().zip(confirmed) {
        if let Some(coin) = coins.get_mut(place) {
            *coin = record.map(|record| output_of(record.amount_sats, record.script_pubkey));
        }
    }
    Ok(coins)
}

fn output_of(amount_sats: u64, script_pubkey: Vec<u8>) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(i64::try_from(amount_sats).unwrap_or(i64::MAX)),
        script_pubkey: script_pubkey.into(),
    }
}

/// What a test sees of the coins asked of the follower.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::mpsc;
    use std::thread;

    use super::*;
    use crate::mempool::Mempool;
    use crate::mempool::service::{SharedMempool, mempool_channel};
    use crate::peer_pool::PeerEvent;
    use crate::rpc::context::regtest_chain_at_genesis;

    /// What `call` answers on a node with this `mempool`, whose chain has the coins of `coin_at`, and how many times it waited for
    /// the follower.
    pub(crate) fn answer_and_asked<Answer>(
        mempool: Option<Mempool>,
        coin_at: fn(&OutPoint) -> Option<CoinRecord>,
        call: impl FnOnce(&RpcContext) -> Answer,
    ) -> (Answer, usize) {
        let (events_sender, events) = mpsc::channel();
        let mut context = RpcContext::for_tests_on(regtest_chain_at_genesis(), events_sender);
        context.mempool = mempool.map(|mempool| {
            let (client, _requests) = mempool_channel(SharedMempool::new(mempool));
            client
        });
        let follower = thread::spawn(move || {
            let mut request_count = 0_usize;
            while let Ok(PeerEvent::Local(request)) = events.recv() {
                let LocalRequest::CoinLookup(CoinLookup::Several { outpoints, reply }) = *request
                else {
                    panic!("the coins were asked one at a time");
                };
                request_count += 1;
                reply.send(outpoints.iter().map(coin_at).collect()).unwrap();
            }
            request_count
        });
        let answer = call(&context);
        drop(context);
        (answer, follower.join().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, Txid};

    use super::test_support::answer_and_asked;
    use super::*;
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{
        FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, spending,
    };

    const COIN_COUNT: u32 = 2_500;

    /// A coin that the follower of these tests has when its index is even, worth that index.
    fn outpoint(output_index: u32) -> OutPoint {
        OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([3; 32])),
            output_index,
        }
    }

    fn record_at(outpoint: &OutPoint) -> Option<CoinRecord> {
        let is_unspent = outpoint.output_index.is_multiple_of(2);
        is_unspent.then(|| CoinRecord {
            amount_sats: u64::from(outpoint.output_index),
            script_pubkey: vec![0x51],
            height: 1,
            is_coinbase: false,
        })
    }

    fn answer_and_requests<Answer>(call: impl FnOnce(&RpcContext) -> Answer) -> (Answer, usize) {
        answer_and_asked(None, record_at, call)
    }

    #[test]
    fn passing_each_coin_is_given_in_the_place_of_its_outpoint() {
        let outpoints: Vec<OutPoint> = [4, 7, 2].map(outpoint).to_vec();

        let (coins, _) =
            answer_and_requests(|context| coins_even_if_spent_in_mempool(context, &outpoints));

        let amounts = coins
            .unwrap()
            .into_iter()
            .map(|coin| coin.map(|coin| coin.value.0));
        assert_eq!(amounts.collect::<Vec<_>>(), [Some(4), None, Some(2)]);
    }

    /// The follower is waited for once in a thousand coins, not once for each.
    #[test]
    fn derived_many_coins_take_few_turns_of_the_follower() {
        let outpoints: Vec<OutPoint> = (0..COIN_COUNT).map(outpoint).collect();

        let (coins, request_count) =
            answer_and_requests(|context| coins_even_if_spent_in_mempool(context, &outpoints));

        assert_eq!(coins.unwrap().iter().flatten().count(), 1_250);
        assert_eq!(request_count, 3);
    }

    /// A mempool with one payment, which spends the coin of the chain at [`confirmed_outpoint`] 0.
    fn mempool_with_a_payment() -> Mempool {
        let mut mempool = Mempool::new(MempoolOptions::default());
        let payment = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        accept(&mut mempool, &TestChain::with_coins(1), &payment).unwrap();
        mempool
    }

    /// The follower has the next block to take: it is not asked for what the node read already.
    #[test]
    fn breaking_a_coin_that_the_mempool_holds_is_not_asked_of_the_chain() {
        let (coins, request_count) =
            answer_and_asked(Some(mempool_with_a_payment()), record_at, |context| {
                coins_even_if_spent_in_mempool(context, &[confirmed_outpoint(0)])
            });

        let amount_sats = coins.unwrap()[0].as_ref().map(|coin| coin.value.0);
        assert_eq!(amount_sats, i64::try_from(TEST_COIN_VALUE_SATS).ok());
        assert_eq!(request_count, 0);
    }

    #[test]
    fn inverse_a_coin_that_the_mempool_let_go_is_asked_of_the_chain() {
        let mut mempool = mempool_with_a_payment();
        mempool.release_confirmed_coins();

        let (coins, request_count) = answer_and_asked(Some(mempool), record_at, |context| {
            coins_even_if_spent_in_mempool(context, &[confirmed_outpoint(0)])
        });

        let amount_sats = coins.unwrap()[0].as_ref().map(|coin| coin.value.0);
        assert_eq!(amount_sats, Some(0), "as the chain of this test says");
        assert_eq!(request_count, 1);
    }

    #[test]
    fn neutral_no_coin_wanted_asks_nothing() {
        let (coins, request_count) =
            answer_and_requests(|context| coins_even_if_spent_in_mempool(context, &[]));

        assert_eq!(coins.unwrap(), Vec::new());
        assert_eq!(request_count, 0);
    }

    #[test]
    fn breaking_a_node_that_does_not_follow_its_chain_yet_says_so() {
        let context = RpcContext::for_tests_in_warmup();

        let refusal = coins_even_if_spent_in_mempool(&context, &[outpoint(0)]).unwrap_err();

        assert_eq!(refusal.code, crate::rpc::protocol::RpcErrorCode::InWarmup);
    }
}
