//! A payment a call sends, in front of a mempool that takes it and may let it go before the call has read the answer.

use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;

use bitcoin2050_primitives::Transaction;

use super::spend::submit_to_mempool;
use crate::mempool::Mempool;
use crate::mempool::options::MempoolOptions;
use crate::mempool::service::{BroadcastOutcome, MempoolRequest, SharedMempool, mempool_channel};
use crate::rpc::context::RpcContext;
use crate::rpc::params::CallParams;
use crate::rpc::table::{CallScope, MethodTable};
use crate::wallet::context::LoadedWallet;
use crate::wallet::model::commit::TransactionComments;
use crate::wallet::model::test_support::{payment, receiving_script, test_wallet};
use crate::wallet::model::transaction::TransactionState;

const NOW: u32 = 1_800_000_100;
/// Above what any payment of these tests pays, in satoshis.
const MAX_FEE_SATS: i64 = 10_000_000;

/// What the mempool does with the payment before its answer is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stay {
    Stays,
    LeavesAtOnce,
}

/// The node's loop for one request: it takes the payment, tells the wallet what becomes of it, then answers.
fn take_one_payment(
    requests: Receiver<MempoolRequest>,
    loaded: Arc<LoadedWallet>,
    stay: Stay,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let request = requests.recv().unwrap();
        let MempoolRequest::Broadcast {
            transaction, reply, ..
        } = request
        else {
            panic!("the payment is given to the mempool: {request:?}");
        };
        let taken = transaction.transaction;
        let mut wallet = loaded.lock();
        wallet.transaction_added_to_mempool(&taken, NOW).unwrap();
        if stay == Stay::LeavesAtOnce {
            wallet
                .transaction_removed_from_mempool(&taken.txid())
                .unwrap();
        }
        drop(wallet);
        let outcome = BroadcastOutcome::Accepted {
            txid: taken.txid(),
            wtxid: taken.wtxid(),
        };
        reply.send(Ok(outcome)).unwrap();
    })
}

/// Where the wallet says the payment is, once the call has sent it.
fn state_of_a_payment_sent(stay: Stay) -> TransactionState {
    let mut wallet = test_wallet();
    let script = receiving_script(&mut wallet);
    let sent: Transaction = payment(&[], &[(script, 40_000)]);
    wallet
        .commit_transaction(&sent, TransactionComments::default(), NOW)
        .unwrap();
    let loaded = Arc::new(LoadedWallet::alone(wallet));
    let (client, requests) =
        mempool_channel(SharedMempool::new(Mempool::new(MempoolOptions::default())));
    let mut context = RpcContext::for_tests();
    context.mempool = Some(client);
    let table = MethodTable::standard();
    let scope = CallScope {
        context: &context,
        params: CallParams::new(&[]),
        table: &table,
        wallet_endpoint: None,
    };
    let node_loop = take_one_payment(requests, Arc::clone(&loaded), stay);

    submit_to_mempool(&scope, &loaded, &sent, MAX_FEE_SATS);

    node_loop.join().unwrap();
    let told = loaded.lock();
    told.transactions()[&sent.txid()].state
}

#[test]
fn passing_a_payment_sent_is_in_the_mempool_that_took_it() {
    assert_eq!(
        state_of_a_payment_sent(Stay::Stays),
        TransactionState::InMempool
    );
}

#[test]
fn breaking_a_payment_sent_that_left_the_mempool_at_once_is_not_said_to_be_there() {
    let inactive = TransactionState::Inactive {
        is_abandoned: false,
    };

    assert_eq!(state_of_a_payment_sent(Stay::LeavesAtOnce), inactive);
}
