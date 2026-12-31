//! Which of the new wallets gets each payment and each address of the old one.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{ByteReader, Hash256, Txid};

use super::MigrationError;
use crate::rpc::addresses::decode_destination;
use crate::wallet::model::Wallet;
use crate::wallet::serialize::read_var_string;
use crate::wallet::storage::RecordBatch;
use crate::wallet::storage::records::{prefix, split_key};

/// What the address book says of an address of the wallet's own.
const RECEIVING: &str = "receive";

/// The new wallets, in memory: each has every payment of the old one at first.
pub(super) struct NewWallets {
    pub(super) main: Wallet,
    pub(super) watching: Option<Wallet>,
    pub(super) solvable: Option<Wallet>,
}

/// What a wallet does not keep, and the addresses that it takes from the main one.
#[derive(Default)]
struct Share {
    payments_left_out: BTreeSet<Txid>,
    addresses: BTreeSet<String>,
}

/// The shares of the three.
#[derive(Default)]
struct Shares {
    main: Share,
    /// Of the main one's addresses, those that it gives away.
    addresses_given_away: BTreeSet<String>,
    watching: Share,
    solvable: Share,
}

/// The records of each of the new wallets.
pub(super) struct NewRecords {
    pub(super) main: RecordBatch,
    pub(super) watching: Option<RecordBatch>,
    pub(super) solvable: Option<RecordBatch>,
}

impl NewWallets {
    /// Shares out the payments and the addresses, `watched_in_vain` being the outputs that the old wallet could never have had.
    pub(super) fn share_out(
        self,
        watched_in_vain: &BTreeSet<Vec<u8>>,
    ) -> Result<NewRecords, MigrationError> {
        let mut shares = Shares::default();
        self.share_payments(&mut shares)?;
        self.share_addresses(&mut shares, watched_in_vain)?;
        let mut main = RecordBatch::new();
        put_kept_records(&self.main, &shares.main, &mut main, |address| {
            !shares.addresses_given_away.contains(address)
        });
        let others = [
            (&self.watching, &shares.watching),
            (&self.solvable, &shares.solvable),
        ];
        let [watching, solvable] = others.map(|(wallet, share)| {
            let wallet = wallet.as_ref()?;
            let mut records = RecordBatch::new();
            put_kept_records(wallet, share, &mut records, |_| true);
            put_addresses_of(&self.main, share, &mut records);
            Some(records)
        });
        Ok(NewRecords {
            main,
            watching,
            solvable,
        })
    }

    /// A payment goes to each wallet that it pays, or that paid it. The outputs that a wallet could only help to spend were not
    /// watched for: no payment is there for them alone.
    fn share_payments(&self, shares: &mut Shares) -> Result<(), MigrationError> {
        for txid in self.main.transactions().keys() {
            let is_main = has_a_part_in(&self.main, txid);
            let watching = self.watching.as_ref();
            let is_watched = watching.is_some_and(|wallet| has_a_part_in(wallet, txid));
            if !is_main && !is_watched {
                return Err(MigrationError::PaymentOfNobody(*txid));
            }
            if !is_main {
                shares.main.payments_left_out.insert(*txid);
            }
            if !is_watched {
                shares.watching.payments_left_out.insert(*txid);
            }
            shares.solvable.payments_left_out.insert(*txid);
        }
        Ok(())
    }

    /// An address of the wallet's own that the main one does not have any more goes to the one that has it. What is written about any
    /// other, one that it paid for example, goes to all of them.
    fn share_addresses(
        &self,
        shares: &mut Shares,
        watched_in_vain: &BTreeSet<Vec<u8>>,
    ) -> Result<(), MigrationError> {
        for (address, entry) in self.main.address_book() {
            let script = decode_destination(address, self.main.chain())
                .map(|destination| destination.script_pubkey())
                .ok();
            let is_receiving = entry.purpose.as_deref() == Some(RECEIVING);
            let leaves_the_main_one =
                script.filter(|script| is_receiving && !self.main.is_mine(script));
            let Some(output) = leaves_the_main_one else {
                shares.watching.addresses.insert(address.clone());
                shares.solvable.addresses.insert(address.clone());
                continue;
            };
            let has_it = |wallet: &Option<Wallet>| {
                let wallet = wallet.as_ref();
                wallet.is_some_and(|wallet| wallet.is_mine(&output))
            };
            if has_it(&self.watching) {
                shares.watching.addresses.insert(address.clone());
            } else if has_it(&self.solvable) {
                shares.solvable.addresses.insert(address.clone());
            } else if !watched_in_vain.contains(&output) {
                return Err(MigrationError::AddressOfNobody(address.clone()));
            }
            shares.addresses_given_away.insert(address.clone());
        }
        Ok(())
    }
}

fn has_a_part_in(wallet: &Wallet, txid: &Txid) -> bool {
    let payment = wallet.transactions().get(txid);
    payment.is_some_and(|payment| {
        let transaction = &payment.transaction;
        wallet.is_mine_transaction(transaction) || wallet.is_from_me(transaction)
    })
}

/// The records of `wallet` but those of the payments that it leaves out, and of the addresses that `keeps_address` refuses.
fn put_kept_records(
    wallet: &Wallet,
    share: &Share,
    records: &mut RecordBatch,
    keeps_address: impl Fn(&str) -> bool,
) {
    for (key, value) in wallet.records() {
        let is_kept = match subject_of(key) {
            Some(Subject::Payment(txid)) => !share.payments_left_out.contains(&txid),
            Some(Subject::Address(address)) => keeps_address(&address),
            None => true,
        };
        if is_kept {
            records.put(key.clone(), value.clone());
        }
    }
}

/// What the address book of `main` says of the addresses of `share`.
fn put_addresses_of(main: &Wallet, share: &Share, records: &mut RecordBatch) {
    for (key, value) in main.records() {
        if let Some(Subject::Address(address)) = subject_of(key)
            && share.addresses.contains(&address)
        {
            records.put(key.clone(), value.clone());
        }
    }
}

/// What a record is about.
enum Subject {
    Payment(Txid),
    Address(String),
}

/// `None` for a record about the wallet itself.
fn subject_of(key: &[u8]) -> Option<Subject> {
    let (record_prefix, suffix) = split_key(key)?;
    match record_prefix.as_str() {
        prefix::TRANSACTION | prefix::TRANSACTION_VARIANT => {
            let txid = *suffix.first_chunk::<32>()?;
            Some(Subject::Payment(Txid::from_hash(Hash256::from_bytes(txid))))
        }
        prefix::NAME | prefix::PURPOSE | prefix::ADDRESS_DATA => {
            let address = read_var_string(&mut ByteReader::new(suffix)).ok()??;
            Some(Subject::Address(address))
        }
        _ => None,
    }
}
