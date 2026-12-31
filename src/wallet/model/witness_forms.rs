//! One payment may be signed in several ways that leave its txid as it is: the witness is not part of it. The wallet keeps
//! every form it has seen, and shows the one in a block, or else the lightest.

use bitcoin2050_primitives::{Transaction, Wtxid};

use super::transaction::{TransactionState, WalletTransaction};

impl WalletTransaction {
    /// Keeps `transaction`, another form of this payment perhaps; whether it was new.
    pub(super) fn learn_form(&mut self, transaction: &Transaction) -> bool {
        let wtxid = transaction.wtxid();
        if wtxid == self.wtxid || self.other_forms.contains_key(&wtxid) {
            return false;
        }
        self.other_forms.insert(wtxid, transaction.clone());
        true
    }

    /// Chooses the form to show, `received` being the last one that came: a block has settled it, or it is the lightest of
    /// those with a witness.
    pub(super) fn choose_form(&mut self, received: Wtxid) {
        if matches!(self.state, TransactionState::Confirmed { .. }) {
            self.show_form(received);
            return;
        }
        let forms = self.forms().map(|(wtxid, form)| {
            let has_no_witness = !form.has_witness();
            (has_no_witness, form.weight_units(), wtxid)
        });
        if let Some((_, _, lightest)) = forms.min() {
            self.show_form(lightest);
        }
    }

    /// Every form known, the one shown first.
    pub fn forms(&self) -> impl Iterator<Item = (Wtxid, &Transaction)> {
        let others = self.other_forms.iter();
        let others = others.map(|(wtxid, form)| (*wtxid, form));
        std::iter::once((self.wtxid, &self.transaction)).chain(others)
    }

    fn show_form(&mut self, wtxid: Wtxid) {
        let Some(shown) = self.other_forms.remove(&wtxid) else {
            return;
        };
        let hidden = std::mem::replace(&mut self.transaction, shown);
        self.other_forms.insert(self.wtxid, hidden);
        self.wtxid = wtxid;
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Witness;

    use super::*;
    use crate::wallet::model::Wallet;
    use crate::wallet::model::test_support::{TestChain, payment, receiving_script, test_wallet};

    const NOW: u32 = 1_800_000_100;
    const HEAVY_WITNESS_BYTES: usize = 200;
    const LIGHT_WITNESS_BYTES: usize = 64;

    /// A wallet paid by a payment still in the mempool, whose heavy form it knows.
    struct Scene {
        chain: TestChain,
        wallet: Wallet,
        heavy: Transaction,
        light: Transaction,
    }

    impl Scene {
        fn new() -> Scene {
            let chain = TestChain::new();
            let mut wallet = test_wallet();
            wallet.catch_up(&chain, NOW).unwrap();
            let received = payment(&[], &[(receiving_script(&mut wallet), 60_000)]);
            let signed_with = |witness_bytes: usize| {
                let mut form = received.clone();
                form.inputs[0].witness = Witness::from_items([vec![7; witness_bytes]]);
                form
            };
            let heavy = signed_with(HEAVY_WITNESS_BYTES);
            wallet.transaction_added_to_mempool(&heavy, NOW).unwrap();
            Scene {
                light: signed_with(LIGHT_WITNESS_BYTES),
                chain,
                wallet,
                heavy,
            }
        }

        fn mine(&mut self, form: &Transaction) {
            self.chain.mine(vec![form.clone()]);
            self.wallet.catch_up(&self.chain, NOW).unwrap();
        }

        /// The block at the tip leaves the chain.
        fn rewind(&mut self) {
            self.chain.disconnect_tip();
            self.chain.mine(Vec::new());
            self.wallet.catch_up(&self.chain, NOW).unwrap();
        }

        /// The wtxid shown, and the others known.
        fn forms(&self) -> (Wtxid, Vec<Wtxid>) {
            let kept = &self.wallet.transactions()[&self.heavy.txid()];
            assert_eq!(kept.transaction.wtxid(), kept.wtxid);
            (kept.wtxid, kept.other_forms.keys().copied().collect())
        }
    }

    #[test]
    fn passing_the_form_in_a_block_is_the_one_shown_even_heavier() {
        let mut scene = Scene::new();
        let (heavy, light) = (scene.heavy.clone(), scene.light.clone());
        assert_eq!(scene.forms(), (heavy.wtxid(), vec![]));

        scene.mine(&light);
        assert_eq!(scene.forms(), (light.wtxid(), vec![heavy.wtxid()]));

        scene.rewind();
        scene.mine(&heavy);
        assert_eq!(scene.forms(), (heavy.wtxid(), vec![light.wtxid()]));
    }

    /// Out of its block, the payment is shown in its lightest form again.
    #[test]
    fn inverse_a_block_that_leaves_settles_the_form_no_more() {
        let mut scene = Scene::new();
        let (heavy, light) = (scene.heavy.clone(), scene.light.clone());
        scene.mine(&light);
        scene.rewind();
        scene.mine(&heavy);

        scene.rewind();

        assert_eq!(scene.forms(), (light.wtxid(), vec![heavy.wtxid()]));
    }

    #[test]
    fn neutral_the_same_form_again_is_no_other_form() {
        let mut scene = Scene::new();
        let heavy = scene.heavy.clone();

        scene.mine(&heavy);

        assert_eq!(scene.forms(), (heavy.wtxid(), vec![]));
    }

    #[test]
    fn derived_every_form_is_found_again_in_the_file() {
        let mut scene = Scene::new();
        let light = scene.light.clone();
        scene.mine(&light);
        let before = scene.forms();

        scene.wallet.return_to_stored_records().unwrap();

        assert_eq!(scene.forms(), before);
    }

    /// Stripped of its witness on the way, a payment is not a lighter form of itself.
    #[test]
    fn breaking_a_form_without_its_witness_is_never_preferred() {
        let scene = Scene::new();
        let mut stripped = scene.heavy.clone();
        stripped.inputs[0].witness = Witness::default();
        let mut kept = scene.wallet.transactions()[&stripped.txid()].clone();

        assert!(kept.learn_form(&stripped));
        kept.choose_form(stripped.wtxid());

        assert_eq!(kept.wtxid, scene.heavy.wtxid());
    }
}
