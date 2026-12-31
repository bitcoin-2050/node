//! The template on a block at the tip, made beside its validation: the miners have it with the verdict.

use std::sync::Arc;
use std::thread::{Builder, JoinHandle};

use bitcoin2050_block_template::identifier_tables::IdentifierSet;
use bitcoin2050_primitives::{BlockHash, IdentifiedBlock, OutPoint, Txid};

use super::Follower;
use crate::block_reconstruction::PartialBlock;
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::mining::awaited::{AskedAhead, Waiting};
use crate::mining::node_chain::NodeTemplateChain;
use crate::mining::{
    ConfirmedTemplate, MiningError, MiningService, PreparedTemplate, clock_now, updates_once_left,
};
use crate::state::UtxoState;

const MILLISECONDS_PER_SECOND: f64 = 1_000.0;

/// A thread that makes a template, and stops when this is dropped before its end.
struct TemplateThread {
    outcome: JoinHandle<Result<Option<PreparedTemplate>, MiningError>>,
    waiting: Waiting,
}

/// A template on its way, on a thread of its own.
pub(super) struct TemplateAhead {
    thread: TemplateThread,
    /// The coins spent by the transactions of the block that the template was made without knowing.
    spent_by_unknown: Vec<OutPoint>,
}

/// The templates started on the blocks that may follow the tip.
#[derive(Default)]
pub(super) struct TemplatesAhead {
    /// The one started on the last short announcement, until its block is here.
    announced: Option<AnnouncedTemplate>,
    /// The blocks received that hold one.
    on_blocks_received: Vec<BlockHash>,
}

/// A template started on the short announcement of a block, some of whose transactions may still be on their way.
struct AnnouncedTemplate {
    block_hash: BlockHash,
    /// The transactions of the block that the mempool held then.
    confirmed: IdentifierSet<Txid>,
    thread: TemplateThread,
}

impl TemplateAhead {
    /// The template once it is made; `None`, and why in the log, when it could not be: it is then made as any
    /// other, once the block is connected.
    fn wait(self) -> Option<PreparedTemplate> {
        let TemplateThread { outcome, waiting } = self.thread;
        let outcome = outcome.join();
        drop(waiting);
        match outcome {
            Ok(Ok(prepared)) => {
                // Looked at when the block came, in the mempool of that moment: a transaction replaced meanwhile may
                // still be in the template.
                prepared.filter(|prepared| !prepared.spends_any(&self.spent_by_unknown))
            }
            Ok(Err(error)) => {
                crate::log_debug!(LogCategory::Bench, "no template ahead: {error}");
                None
            }
            Err(_panic) => {
                crate::log_warning!(
                    "the thread that makes a template ahead stopped: the template is made later"
                );
                None
            }
        }
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// The miners' service, when somebody mines on this node and a block on `parent_hash` extends the active tip.
    fn mining_after(&self, parent_hash: &BlockHash) -> Option<Arc<MiningService>> {
        let mining = self.interfaces.as_ref()?.mining_shared()?;
        let extends_the_tip = self.active.tip()?.block_hash == *parent_hash;
        (extends_the_tip && mining.is_in_use()).then_some(mining)
    }

    /// Starts making the template on the block that `partial` announces, from the transactions of it that the mempool
    /// holds, without waiting for the others.
    pub(super) fn start_template_on_announcement(&mut self, partial: &PartialBlock) {
        let (header, block_hash) = (*partial.header(), partial.block_hash());
        let is_started = self
            .templates_ahead
            .announced
            .as_ref()
            .is_some_and(|started| started.block_hash == block_hash);
        if is_started {
            return;
        }
        let Some(mining) = self.mining_after(&header.previous_block_hash) else {
            return;
        };
        let confirmed: IdentifierSet<Txid> = partial.found_in_mempool().collect();
        let (headers, taken) = (self.active.headers().clone(), confirmed.clone());
        let thread = start_template_thread(move |asked| {
            mining.template_after_announcement(&headers, header, taken, asked)
        });
        crate::log_debug!(
            LogCategory::Bench,
            "template started on the announcement of block {block_hash}: {} of its transactions are held, {} are to come",
            confirmed.len(),
            partial.missing_indexes().len()
        );
        self.templates_ahead.announced = thread.map(|thread| AnnouncedTemplate {
            block_hash,
            confirmed,
            thread,
        });
    }

    /// Makes the template on the held block `block_hash` when it extends the active tip and somebody mines on this node:
    /// the one its announcement started, if the block is what that one took it for.
    pub(super) fn prepare_template_ahead(&mut self, block_hash: &BlockHash) {
        let announced = self.templates_ahead.announced.take();
        let announced = announced.filter(|started| started.block_hash == *block_hash);
        let Some(held) = self.received.get(block_hash) else {
            return;
        };
        let block = Arc::clone(&held.copy.decoded);
        let Some(mining) = self.mining_after(&block.block().header.previous_block_hash) else {
            return;
        };
        if let Some(announced) = announced
            && let Some(runtime) = self.mempool.as_ref()
        {
            let mempool = runtime.shared().read_in_a_turn();
            let spent = mempool.spent_outside_of(&announced.confirmed, &block);
            drop(mempool);
            if let Some(spent_by_unknown) = spent {
                self.keep_template_ahead(block_hash, announced.thread, spent_by_unknown);
                return;
            }
            crate::log_debug!(
                LogCategory::Bench,
                "the template started on the announcement of block {block_hash} is not that of the block: made anew"
            );
        }
        let (headers, hash) = (self.active.headers().clone(), *block_hash);
        let thread = start_template_thread(move |asked| {
            mining.template_after_block(&headers, &block, hash, asked)
        });
        if let Some(thread) = thread {
            self.keep_template_ahead(block_hash, thread, Vec::new());
        }
    }

    /// The tip leaves its block: nobody waits any more for the templates that stand on it, those made ahead on the blocks
    /// after it and the one made beside the loop. They give the mempool back. The template ahead of the block that comes was
    /// taken out already.
    pub(super) fn let_go_of_templates_on_the_tip(&mut self) {
        if let Some(runtime) = self.mempool.as_ref() {
            // Nobody starts another one on a tip that is leaving.
            runtime.shared().ask_for_room();
        }
        if let Some(mining) = self
            .interfaces
            .as_ref()
            .and_then(|attached| attached.mining())
        {
            mining.tip_is_leaving();
        }
        self.templates_ahead.announced = None;
        for block_hash in std::mem::take(&mut self.templates_ahead.on_blocks_received) {
            if let Some(held) = self.received.get_mut(&block_hash) {
                held.template_ahead = None;
            }
        }
    }

    fn keep_template_ahead(
        &mut self,
        block_hash: &BlockHash,
        thread: TemplateThread,
        spent_by_unknown: Vec<OutPoint>,
    ) {
        if let Some(held) = self.received.get_mut(block_hash) {
            held.template_ahead = Some(TemplateAhead {
                thread,
                spent_by_unknown,
            });
            self.templates_ahead.on_blocks_received.push(*block_hash);
        }
    }

    /// The template made ahead on the block just connected, whose coins the state holds now.
    fn confirm_template_ahead(&self, ahead: Option<TemplateAhead>) -> Option<ConfirmedTemplate> {
        let verdict_at = Instant::now();
        let prepared = ahead?.wait()?;
        crate::log_debug!(
            LogCategory::Bench,
            "  - Template ahead: {:.2}ms late on the verdict",
            verdict_at.elapsed().as_secs_f64() * MILLISECONDS_PER_SECOND
        );
        let mining = self.interfaces.as_ref()?.mining()?;
        let set = self.validator.as_ref()?.set();
        prepared.confirmed_by(&NodeTemplateChain::new(
            mining.parameters(),
            &self.active,
            set,
        ))
    }

    /// The block `block`, of hash `tip`, is about to be told, `closed` to the readers of the mempool until it has left it.
    /// Says what the mempool will hold then, and whether the work on the block is on its way.
    pub(super) fn foretell_block(
        &self,
        tip: BlockHash,
        block: &IdentifiedBlock,
        ahead: Option<&TemplateAhead>,
    ) {
        if let Some(runtime) = self.mempool.as_ref() {
            let shared = runtime.shared();
            // Beside the thread that may still make the template: nobody changes anything yet.
            let mempool = shared.read_for_a_template();
            let leaving_count = mempool.leaving_count_of(block);
            let updates = updates_once_left(mempool.transactions_updated(), leaving_count);
            shared.foretell(updates, mempool.len().saturating_sub(leaving_count));
        }
        let interfaces = self.interfaces.as_ref();
        let Some(mining) = interfaces.and_then(|attached| attached.mining()) else {
            return;
        };
        if ahead.is_some() {
            mining.expect_template_on(tip);
        } else {
            mining.tip_changed();
        }
    }

    /// Has the miners served from the template made ahead on the block just told, once it is made; without one, from a
    /// template made at the next request.
    pub(super) fn serve_template_ahead(&self, ahead: Option<TemplateAhead>) {
        let interfaces = self.interfaces.as_ref();
        let Some(mining) = interfaces.and_then(|attached| attached.mining()) else {
            return;
        };
        match self.confirm_template_ahead(ahead) {
            Some(confirmed) => mining.serve_confirmed(confirmed),
            None => mining.tip_changed(),
        }
    }
}

/// `make` on a thread of its own; `None`, and why in the log, when the system has none to give.
fn start_template_thread(
    make: impl FnOnce(AskedAhead<'_>) -> Result<Option<PreparedTemplate>, MiningError> + Send + 'static,
) -> Option<TemplateThread> {
    let waiting = Waiting::default();
    let awaited = waiting.awaited();
    let started = Builder::new()
        .name("template-ahead".to_owned())
        .spawn(move || {
            make(AskedAhead {
                now: clock_now(),
                awaited: &awaited,
            })
        });
    match started {
        Ok(outcome) => Some(TemplateThread { outcome, waiting }),
        Err(error) => {
            crate::log_debug!(
                LogCategory::Bench,
                "no thread for a template ahead: {error}"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, TryRecvError};
    use std::thread;
    use std::time::Duration;

    use super::*;

    /// Far more than a loaded machine needs.
    const PATIENCE: Duration = Duration::from_secs(30);

    /// A template that is never made as long as somebody waits for it, and tells when it stops.
    fn endless_template() -> (TemplateThread, mpsc::Receiver<()>) {
        let (stopped, has_stopped) = mpsc::channel();
        let thread = start_template_thread(move |asked| {
            while asked.awaited.is_awaited() {
                thread::yield_now();
            }
            stopped.send(()).ok();
            Ok(None)
        });
        (thread.unwrap(), has_stopped)
    }

    /// The block it stands on lost: its template is dropped with it, and the thread leaves the mempool.
    #[test]
    fn breaking_a_template_let_go_of_stops_by_itself() {
        let (thread, has_stopped) = endless_template();
        let ahead = TemplateAhead {
            thread,
            spent_by_unknown: Vec::new(),
        };
        assert_eq!(has_stopped.try_recv(), Err(TryRecvError::Empty));

        drop(ahead);

        assert_eq!(has_stopped.recv_timeout(PATIENCE), Ok(()));
    }

    /// Whoever waits for its end is still waiting until then: it is never cut short for them.
    #[test]
    fn neutral_a_template_waited_for_goes_to_its_end() {
        let (told, is_told) = mpsc::channel();
        let thread = start_template_thread(move |asked| {
            thread::sleep(Duration::from_millis(50));
            told.send(asked.awaited.is_awaited()).ok();
            Ok(None)
        });
        let ahead = TemplateAhead {
            thread: thread.unwrap(),
            spent_by_unknown: Vec::new(),
        };

        assert!(ahead.wait().is_none());

        assert_eq!(is_told.recv(), Ok(true));
    }
}
