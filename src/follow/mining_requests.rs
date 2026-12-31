//! The follower's answers to the mining requests of the interfaces: a template made on its own
//! coins, active chain and mempool, and a proposed block judged on its tip.

use std::sync::mpsc::Sender;

use bitcoin2050_block_template::{AssemblerOptions, BlockTemplate};
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_primitives::Block;

use super::Follower;
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::mining::node_chain::NodeTemplateChain;
use crate::mining::proposal::{BlockCheckVerdict, BlockChecks, ChainCheck, ProposalVerdict};
use crate::mining::{MiningError, MiningService};
use crate::state::UtxoState;
use crate::storage::block_index::BlockValidity;
use crate::tip_timeline::{asked_suffix, scripts_suffix, template_line};
use bitcoin2050_block_template::ScriptRunCounts;

/// When a template's work started and when its caller was answered.
#[derive(Debug, Clone, Copy)]
struct TemplateTiming {
    started_at: Instant,
    answered_at: Instant,
}

/// Why the follower could not make a template: it serves no mining, or has no chain state yet.
const NO_CHAIN_STATE: &str = "the chain state is not ready";

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// `getblocktemplate`: the template on the tip, unless the one kept is fresh; then its `bench`
    /// line, once the caller has its answer.
    pub(super) fn answer_block_template(
        &self,
        now: UnixTimeSeconds,
        reply: &Sender<Result<(), MiningError>>,
    ) {
        let started_at = Instant::now();
        let outcome = match (self.mining_service(), self.validator.as_ref()) {
            (Some(mining), Some(validator)) => {
                let chain =
                    NodeTemplateChain::new(mining.parameters(), &self.active, validator.set());
                mining.refresh_template(&chain, now)
            }
            (None, _) | (_, None) => Err(MiningError::Template(NO_CHAIN_STATE.to_owned())),
        };
        let answered_at = Instant::now();
        let scripts = outcome.as_ref().ok().copied().flatten();
        // A caller gone before its answer needs none.
        reply.send(outcome.map(|_scripts| ())).ok();
        let timing = TemplateTiming {
            started_at,
            answered_at,
        };
        self.note_template_served(timing, scripts);
    }

    /// The `bench` line of a template answered.
    fn note_template_served(&self, timing: TemplateTiming, scripts: Option<ScriptRunCounts>) {
        let TemplateTiming {
            started_at,
            answered_at,
        } = timing;
        let Some(tip) = self.active.tip() else {
            return;
        };
        let published_at = match self.tip_published_at {
            Some((published_hash, published_at)) if published_hash == tip.block_hash => {
                published_at
            }
            Some(_) | None => return,
        };
        let since_publication = answered_at.saturating_duration_since(published_at);
        let work = answered_at.saturating_duration_since(started_at);
        let line = template_line(
            &tip.block_hash,
            self.active.tip_height(),
            since_publication,
            work,
        );
        let asked = self.template_asked_at.map_or_else(String::new, |asked_at| {
            asked_suffix(asked_at.saturating_duration_since(published_at))
        });
        match scripts {
            Some(counts) => crate::log_debug!(
                LogCategory::Bench,
                "{line}{}{asked}",
                scripts_suffix(counts.run, counts.from_cache)
            ),
            None => crate::log_debug!(LogCategory::Bench, "{line}{asked}"),
        }
    }

    /// The IPC interface's `createNewBlock`: a new template on the tip with `options`
    /// ([`MiningService::build_ipc_template`]).
    pub(super) fn answer_ipc_template(
        &self,
        now: UnixTimeSeconds,
        options: &AssemblerOptions,
        reply: &Sender<Result<BlockTemplate, MiningError>>,
    ) {
        let outcome = match (self.mining_service(), self.validator.as_ref()) {
            (Some(mining), Some(validator)) => {
                let chain =
                    NodeTemplateChain::new(mining.parameters(), &self.active, validator.set());
                mining.build_ipc_template(&chain, now, *options)
            }
            (None, _) | (_, None) => Err(MiningError::Template(NO_CHAIN_STATE.to_owned())),
        };
        // A caller gone before its answer needs none.
        reply.send(outcome).ok();
    }

    /// The IPC interface's `checkBlock`: what the tip says of the block with `checks`, without the
    /// lookup of known blocks a proposal makes.
    pub(super) fn answer_ipc_block_check(
        &self,
        block: Block,
        checks: BlockChecks,
        now: UnixTimeSeconds,
        reply: &Sender<ChainCheck>,
    ) {
        // A caller gone before its answer needs none.
        reply.send(self.check_on_the_tip(block, checks, now)).ok();
    }

    /// What the tip says of `block` with `checks`; its scripts are for whoever asked.
    fn check_on_the_tip(
        &self,
        block: Block,
        checks: BlockChecks,
        now: UnixTimeSeconds,
    ) -> ChainCheck {
        let (Some(mining), Some(validator)) = (self.mining_service(), self.validator.as_ref())
        else {
            let reason = NO_CHAIN_STATE.to_owned();
            return ChainCheck::Judged(BlockCheckVerdict::not_judged(reason));
        };
        let chain = NodeTemplateChain::new(mining.parameters(), &self.active, validator.set());
        mining.check_on_the_chain(&chain, block, now, checks)
    }

    /// `getblocktemplate` in `proposal` mode: a block the node knows is answered from its index,
    /// any other judged on the tip.
    pub(super) fn answer_block_proposal(
        &self,
        block: Block,
        now: UnixTimeSeconds,
        reply: &Sender<ChainCheck>,
    ) {
        let checked = match self.known_block_verdict(&block) {
            Some(verdict) => ChainCheck::Judged(BlockCheckVerdict {
                verdict,
                debug: String::new(),
            }),
            None => self.check_on_the_tip(block, BlockChecks::PROPOSAL, now),
        };
        // A caller gone before its answer needs none.
        reply.send(checked).ok();
    }

    /// What the node answers for a block its index holds.
    fn known_block_verdict(&self, block: &Block) -> Option<ProposalVerdict> {
        let block_hash = block.header.block_hash();
        let is_held_for_false = self.session.invalid_blocks.contains(&block_hash)
            || self.false_blocks.contains(&block_hash);
        if is_held_for_false {
            return Some(ProposalVerdict::DuplicateInvalid);
        }
        if self.active.height_of(&block_hash).is_some() {
            return Some(ProposalVerdict::Duplicate);
        }
        let index_validity = self.session.storage.as_ref().and_then(|storage| {
            storage
                .index()
                .entry(&block_hash)
                .map(|entry| entry.validity)
        });
        match index_validity {
            Some(BlockValidity::Scripts) => return Some(ProposalVerdict::Duplicate),
            Some(BlockValidity::Failed) => return Some(ProposalVerdict::DuplicateInvalid),
            Some(BlockValidity::Header | BlockValidity::Transactions) => {
                return Some(ProposalVerdict::DuplicateInconclusive);
            }
            None => {}
        }
        if self.tree.get(&block_hash).is_some() {
            return Some(ProposalVerdict::DuplicateInconclusive);
        }
        None
    }

    /// A submitted block the follower refused, checked again on the tip by the `block-template`
    /// crate's judgement of a proposal.
    pub(super) fn tip_check_of_refused_block(
        &self,
        block: &Block,
        now: UnixTimeSeconds,
    ) -> Option<ProposalVerdict> {
        let mining = self.mining_service()?;
        let validator = self.validator.as_ref()?;
        let tip_hash = self.active.tip()?.block_hash;
        if block.header.previous_block_hash != tip_hash {
            return None;
        }
        let chain = NodeTemplateChain::new(mining.parameters(), &self.active, validator.set());
        let checked = mining.check_block_with(&chain, block, now, BlockChecks::ALL);
        Some(checked.verdict)
    }

    /// The mining service of the interfaces, when attached.
    fn mining_service(&self) -> Option<&MiningService> {
        self.interfaces
            .as_ref()
            .and_then(super::interfaces::AttachedInterfaces::mining)
    }
}
