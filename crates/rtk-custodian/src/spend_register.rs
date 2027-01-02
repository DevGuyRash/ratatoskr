//! The step that moves a sequenced spend register on (§7.11), apart from the record that keeps it.
//! What it decides depends on its arguments alone, so a recorded step can be decided again (§15.4).
use crate::{Custodian, Error, Result, protocol::ReserveProofItem, state::HandleRecord};
use rtk_crypto::VerifyingKey;
use rtk_secrets::{CustodianId, policy::UsePolicy, sealed_register::SealedSpendLog};
use rtk_types::{Outcome, Seq};
use std::collections::BTreeMap;

/// The keys a page is verified with.
#[derive(Clone)]
#[cfg_attr(feature = "test-support", derive(serde::Serialize, serde::Deserialize))]
struct Signers {
    sequencer: VerifyingKey,
    /// The servers before it, each with the last position it signed.
    former: Vec<(Seq, VerifyingKey)>,
    custodians: BTreeMap<CustodianId, VerifyingKey>,
}

/// Verify the space's next positions after `log` and apply them. None where nothing is new:
/// positions already verified are skipped.
fn advanced(
    log: &SealedSpendLog,
    policy: &UsePolicy,
    signers: &Signers,
    terminal: Seq,
    items: &[ReserveProofItem],
) -> Result<Option<SealedSpendLog>> {
    let through = log.through();
    let fresh: Vec<_> = items
        .iter()
        .filter(|item| item.annotation.statement.seq > through)
        .map(ReserveProofItem::borrowed)
        .collect();
    if terminal <= through || fresh.is_empty() {
        return Ok(None);
    }
    let mut log = log.clone();
    // Each server signed the part of the log that was its own.
    let mut rest = fresh.as_slice();
    for (end, key) in &signers.former {
        let own = rest.partition_point(|item| item.annotation.statement.seq <= *end);
        let (part, later) = rest.split_at(own);
        if !part.is_empty() {
            let end = terminal.min(*end);
            log.replay_page(policy, key, &signers.custodians, end, part)?;
        }
        rest = later;
    }
    if !rest.is_empty() {
        log.replay_page(
            policy,
            &signers.sequencer,
            &signers.custodians,
            terminal,
            rest,
        )?;
    }
    Ok(Some(log))
}

impl Custodian {
    /// Verify and apply the space's next positions after what `record` holds. Whether it moved.
    pub(crate) fn advance_register(
        &self,
        record: &mut HandleRecord,
        terminal: Seq,
        items: &[ReserveProofItem],
    ) -> Result<bool> {
        let sequencer = record.sequencer.ok_or_else(|| {
            Error::new(
                Outcome::PolicyInputStale,
                "the space sequencer's key is unknown",
            )
        })?;
        let policy = &record.bundle.policy;
        let mut custodians = record.signers();
        custodians.insert(
            self.inner.keys.named_in(policy),
            self.inner.keys.statement_key(),
        );
        let signers = Signers {
            sequencer,
            former: self.followed(&record.space).map_or(vec![], |at| at.former),
            custodians,
        };
        let log = record.register()?;
        let next = advanced(&log, policy, &signers, terminal, items);
        #[cfg(feature = "test-support")]
        self.record_step(&log, policy, &signers, terminal, items, &next)?;
        let Some(next) = next? else {
            return Ok(false);
        };
        record.spend = Some(next);
        Ok(true)
    }
}

#[cfg(feature = "test-support")]
mod recorded {
    use super::*;
    use rtk_types::HasOutcome;

    pub const MACHINE: &str = "runtime.secret-register";

    #[derive(serde::Serialize, serde::Deserialize)]
    struct Step {
        log: SealedSpendLog,
        policy: UsePolicy,
        signers: Signers,
        terminal: Seq,
        items: Vec<ReserveProofItem>,
    }

    fn encoded(decision: &Result<Option<SealedSpendLog>>) -> Result<Vec<u8>> {
        Ok(rtk_codec::to_vec(
            &decision.as_ref().map_err(HasOutcome::outcome),
        )?)
    }

    /// Decide a recorded step again, encoded as the custodian encoded what it decided.
    pub fn replay(input: &[u8], limits: rtk_codec::Limits) -> Result<Vec<u8>> {
        let step: Step = rtk_codec::from_slice_with_limits(input, limits)?;
        encoded(&advanced(
            &step.log,
            &step.policy,
            &step.signers,
            step.terminal,
            &step.items,
        ))
    }

    impl Custodian {
        /// Record what this custodian decides about its spend registers. A record holds the opened
        /// `state` messages of the space, so only a test may ask for it. False where one listens.
        pub fn trace_decisions(&self, sink: std::sync::Arc<dyn rtk_env::TraceSink>) -> bool {
            self.inner.trace.set(sink).is_ok()
        }

        pub(super) fn record_step(
            &self,
            log: &SealedSpendLog,
            policy: &UsePolicy,
            signers: &Signers,
            terminal: Seq,
            items: &[ReserveProofItem],
            decision: &Result<Option<SealedSpendLog>>,
        ) -> Result<()> {
            let Some(sink) = self.inner.trace.get() else {
                return Ok(());
            };
            let step = Step {
                log: log.clone(),
                policy: policy.clone(),
                signers: signers.clone(),
                terminal,
                items: items.to_vec(),
            };
            sink.record(rtk_env::TraceRecord::new(
                MACHINE,
                rtk_codec::to_vec(&step)?,
                encoded(decision)?,
                self.now(),
            ));
            Ok(())
        }
    }
}
#[cfg(feature = "test-support")]
pub use recorded::{MACHINE, replay};
