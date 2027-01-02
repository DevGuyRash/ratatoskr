//! The step that moves a sequenced spend register on (§7.11), apart from the record that keeps it.
//! What it decides depends on its arguments alone, so a recorded step can be decided again (§15.4).
use crate::{Custodian, Error, Result, protocol::ReserveProofItem, state::HandleRecord};
use rtk_broker::KeyChange;
use rtk_crypto::VerifyingKey;
use rtk_secrets::{CustodianId, policy::UsePolicy, sealed_register::SealedSpendLog};
use rtk_types::{Outcome, Seq};
use std::collections::BTreeMap;

/// The keys a page is verified with.
#[derive(Clone)]
#[cfg_attr(feature = "test-support", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct Signers {
    sequencer: VerifyingKey,
    /// The servers before it, each with the last position it signed.
    former: Vec<(Seq, VerifyingKey)>,
    custodians: BTreeMap<CustodianId, VerifyingKey>,
    /// The changes of server keys that this custodian followed.
    changes: Vec<KeyChange>,
}

impl Signers {
    /// The key that `item` counts under, of the server that `key` once named: the one in use now,
    /// or a replaced one that had vouched for exactly this position. Whoever holds a replaced key
    /// can sign any other position with it today.
    fn of(&self, key: &VerifyingKey, item: &ReserveProofItem) -> VerifyingKey {
        let newest = |key: &VerifyingKey| {
            let mut newest = *key;
            // Each key is left once.
            for _ in &self.changes {
                let mut changes = self.changes.iter();
                let Some(change) = changes.find(|change| change.previous == newest) else {
                    break;
                };
                newest = change.broker;
            }
            newest
        };
        let present = newest(key);
        if item.annotation.verify(&present).is_ok() {
            return present;
        }
        rtk_broker::cut::voucher(&item.vouched, &item.annotation, |retired| {
            let mut changes = self.changes.iter();
            changes
                .find(|change| change.previous == *retired && newest(retired) == present)
                .cloned()
        })
        .unwrap_or(present)
    }

    /// Verify `items`, the positions right after `log`, and apply them.
    pub(crate) fn replay(
        &self,
        log: &mut SealedSpendLog,
        policy: &UsePolicy,
        terminal: Seq,
        items: &[&ReserveProofItem],
    ) -> Result<()> {
        // Each server signed the part of the log that was its own.
        let mut rest = items;
        let servers = self.former.iter().map(|(end, key)| (Some(*end), key));
        for (end, key) in servers.chain([(None, &self.sequencer)]) {
            let own = end.map_or(rest.len(), |end| {
                rest.partition_point(|item| item.annotation.statement.seq <= end)
            });
            let (part, later) = rest.split_at(own);
            let end = end.map_or(terminal, |end| terminal.min(end));
            let signed: Vec<_> = part
                .iter()
                .map(|item| (self.of(key, item), item.borrowed()))
                .collect();
            for run in signed.chunk_by(|a, b| a.0 == b.0) {
                let page: Vec<_> = run.iter().map(|(_, item)| *item).collect();
                log.replay_page(policy, &run[0].0, &self.custodians, end, &page)?;
            }
            rest = later;
        }
        Ok(())
    }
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
        .collect();
    if terminal <= through || fresh.is_empty() {
        return Ok(None);
    }
    let mut log = log.clone();
    signers.replay(&mut log, policy, terminal, &fresh)?;
    Ok(Some(log))
}

impl Custodian {
    /// The keys that the spend register of `record`'s space is verified with.
    pub(crate) fn register_signers(&self, record: &HandleRecord) -> Result<Signers> {
        let sequencer = record.sequencer.ok_or_else(|| {
            Error::new(
                Outcome::PolicyInputStale,
                "the space sequencer's key is unknown",
            )
        })?;
        let mut custodians = record.signers();
        custodians.insert(
            self.inner.keys.named_in(&record.bundle.policy),
            self.inner.keys.statement_key(),
        );
        Ok(Signers {
            sequencer,
            former: self.followed(&record.space).map_or(vec![], |at| at.former),
            custodians,
            changes: self.key_changes(),
        })
    }

    /// Verify and apply the space's next positions after what `record` holds. Whether it moved.
    pub(crate) fn advance_register(
        &self,
        record: &mut HandleRecord,
        terminal: Seq,
        items: &[ReserveProofItem],
    ) -> Result<bool> {
        let policy = &record.bundle.policy;
        let signers = self.register_signers(record)?;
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
