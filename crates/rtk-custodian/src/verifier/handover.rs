//! PRD §7.11. Keep the complete redemption set and S_C commitment across the
//! barrier. Only hashes, release identifiers and redemption statuses leave custody.
use super::{Certificate, Installation, principal};
use crate::{
    Custodian, Error, Result,
    store::{HeadRecord, Write},
};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Signed, Statement};
use rtk_secrets::epoch::{
    AnchoredHead, Epoch, QuorumEvidence, StateHeads, TransitionDigest, VerifierSet,
};
use rtk_types::{Outcome, PrincipalId, Seq};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Barrier {
    pub head: AnchoredHead,
    pub digest: TransitionDigest,
    pub step: Option<Signed<super::AuthorizeRequest>>,
}
impl Statement for Barrier {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.custodian.transition-begin", KeyClass::Device)
    }
}
impl Barrier {
    pub fn hash(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.custodian.transition-begin",
            self,
        )?)
    }
    pub fn genesis(&self) -> Result<AnchoredHead> {
        Ok(AnchoredHead {
            sequence: Seq(self
                .head
                .sequence
                .0
                .checked_add(1)
                .ok_or(Outcome::EpochStale)?),
            epoch: Epoch {
                config: self.digest.successor.id,
                counter: 0,
            },
            ..self.head.clone()
        })
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Phase {
    Freeze,
    Accept,
    Activate,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ballot {
    pub barrier: [u8; 32],
    pub phase: Phase,
}
impl Statement for Ballot {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.custodian.transition-vote", KeyClass::Verifier)
    }
}
impl Ballot {
    pub fn signers(
        &self,
        pins: &Installation,
        votes: &[Signed<Self>],
    ) -> Result<BTreeSet<PrincipalId>> {
        if votes.len() > pins.keys.len() {
            return Err(Outcome::PolicyDenied.into());
        }
        let signers: BTreeSet<_> = pins
            .keys
            .iter()
            .filter(|key| {
                votes
                    .iter()
                    .any(|v| v.statement == *self && v.verify(key).is_ok())
            })
            .map(principal)
            .collect();
        if signers.len() < pins.set()?.threshold {
            return Err(Outcome::SecretBudgetUnreachable.into());
        }
        Ok(signers)
    }
}

impl Custodian {
    pub async fn prepare_handover(
        &self,
        successor: VerifierSet,
    ) -> Result<(Signed<Barrier>, Certificate)> {
        let mut durable = self.inner.durable.lock().await;
        if durable.handover.is_none() {
            self.refresh_deployment(&mut durable).await?;
        }
        if let Some(reason) = &durable.halted {
            return Err(reason.clone().into());
        }
        let head = durable.anchor.head().clone();
        // One root commits ALL sealed records, including every one of these registers.
        let root = head.digest;
        let digest = durable.verifier.preview_transition(
            successor,
            StateHeads {
                leakage: root,
                revocation: root,
                policy: root,
                releases: root,
                fingerprints: root,
                quarantine: root,
            },
        )?;
        let keys = self.inner.keys.clone();
        let step = durable.step.clone();
        let signed = self
            .compute(move || Signed::sign(Barrier { head, digest, step }, keys.device()))
            .await??;
        Ok((signed, durable.certificate.clone()))
    }

    /// Fence ordinary transactions with the same compare-and-swap they use
    /// to reserve a write. A crash from here on can resume only this barrier.
    pub async fn reserve_handover(&self, begin: &Signed<Barrier>) -> Result<()> {
        let mut durable = self.inner.durable.lock().await;
        let b = begin.verify(&self.identity().statement_key)?;
        let barrier = b.hash()?;
        if !self.installed()
            || durable.halted.is_some()
            || b.head != *durable.anchor.head()
            || durable.handover.is_some_and(|held| held != barrier)
        {
            return Err(Outcome::EpochStale.into());
        }
        if durable.handover.is_none() {
            let expected = durable.head_record();
            let mut head = expected.clone();
            head.handover = Some(barrier);
            self.inner
                .store
                .commit(Write {
                    expected: Some(expected),
                    head,
                    puts: Vec::new(),
                    deletes: Vec::new(),
                    seeds: None,
                    verifier: rtk_codec::to_vec(&durable.verifier)?,
                })
                .await?;
            durable.handover = Some(barrier);
        }
        Ok(())
    }

    /// The role driver verifies the independent witness checkpoint before this call.
    /// A successful write retires this instance. Reopen with the successor's pins.
    pub async fn finish_handover(
        self,
        old: &Installation,
        new: &Installation,
        begin: &Signed<Barrier>,
        frozen: &[Signed<Ballot>],
        active: &[Signed<Ballot>],
    ) -> Result<()> {
        let mut durable = self.inner.durable.lock().await;
        let b = begin.verify(&self.identity().statement_key)?;
        let barrier = b.hash()?;
        let current = self.inner.verifier.as_ref().ok_or(Outcome::EpochStale)?;
        if durable.halted.is_some()
            || durable.handover != Some(barrier)
            || !current.installed
            || old.set()? != current.set
            || b.head != *durable.anchor.head()
            || b.digest.successor != new.set()?
            || b.digest.old_epoch != durable.verifier.epoch()
        {
            return Err(Outcome::EpochStale.into());
        }
        let mut verifier = durable.verifier.clone();
        let command = verifier.transition_command(&b.digest.successor, &b.digest.heads)?;
        let proof = QuorumEvidence {
            epoch: b.head.epoch,
            command,
            signers: Ballot {
                barrier,
                phase: Phase::Freeze,
            }
            .signers(old, frozen)?,
        };
        let digest = verifier.begin_transition(
            b.digest.successor.clone(),
            b.digest.heads.clone(),
            Some(&proof),
            true,
        )?;
        if digest != b.digest {
            return Err(Error::policy("handover state changed"));
        }
        let signers = Ballot {
            barrier,
            phase: Phase::Activate,
        }
        .signers(new, active)?;
        verifier.adopt(&digest, &signers, true)?;
        let counter = self.next_counter(&durable);
        let write = Write {
            expected: Some(durable.head_record()),
            head: HeadRecord {
                anchored: b.genesis()?,
                handover: None,
                pending: None,
                step: None,
                counter,
                certificate: Vec::new(),
            },
            puts: Vec::new(),
            deletes: Vec::new(),
            seeds: None,
            verifier: rtk_codec::to_vec(&verifier)?,
        };
        durable.halted = Some(Outcome::EpochStale);
        self.inner.store.commit(write).await?;
        self.advance_key_store(counter);
        Ok(())
    }
}
