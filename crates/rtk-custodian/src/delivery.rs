//! PRD §4.5, §7.11. Only the sealer can repair an envelope in flight. Keep a
//! staging seal, never a second registration, grant, use state or transfer.
use crate::custodian::Custodian;
use crate::envelope;
use crate::error::{Error, Result};
use crate::ingest::staging;
use crate::value::SecretValue;
use rtk_crypto::X25519Public;
use rtk_proto::{CustodianRecipient, SecretEnvelope};
use rtk_secrets::policy::UsePolicy;
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Delivery {
    pub policy: UsePolicy,
    pub staged: SecretEnvelope,
    target: CustodianRecipient,
    allow_partner: bool,
}

impl Delivery {
    fn recipient(&self) -> (CustodianRecipient, bool) {
        (self.target.clone(), self.allow_partner)
    }
}

impl Custodian {
    /// At ledger upkeep, discard obsolete seals but never permit a
    /// retired relay request to debit another generation.
    pub(crate) async fn prune_deliveries(&self) -> Result<()> {
        let now = self.now();
        let ended = |state: &crate::state::State, copy: &crate::protocol::RelayCopy| {
            copy.handle.expiry() <= now
                || state.handles.get(&copy.handle.id()).is_none_or(|parent| {
                    parent.revoked
                        || parent.envelope.is_none()
                        || parent.bundle.policy.generation != copy.generation
                })
        };
        if self
            .read(|state, _| {
                let saved = &state.issuance;
                Ok(saved.relays.values().any(|copy| ended(state, copy))
                    || saved
                        .deliveries
                        .values()
                        .any(|row| row.policy.expires <= now))
            })
            .await?
        {
            self.transact(|txn, durable| {
                let saved = txn.issuance_mut();
                saved.deliveries.retain(|_, row| row.policy.expires > now);
                saved.relays.retain(|id, copy| {
                    if ended(&durable.state, copy) {
                        saved.retired_relays.insert(*id);
                        return false;
                    }
                    true
                });
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    pub(crate) fn keep_delivery(
        &self,
        txn: &mut crate::commit::Txn<'_>,
        policy: &UsePolicy,
        sender: rtk_types::PrincipalId,
        staged: &SecretEnvelope,
        envelopes: &[SecretEnvelope],
    ) -> Result<()> {
        let now = self.now();
        for sealed in envelopes {
            if sealed.custodian_key == self.inner.keys.custodian_key() {
                continue;
            }
            let Some(named) = policy
                .recipients
                .iter()
                .find(|r| r.device == Some(sealed.device))
            else {
                continue;
            };
            let target = CustodianRecipient {
                principal: named.principal,
                device: sealed.device,
                custodian_key: sealed.custodian_key,
            };
            let copies = &mut txn.issuance_mut().deliveries;
            copies.retain(|_, row| row.policy.expires > now);
            copies.insert(
                sealed.delivery_id()?,
                Delivery {
                    policy: policy.clone(),
                    staged: staged.clone(),
                    allow_partner: named.principal != sender && named.principal != policy.creator,
                    target,
                },
            );
        }
        Ok(())
    }

    pub(crate) async fn stage_delivery(
        &self,
        value: &SecretValue,
        space: rtk_types::SpaceId,
        policy: &UsePolicy,
        envelopes: &[SecretEnvelope],
    ) -> Result<()> {
        if envelopes
            .iter()
            .all(|e| e.custodian_key == self.inner.keys.custodian_key())
        {
            return Ok(());
        }
        self.transact(|txn, _| {
            if txn.registry().slot_terminated(policy.handle) {
                return Err(Outcome::NotFound.into());
            }
            let staged = envelope::seal(
                value,
                &staging(policy),
                &CustodianRecipient {
                    principal: policy.creator,
                    device: rtk_types::DeviceId::from_bytes([0; 16]),
                    custodian_key: self.inner.keys.custodian_key(),
                },
                space,
            )?;
            self.keep_delivery(txn, policy, policy.creator, &staged, envelopes)
        })
        .await
    }

    /// Only a successor certified by the very device originally approved may
    /// replace its transport key. The original acceptance remains in force.
    pub async fn redeliver(
        &self,
        id: [u8; 32],
        next: X25519Public,
        proof: Option<&crate::KeyEvidence>,
    ) -> Result<SecretEnvelope> {
        if self.serves_bridge() {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        let missing = || Error::from(Outcome::NotFound);
        let (target, allow_partner) = self
            .read(|state, _| {
                Ok(state
                    .issuance
                    .deliveries
                    .get(&id)
                    .filter(|row| row.policy.expires > self.now())
                    .ok_or_else(missing)?
                    .recipient())
            })
            .await?;
        if next == target.custodian_key {
            return Err(Outcome::PolicyInputStale.into());
        }
        if !self.takes_named_keys() {
            let proof = proof.ok_or_else(|| Error::from(Outcome::PolicyInputStale))?;
            let (named, current) = self
                .certified_recipient(&target, proof, allow_partner)
                .await?;
            if named
                .custodian
                .is_some_and(|c| c.statement.custodian_class == rtk_types::CustodianClass::Sc3)
                && self
                    .read(|state, _| {
                        Ok(state
                            .issuance
                            .deliveries
                            .get(&id)
                            .is_some_and(|row| row.policy.creator != target.principal))
                    })
                    .await?
            {
                return Err(Outcome::UnsupportedForRecipient.into());
            }
            if current != next {
                return Err(Outcome::PolicyInputStale.into());
            }
        }
        self.read(|state, _| {
            let row = state
                .issuance
                .deliveries
                .get(&id)
                .filter(|r| r.policy.expires > self.now() && r.target == target)
                .ok_or_else(missing)?;
            let (space, value) =
                envelope::open_scoped(&self.inner.keys, &row.staged, &staging(&row.policy))?;
            envelope::seal(
                &value,
                &row.policy,
                &CustodianRecipient {
                    custodian_key: next,
                    ..target.clone()
                },
                space.ok_or(Outcome::PolicyDenied)?,
            )
        })
        .await
    }

    /// Forget only this delivery after receipt, including an acknowledgment
    /// crossing a late request. No uses or other recipients are affected.
    pub async fn delivered(
        &self,
        receipt: &rtk_proto::Signed<rtk_proto::SecretReceipt>,
        proof: Option<&crate::KeyEvidence>,
    ) -> Result<()> {
        let id = receipt.statement.delivery;
        let Some((target, allow_partner)) = self
            .read(|state, _| Ok(state.issuance.deliveries.get(&id).map(Delivery::recipient)))
            .await?
        else {
            return Ok(());
        };
        if receipt.statement.principal != target.principal
            || receipt.statement.device != target.device
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        if !self.takes_named_keys() {
            let proof = proof.ok_or_else(|| Error::from(Outcome::PolicyInputStale))?;
            let (named, _) = self
                .certified_recipient(&target, proof, allow_partner)
                .await?;
            if named.device != target.device {
                return Err(Outcome::SignatureInvalid.into());
            }
            receipt.verify(&named.key)?;
        }
        self.transact(|txn, _| {
            let saved = txn.issuance_mut();
            saved.deliveries.remove(&id);
            for copy in saved.relays.values_mut() {
                if let Some(payload) = &copy.payload
                    && let [envelope] = payload.envelopes.as_slice()
                    && envelope.delivery_id()? == id
                {
                    copy.payload = None;
                }
            }
            Ok(())
        })
        .await
    }
}
