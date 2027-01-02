//! Rotating the custodian key (PRD §4.5, §7.4, §7.11): what ends an envelope once and for all.
//!
//! The custodian makes the next recipient key and shows its public half; the device that
//! certifies this custodian signs it ([`KeyRotation`]); and in one anchored commit every value
//! held here is sealed again to it, the seed store takes the new key, and the replaced one is
//! gone from both. A crash leaves either the old custodian, whole, or the new one, whole.
//!
//! The policies do not change: they still name the key they were signed for, and this custodian
//! answers to that name. So a partitioned slice keeps its identifier and its spent counter, a
//! lineage keeps its spent bits, and nothing is spent twice or minted again.
//!
//! A late envelope for the retired key stays closed. The receiver requests a replacement
//! from the sender's saved delivery and acknowledges it after acceptance.
use crate::custodian::Custodian;
use crate::envelope::{PolicyBundle, reseal};
use crate::error::{Error, Result};
use crate::protocol::CustodianIdentity;
use rtk_crypto::{VerifyingKey, X25519Public};
use rtk_env::log::{Step, note};
use rtk_proto::{CustodianKeyCertificate, Signed};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};

/// The certifying device's word for a rotation: its certificates of the present key and the next.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotation {
    /// The key in force, as the device certifies it.
    pub old: Signed<CustodianKeyCertificate>,
    /// The key this custodian made to follow it.
    pub new: Signed<CustodianKeyCertificate>,
    /// The device's key.
    pub device_key: VerifyingKey,
    /// Sealed copies that only the endpoint has, pending first use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unopened: Vec<(rtk_secrets::policy::UsePolicy, rtk_proto::SecretEnvelope)>,
}

impl KeyRotation {
    fn check(&self, old: X25519Public, new: X25519Public) -> Result<()> {
        for certificate in [&self.old, &self.new] {
            certificate.verify(&self.device_key).map_err(|_| {
                Error::new(
                    Outcome::SignatureInvalid,
                    "custodian key certificate of another device",
                )
            })?;
        }
        if self.old.statement.device != self.new.statement.device
            || self.old.statement.custodian_key != old
            || self.new.statement.custodian_key != new
            || self.new.statement.issued_at < self.old.statement.issued_at
        {
            return Err(Error::policy(
                "the certificates are not of this custodian's present and next key",
            ));
        }
        Ok(())
    }
}

impl Custodian {
    /// Installation-time binding, never part of a rotation request. A new
    /// device signing key needs continuity from the pinned one, signed for `principal` (§4.5).
    pub async fn provision_device(
        &self,
        principal: rtk_types::PrincipalId,
        device: rtk_types::DeviceId,
        key: VerifyingKey,
        rotations: &[rtk_identity::DeviceKeyRotation],
    ) -> Result<()> {
        self.transact(|txn, _| {
            if let Some((id, mut held)) = txn.meta().certifier {
                if id != device {
                    return Err(Error::policy("another certifying device"));
                }
                if held == key {
                    return Ok(());
                }
                for rotation in rotations {
                    if rotation.device == device && rotation.old_key == held {
                        rotation
                            .verify(principal)
                            .map_err(|_| Error::policy("device rotation continuity"))?;
                        held = rotation.new_key;
                    }
                }
                if held != key {
                    return Err(Error::policy("another certifying key"));
                }
            }
            txn.meta_mut().certifier = Some((device, key));
            Ok(())
        })
        .await
    }

    /// Provision an installed custodian only on the authority's statement
    /// and log proof of a device that already certifies its present key.
    pub async fn provision_named_device(
        &self,
        evidence: &crate::KeyEvidence,
        rotations: &[rtk_identity::DeviceKeyRotation],
    ) -> Result<()> {
        let principal = evidence.named.statement.principal;
        let named = self.named_device(principal, evidence).await?;
        if named
            .custodian
            .as_ref()
            .is_none_or(|cert| cert.statement.custodian_key != self.identity().custodian_key)
        {
            return Err(Error::policy("device does not certify this custodian"));
        }
        self.counter_in_log(&evidence.lookup.entry)?;
        self.provision_device(principal, named.device, named.key, rotations)
            .await
    }

    /// Make the key that will follow the one in force, and show it for its device to certify.
    /// Nothing changes until [`Self::rotate_key`]; making another forgets this one, and so does
    /// a restart.
    pub async fn next_key(&self) -> Result<X25519Public> {
        let mut staged = self.inner.next_recipient.lock().await;
        let mut durable = self.inner.durable.lock().await;
        self.refresh_deployment(&mut durable).await?;
        let next = self
            .inner
            .keys
            .next_recipient(self.key_store(), self.rng().as_mut())?;
        let public = next.0.public();
        *staged = Some(next);
        Ok(public)
    }

    /// Put the key [`Self::next_key`] made in force: seal every held value to it again and
    /// destroy the replaced one. While an effect is being carried out here the rotation is
    /// `overloaded` and changes nothing.
    pub async fn rotate_key(&self, rotation: &KeyRotation) -> Result<CustodianIdentity> {
        let mut staged = self.inner.next_recipient.lock().await;
        let next = staged
            .as_ref()
            .ok_or_else(|| Error::new(Outcome::NotFound, "no next custodian key"))?
            .0
            .public();
        let keys = &self.inner.keys;

        // Every commit waits from here on, so no value is accepted under the old key meanwhile.
        let mut durable = self.inner.durable.lock().await;
        self.refresh_deployment(&mut durable).await?;
        rotation.check(keys.custodian_key(), next)?;
        if durable.state.meta.certifier
            != Some((rotation.old.statement.device, rotation.device_key))
        {
            return Err(Error::policy(
                "rotation needs this custodian's provisioned device",
            ));
        }
        if let Some(outcome) = &durable.halted {
            return Err(Error::new(outcome.clone(), "custodian halted"));
        }
        // An effect between its call and its record holds the value opened under the old key.
        if !self
            .inner
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
        {
            return Err(Error::new(
                Outcome::Overloaded,
                "a secret is in use; rotate again once it is done",
            ));
        }
        if durable
            .state
            .handles
            .values()
            .filter(|record| record.envelope.is_some())
            .map(|record| &record.bundle.policy)
            .chain(
                durable
                    .state
                    .pending
                    .values()
                    .map(|import| &import.bundle.policy),
            )
            .any(|policy| keys.would_forget(policy))
        {
            return Err(Error::policy(
                "a held secret was issued too many rotations ago to be kept through another: issue it again or burn it first",
            ));
        }
        let mut deferred = durable.state.deferred.clone();
        for (policy, envelope) in &rotation.unopened {
            let handle = policy.handle;
            if durable
                .state
                .handles
                .get(&handle)
                .is_some_and(|held| held.bundle.policy == *policy)
            {
                continue;
            }
            let original = rtk_crypto::sha256(&rtk_codec::to_vec(envelope)?);
            if let Some(held) = deferred.get(&handle) {
                if held.policy == *policy && held.original == original {
                    continue;
                }
                return Err(Error::policy(
                    "conflicting unaccepted envelopes for a secret",
                ));
            }
            if envelope.custodian_key != keys.custodian_key()
                || durable.state.registry.slot_terminated(handle)
            {
                return Err(Error::policy(
                    "an endpoint envelope cannot be carried forward",
                ));
            }
            deferred.insert(
                handle,
                crate::state::Deferred {
                    policy: policy.clone(),
                    original,
                    envelope: envelope.clone(),
                },
            );
        }
        let mut exchanges: Vec<_> = durable
            .state
            .attempts
            .iter()
            .filter_map(|(id, attempt)| {
                (attempt.created.is_some()
                    || attempt.use_name == crate::settle::EXCHANGE
                        && matches!(attempt.stage, crate::state::AttemptStage::Done { .. }))
                .then_some((*id, attempt))
            })
            .map(|(id, attempt)| (id, attempt.clone()))
            .collect();
        let held = (
            durable.state.handles.clone(),
            durable.state.pending.clone(),
            durable.state.issuance.clone(),
        );
        let worker = keys.clone();
        let (handles, pending, issuance, deferred, exchanges) = self
            .compute(move || -> Result<_> {
                let keys = &worker;
                let old = keys.custodian_key();
                let (mut handles, mut pending, mut issuance) = held;
                // A burned secret has no envelope: there is nothing of it to carry over.
                handles
                    .retain(|_, record| record.envelope.is_some() || !record.replaced.is_empty());
                for record in handles.values_mut() {
                    if let Some(envelope) = &mut record.envelope {
                        *envelope = reseal(keys, envelope, &record.bundle.policy, next)?;
                    }
                    for old in record.replaced.values_mut() {
                        old.envelope = reseal(keys, &old.envelope, &old.policy, next)?;
                    }
                }
                for import in pending.values_mut() {
                    if let Some(staged) = &mut import.staged {
                        let policy = crate::ingest::staging(&import.bundle.policy);
                        *staged = reseal(keys, staged, &policy, next)?;
                    }
                    if let Some(payload) = &mut import.sealed {
                        for envelope in &mut payload.envelopes {
                            if envelope.custodian_key == old {
                                *envelope = reseal(keys, envelope, &import.bundle.policy, next)?;
                            }
                        }
                    }
                }
                for row in issuance.deliveries.values_mut() {
                    row.staged = reseal(
                        keys,
                        &row.staged,
                        &crate::ingest::staging(&row.policy),
                        next,
                    )?;
                }
                let carry = |payload: &mut rtk_proto::SecretPayload| -> Result<()> {
                    let policy = PolicyBundle::decode(&payload.policy)?.policy;
                    for envelope in &mut payload.envelopes {
                        if envelope.custodian_key == old {
                            if keys.would_forget(&policy) {
                                return Err(Error::policy(
                                    "a pending credential still names the oldest key",
                                ));
                            }
                            *envelope = reseal(keys, envelope, &policy, next)?;
                        }
                    }
                    Ok(())
                };
                for issued in issuance.quarantined.values_mut() {
                    carry(&mut issued.payload)?;
                }
                for held in deferred.values_mut() {
                    if keys.would_forget(&held.policy) {
                        return Err(Error::policy("an unused secret still names the oldest key"));
                    }
                    held.envelope = reseal(keys, &held.envelope, &held.policy, next)?;
                }
                for (_, attempt) in &mut exchanges {
                    let answer = match (&mut attempt.created, &mut attempt.stage) {
                        (Some(created), _) => Some(&mut **created),
                        (None, crate::state::AttemptStage::Done { output, .. }) => Some(output),
                        _ => None,
                    };
                    if let Some(output) = answer {
                        let mut answer =
                            rtk_codec::from_slice::<crate::protocol::IngestAnswer>(output)
                                .map_err(Error::unreadable)?;
                        if let crate::protocol::IngestAnswer::Sealed { payload, twin, .. } =
                            &mut answer
                        {
                            carry(payload)?;
                            if let Some(twin) = twin {
                                carry(twin)?;
                            }
                            *output = rtk_codec::to_vec(&answer)?;
                        }
                    }
                }
                Ok((handles, pending, issuance, deferred, exchanges))
            })
            .await??;
        let (count, staged_count) = (handles.len(), pending.len());
        let changes = {
            let mut txn = crate::commit::Txn::new(&durable.state);
            for (handle, held) in deferred {
                txn.put_deferred(handle, held);
            }
            for (id, attempt) in exchanges {
                txn.put_attempt(id, attempt);
            }
            for (handle, record) in handles {
                txn.put_handle(handle, record);
            }
            for (handle, import) in pending {
                txn.put_pending(handle, import);
            }
            if !issuance.quarantined.is_empty() || !issuance.deliveries.is_empty() {
                *txn.issuance_mut() = issuance;
            }
            txn.meta_mut().custodian = next;
            txn.finish()
        };
        let Some((recipient, wrapped)) = staged.take() else {
            return Err(Error::new(Outcome::NotFound, "no next custodian key"));
        };
        rtk_env::failpoint!("custodian.rotation.before_commit")?;
        self.commit_with(&mut durable, changes, Some(rtk_codec::to_vec(&wrapped)?))
            .await?;
        rtk_env::failpoint!("custodian.rotation.after_commit")?;
        keys.adopt(recipient);
        // The new key is in force. The next start destroys what the key store kept of the old one.
        if let Err(error) = keys.destroy_replaced(self.key_store()) {
            note!(
                Warn,
                Step::Custodian,
                "replaced custodian key not destroyed; the next start tries again",
                outcome = error.outcome
            );
        }
        note!(
            Info,
            Step::Custodian,
            "custodian key rotated",
            held = count,
            pending = staged_count
        );
        Ok(self.identity())
    }
}
