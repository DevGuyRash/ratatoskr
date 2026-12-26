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
//! An envelope sealed to the old key that was still under way is never opened: `decrypt-failed`
//! tells its sender to read this custodian's key again and seal anew.
use crate::custodian::Custodian;
use crate::envelope::{PolicyBundle, reseal};
use crate::error::{Error, Result};
use crate::protocol::CustodianIdentity;
use rtk_crypto::{VerifyingKey, X25519Public};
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
    /// device signing key needs continuity from the pinned one (§4.5).
    pub async fn provision_device(
        &self,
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
                            .verify()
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
        let named = self
            .named_device(evidence.named.statement.principal, evidence)
            .await?;
        if named
            .custodian
            .as_ref()
            .is_none_or(|cert| cert.statement.custodian_key != self.identity().custodian_key)
        {
            return Err(Error::policy("device does not certify this custodian"));
        }
        self.provision_device(named.device, named.key, rotations)
            .await
    }

    /// Make the key that will follow the one in force, and show it for its device to certify.
    /// Nothing changes until [`Self::rotate_key`]; making another forgets this one, and so does
    /// a restart.
    pub async fn next_key(&self) -> Result<X25519Public> {
        let mut staged = self.inner.next_recipient.lock().await;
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
        rotation.check(keys.custodian_key(), next)?;
        // Every commit waits from here on, so no value is accepted under the old key meanwhile.
        let mut durable = self.inner.durable.lock().await;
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
        let held = (
            durable.state.handles.clone(),
            durable.state.pending.clone(),
            durable.state.issuance.clone(),
        );
        let worker = keys.clone();
        let (handles, pending, issuance) = self
            .compute(move || -> Result<_> {
                let keys = &worker;
                let old = keys.custodian_key();
                let (mut handles, mut pending, mut issuance) = held;
                // A burned secret has no envelope: there is nothing of it to carry over.
                handles.retain(|_, record| record.envelope.is_some());
                for record in handles.values_mut() {
                    if let Some(envelope) = &mut record.envelope {
                        *envelope = reseal(keys, envelope, &record.bundle.policy, next)?;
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
                for issued in issuance.pending.values_mut() {
                    let policy = PolicyBundle::decode(&issued.payload.policy)?.policy;
                    for envelope in &mut issued.payload.envelopes {
                        if envelope.custodian_key == old {
                            *envelope = reseal(keys, envelope, &policy, next)?;
                        }
                    }
                }
                Ok((handles, pending, issuance))
            })
            .await??;
        let (count, staged_count) = (handles.len(), pending.len());
        let changes = {
            let mut txn = crate::commit::Txn::new(&durable.state);
            for (handle, record) in handles {
                txn.put_handle(handle, record);
            }
            for (handle, import) in pending {
                txn.put_pending(handle, import);
            }
            if !issuance.pending.is_empty() || !issuance.deliveries.is_empty() {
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
        keys.destroy_replaced(self.key_store())?;
        tracing::info!(
            held = count,
            pending = staged_count,
            "custodian key rotated"
        );
        Ok(self.identity())
    }
}
