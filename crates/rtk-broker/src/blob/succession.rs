//! Sealed file state for sequencer succession (§§7.9, 18.4, 19).
//! The appointment driver validates the decision and prefix first. Both
//! tenures use the same fenced primary and immutable chunk volume. The
//! successor has separate broker keys. No old private key moves.
use super::{Binding, BlobStore, FileRecovery, inventory_key};
use crate::{
    BrokerError, BrokerKeys, BrokerResult, sequencer_key,
    wire::{LogRecord, decode, encode, state_key},
};
use rtk_crypto::{HpkeEnvelope, KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{BrokerId, Signed, Statement, files::SequencerKey};
use rtk_retention::policy::AttachmentFloors;
use rtk_store::{
    JournalApplier, JournalStore, PrimaryStore, SequencedTxn, SequencerLease, StateTable,
};
use rtk_types::{Outcome, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::path::Path;

const DOMAIN: &[u8] = b"ratatoskr.file-succession/1";
const TABLE: StateTable = StateTable::Registers;

fn fenced() -> BrokerError {
    BrokerError::refused(Outcome::Fenced)
}
pub(super) fn fence_key() -> rtk_proto::DedupKey {
    state_key("file-holder", b"")
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
enum Fence {
    Active(SequencerLease),
    Frozen(Appointment),
}

pub(super) fn check(value: Option<Vec<u8>>, broker: BrokerId) -> BrokerResult<()> {
    if let Some(bytes) = value
        && !matches!(decode::<Fence>(&bytes)?,Fence::Active(lease) if lease.holder==broker)
    {
        return Err(fenced());
    }
    Ok(())
}

/// The old and new holders and the exact prefix agreed by the quorum.
/// This is an operator interface, never a client-supplied wire request.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Appointment {
    pub former: SequencerLease,
    pub successor: SequencerLease,
    pub space: SpaceId,
    pub through: Seq,
    /// Digest of the verified history, including any burned positions.
    pub anchor: [u8; 32],
}

/// Called under the predecessor lease in the same primary transaction
/// that transfers the space. Required even if nobody can seal a transfer.
/// The appointment driver has verified the prefix and the electorate.
pub async fn freeze(tx: &mut impl SequencedTxn, appointment: Appointment) -> BrokerResult<()> {
    if appointment.former.generation >= appointment.successor.generation {
        return Err(fenced());
    }
    let frozen = Fence::Frozen(appointment);
    if let Some(bytes) = tx.get(TABLE, fence_key()).await? {
        match decode::<Fence>(&bytes)? {
            prior if prior == frozen => return Ok(()),
            Fence::Active(lease)
                if lease.holder == appointment.former.holder
                    && lease.generation <= appointment.former.generation => {}
            _ => return Err(fenced()),
        }
    }
    tx.put(TABLE, fence_key(), encode(&frozen)?).await?;
    Ok(())
}

/// Single-use carrier. Discard on installation, outside the journals.
#[derive(Clone, Serialize, Deserialize)]
pub struct Transfer {
    appointment: Appointment,
    recipient: SequencerKey,
    envelope: HpkeEnvelope,
}

impl Statement for Transfer {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.file-succession/1", KeyClass::Broker)
    }
}

/// Local inputs for a transfer after the appointment driver has finished
/// replaying both journals and excluded normal startup during the switch.
pub struct FileServer<'a, P, J> {
    pub primary: &'a P,
    pub authority: &'a J,
    pub state_dir: &'a Path,
    pub keys: &'a BrokerKeys,
}

impl<P: PrimaryStore + JournalApplier, J: JournalStore> FileServer<'_, P, J> {
    fn store(&self) -> BlobStore {
        BlobStore::new(self.state_dir.join("blobs"), self.keys)
    }

    /// Publish for the appointed generation before advancing the primary.
    pub fn publication(
        &self,
        appointment: Appointment,
        now: Timestamp,
    ) -> BrokerResult<Signed<SequencerKey>> {
        if appointment.successor.holder != self.keys.broker_id()
            || appointment.successor.generation <= appointment.former.generation
        {
            return Err(fenced());
        }
        sequencer_key::publish(
            &self.store().dir,
            self.keys,
            appointment.space,
            appointment.successor.generation,
            now,
        )
    }

    async fn begin(&self, appointment: Appointment, lease: SequencerLease) -> BrokerResult<P::Txn> {
        if self.keys.broker_id() != lease.holder
            || appointment.successor.generation <= appointment.former.generation
        {
            return Err(fenced());
        }
        let scope = rtk_proto::Scope::Space(appointment.space);
        let applied = self
            .primary
            .applied_head(rtk_store::JournalKind::Authority, scope)
            .await?;
        let tx = self.primary.sequenced(appointment.space, lease).await?;
        let head = self.authority.head(scope).await?;
        if head.position != applied.position || head.hash != applied.hash {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        Ok(tx)
    }

    /// Fence the predecessor in the same transaction that takes the cut.
    /// Retrying with this exact appointment is safe until the lease advances.
    pub async fn seal(
        &self,
        appointment: Appointment,
        successor: &VerifyingKey,
        publication: &Signed<SequencerKey>,
        now: Timestamp,
    ) -> BrokerResult<Signed<Transfer>> {
        let space = appointment.space;
        if BrokerId::from_key(successor) != appointment.successor.holder {
            return Err(fenced());
        }
        let recipient = SequencerKey::verify_for_sealing(
            publication,
            successor,
            space,
            appointment.successor.generation,
            None,
            now,
        )?;
        let mut tx = self.begin(appointment, appointment.former).await?;
        freeze(&mut tx, appointment).await?;
        let store = self.store();
        let mut files = Vec::new();
        let expected = tx.get(TABLE, inventory_key()).await?;
        for (id, _) in store.surviving(space, expected).await? {
            let key = rtk_proto::DedupKey(id);
            let mut binding = if let Some(bytes) = tx.get(TABLE, key).await? {
                store.binding(space, key, &bytes)?
            } else {
                // Drafts and cards have no accepted use. Carry only duties.
                Binding::default()
            };
            restrict(&mut tx, &mut binding, appointment, now).await?;
            files.push((id, binding));
        }
        let plain = zeroize::Zeroizing::new(encode(&files)?);
        let envelope = rtk_crypto::hpke_seal(
            &recipient.public,
            DOMAIN,
            &encode(&(appointment, recipient))?,
            &plain,
        )?;
        let transfer = Signed::sign(
            Transfer {
                appointment,
                recipient,
                envelope,
            },
            self.keys.signing(),
        )?;
        tx.commit().await?;
        Ok(transfer)
    }

    /// After advancing the primary and replaying later duties, install once.
    /// A missing predecessor means no access even for a completed upload.
    pub async fn install(
        &self,
        appointment: Appointment,
        former: &VerifyingKey,
        transfer: Option<&Signed<Transfer>>,
        now: Timestamp,
    ) -> BrokerResult<FileRecovery> {
        let space = appointment.space;
        if BrokerId::from_key(former) != appointment.former.holder {
            return Err(fenced());
        }
        let store = self.store();
        let mut tx = self.begin(appointment, appointment.successor).await?;
        let previous = tx
            .get(TABLE, fence_key())
            .await?
            .as_deref()
            .map(decode::<Fence>)
            .transpose()?;
        if previous != Some(Fence::Frozen(appointment)) {
            return Err(fenced());
        }
        let mut files = std::collections::BTreeMap::<[u8; 32], Binding>::new();
        if let Some(signed) = transfer {
            let transfer = signed.verify(former)?;
            let key = transfer.recipient;
            if transfer.appointment != appointment
                || key.space != space
                || key.generation != appointment.successor.generation
                || key.broker != appointment.successor.holder
                || now >= key.retirement()
                || key.starts > now
            {
                return Err(fenced());
            }
            let root = sequencer_key::root(&store.dir, key.broker);
            let secret = sequencer_key::secret(&root, sequencer_key::slot(key.starts), false)?;
            if secret.public_key() != key.public {
                return Err(fenced());
            }
            let plain = rtk_crypto::hpke_open(
                &secret,
                DOMAIN,
                &encode(&(appointment, key))?,
                &transfer.envelope,
            )?;
            for (blob, binding) in decode::<Vec<([u8; 32], Binding)>>(&plain)? {
                if files.insert(blob, binding).is_some() {
                    return Err(fenced());
                }
            }
        }
        let changes: AttachmentFloors = tx
            .get(TABLE, super::floors_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        let until = now.saturating_add(changes.peak_since(0));
        let mut report = FileRecovery::default();
        let expected = tx.get(TABLE, inventory_key()).await?;
        let mut surviving = store.surviving(space, expected).await?;
        for id in files.keys() {
            surviving.entry(*id).or_default();
        }
        let updated: super::Inventory = surviving.keys().copied().collect();
        tx.put(TABLE, inventory_key(), encode(&updated)?).await?;
        tx.put(TABLE, super::recovery_key(), encode(&(now, until))?)
            .await?;
        for (id, blob) in surviving {
            let mut binding = files.remove(&id).unwrap_or_default();
            restrict(&mut tx, &mut binding, appointment, now).await?;
            let missing = match blob {
                Some(blob) => !binding.uses.is_empty() && !store.complete(space, &blob).await?,
                None => true,
            };
            if missing {
                report.missing += 1;
                binding.withhold(now);
            }
            if !binding.uses.iter().any(|u| u.message.is_some()) {
                report.withheld += 1;
                let prior = binding
                    .recovery
                    .map_or_else(Timestamp::default, |(start, end)| {
                        changes.recovery_end(start, end)
                    });
                binding.recovery = Some((now, prior.max(until)));
                let due = binding.lifetime(&changes).1;
                report.deferred_until = Some(report.deferred_until.map_or(due, |old| old.max(due)));
            }
            let key = rtk_proto::DedupKey(id);
            tx.put(TABLE, key, store.protect(space, key, &binding)?)
                .await?;
        }
        let key = crate::read_claim::restore_key();
        let epoch: u64 = tx
            .get(TABLE, key)
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        tx.put(
            TABLE,
            key,
            encode(&epoch.checked_add(1).ok_or_else(fenced)?)?,
        )
        .await?;
        tx.put(
            TABLE,
            fence_key(),
            encode(&Fence::Active(appointment.successor))?,
        )
        .await?;
        tx.commit().await?;
        Ok(report)
    }
}

async fn restrict(
    tx: &mut impl SequencedTxn,
    binding: &mut Binding,
    anchor: Appointment,
    now: Timestamp,
) -> BrokerResult<()> {
    for usage in &mut binding.uses {
        let Some(message) = usage.message else {
            continue;
        };
        let anchored = message.space == anchor.space
            && message.seq <= anchor.through
            && match tx.ciphertext(message.seq).await? {
                Some(bytes) => LogRecord::decode(&bytes)?.digest()? == message.header_digest,
                None => false,
            };
        if !anchored || usage.end.is_some_and(|at| at <= now) {
            usage.message = None;
            usage.end = Some(usage.end.map_or(now, |at| at.min(now)));
        }
    }
    Ok(())
}
