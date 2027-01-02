//! Device-key rotation (§4.5).
//!
//! A device replaces its key with a new one its current key signs over: the signature proves the
//! same holder, not that the rotation is legitimate, so the rotation is never silent. It is
//! announced in every space the device belongs to, as a low-key event members record against
//! the principal's device set, and each announcement is followed in the space by a commit, signed
//! with the current key, that installs the new key in the device's leaf; the broker takes the
//! new key into the space's roster when it sequences that commit. Once every space carries the
//! new key, the rotation goes to the principal's identity journal, where the principal's other
//! devices and its identity authority read it, and the authority publishes the device's new
//! certificate in KT. The endpoint then takes the new key into use (its key store, its sealed
//! MLS seed, its installed certificate, its broker session).
//!
//! Until then the endpoint keeps acting with its current key. A space whose leaf already holds
//! the new key is held: nothing is sealed or sent in it until the switch, while the broker still
//! lets the current key read it. What KT publishes follows the journal, so the broker keeps
//! authenticating the current key while spaces are still being rotated.

use std::collections::{BTreeMap, BTreeSet};

use rtk_broker::wire::{KeyRotation, KtCurrent, KtRead};
use rtk_crypto::VerifyingKey;
use rtk_identity::{DeviceKeyRotation, DeviceSetChange, IdentityRecord};
use rtk_mls::Group;
use rtk_proto::{ControlPayload, DeviceCertificate, Payload, Signed};
use rtk_types::{DeviceId, Outcome, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, IDENTITY, Identity, LOCAL, LocalDevice, with_mls, with_mls_read};
use crate::keys::{DEVICE_KEY, DeviceKeys, NEXT_DEVICE_KEY, SealedLocal};
use crate::outbox::{self, EntryState, OutboxId};
use crate::space::{self, CommitPurpose};
use crate::store::{Tx, kind};
use crate::{BrokerClient, Endpoint, Result, SdkError};

/// The domain control name of a device-key rotation announced in a space.
pub const DEVICE_ROTATION_CONTROL: &str = "rtk-sdk.device-rotation";
const PENDING: &[u8] = b"device-rotation";
const NOTICE_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 4 * 1024,
    max_depth: 8,
    max_seq_len: 64,
};
/// How long a confirmed rotation waits for every space to carry the new key.
const ROTATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// A device-key rotation announced in a space (§4.5): members apply it to the principal's
/// device set, ahead of the commit that installs the new key in the device's leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRotationNotice {
    /// The device's principal.
    pub principal: PrincipalId,
    /// The rotation, signed by the device's previous key.
    pub rotation: DeviceKeyRotation,
}

/// This device's rotation in progress.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pending {
    rotation: DeviceKeyRotation,
    /// The installed certificate naming the new key, signed by it.
    certificate: Signed<DeviceCertificate>,
    /// The new key's seed, sealed to the key store's wrap key.
    seed: SealedLocal,
    /// The announcement queued in each space.
    notices: BTreeMap<SpaceId, OutboxId>,
    /// The spaces whose leaf holds the new key.
    rotated: BTreeSet<SpaceId>,
    /// Whether the rotation is in the principal's identity journal.
    journaled: bool,
}

fn load(tx: &Tx<'_>) -> Result<Option<Pending>> {
    tx.get(kind::SINGLETON, PENDING)
}

/// Whether a rotation of this device's key still has spaces to go through.
pub(crate) fn under_way(tx: &Tx<'_>) -> Result<bool> {
    tx.exists(kind::SINGLETON, PENDING)
}

fn store(tx: &Tx<'_>, pending: &Pending) -> Result<()> {
    tx.put(kind::SINGLETON, PENDING, pending)
}

/// Start rotating this device's key: generate the new key on the device, sign it with the
/// current one, keep both, and apply the rotation to this device's view of its principal's
/// device set, which is what its own new leaf is checked against.
pub(crate) fn start(ctx: &mut Ctx<'_>, device: DeviceId) -> Result<()> {
    if device != ctx.inner.device {
        return Err(Outcome::PolicyDenied.into());
    }
    if load(ctx.tx)?.is_some() {
        return Err(Outcome::CasConflict.into());
    }
    // A space not yet published at its broker has no roster to carry the new key.
    if space::all(ctx.tx)?
        .iter()
        .any(|record| record.state == space::SpaceState::PendingPublication)
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let identity = ctx.identity()?;
    let principal = identity.certificate.statement.principal;
    let (next, seed) = DeviceKeys::generate(&mut *ctx.rng)?;
    let current = ctx.inner.keys();
    let mut facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let rotation = DeviceKeyRotation::sign(
        principal,
        device,
        current.signing(),
        next.signing(),
        facts.next_change_at(ctx.now),
    )?;
    let change = DeviceSetChange::KeyRotated {
        principal,
        rotation: rotation.clone(),
    };
    facts.require_room(&change)?;
    // The device admits its new key itself: its previous key signed the rotation (§4.5).
    let certificate = Signed::sign(
        DeviceCertificate {
            device_key: next.verifying_key(),
            admitted_by: rtk_proto::Admitter::Device(device),
            ..identity.certificate.statement.clone()
        },
        next.signing(),
    )?;
    let sealed = next.seal(ctx.inner.keystore.as_ref(), &mut *ctx.rng, &seed)?;
    facts.rotations.push(crate::facts::KeyRotationRecord {
        after_certificates: facts.chain.len(),
        rotation: rotation.clone(),
    });
    crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)?;
    store(
        ctx.tx,
        &Pending {
            rotation,
            certificate,
            seed: sealed,
            notices: BTreeMap::new(),
            rotated: BTreeSet::new(),
            journaled: false,
        },
    )?;
    // Outside the database: a rolled-back start leaves a key nothing refers to, which the next
    // start replaces.
    ctx.inner
        .keystore
        .put_signing_key(NEXT_DEVICE_KEY, next.signing())?;
    Ok(())
}

/// Only this endpoint knows which side of a staged key switch signs
/// local confirmations. Never accept an arbitrary historical key.
pub(crate) fn confirming_key(ctx: &Ctx<'_>, current: VerifyingKey) -> Result<VerifyingKey> {
    let installed = ctx.inner.keys().verifying_key();
    if installed != current
        && load(ctx.tx)?.is_some_and(|pending| {
            pending.rotation.old_key == installed && pending.rotation.new_key == current
        })
    {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Enrollment,
            "checking local confirmation with the installed key while rotation awaits activation"
        );
        return Ok(installed);
    }
    Ok(current)
}

/// Whether nothing may be sealed or sent in `space` now: its leaf holds the new key of a
/// rotation this endpoint has not taken into use yet.
pub(crate) fn holds(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(load(tx)?.is_some_and(|pending| pending.rotated.contains(&space)))
}

/// Whether this endpoint's broker session can resume `space`. Every space the device is active
/// in carries its key, or, while a rotation is under way, its rotated one, which the broker
/// lets the previous key read. A space left behind with a previous key (contradicted, or being
/// left, while the device rotated) is not resumed any more.
pub(crate) fn resumable(ctx: &mut Ctx<'_>, record: &space::SpaceRecord) -> Result<bool> {
    if record.is_operational() || load(ctx.tx)?.is_some() {
        return Ok(true);
    }
    let own = (ctx.principal()?, ctx.inner.device);
    let current = ctx.inner.keys().verifying_key();
    Ok(leaf_key(ctx, record.space, own)?.is_none_or(|key| key == current))
}

/// Advance the rotation in `space` (run before anything else is prepared there): announce it,
/// then commit the new key into this device's leaf right behind the announcement, once nothing
/// of this device is in flight in the space. A step that cannot be taken now is tried again at
/// the next send.
pub(crate) fn step(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let Some(pending) = load(ctx.tx)? else {
        return Ok(());
    };
    if pending.journaled || pending.rotated.contains(&space) {
        return Ok(());
    }
    let record = space::load(ctx.tx, space)?;
    if !record.is_operational() || record.pending_commit.is_some() {
        return Ok(());
    }
    ctx.tx.raw().execute_batch("SAVEPOINT rtk_rotate")?;
    match advance(ctx, pending, record) {
        Ok(()) => {
            ctx.tx.raw().execute_batch("RELEASE rtk_rotate")?;
            Ok(())
        }
        Err(error) => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO rtk_rotate; RELEASE rtk_rotate")?;
            if !crate::receive::item_error(&error) {
                return Err(error);
            }
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Admission,
                "a device-key rotation step waits",
                space,
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
            Ok(())
        }
    }
}

fn advance(ctx: &mut Ctx<'_>, mut pending: Pending, mut record: space::SpaceRecord) -> Result<()> {
    let space = record.space;
    // What this device already sealed in the space goes first.
    if outbox::first_open(ctx, space)?
        .is_some_and(|entry| !matches!(entry.state, EntryState::Queued))
    {
        return Ok(());
    }
    let notice = match pending.notices.get(&space) {
        Some(id) => outbox::load(ctx.tx, *id)?,
        None => None,
    };
    let unsealed = match notice {
        Some(entry) if matches!(entry.state, EntryState::Accepted { .. }) => None,
        Some(entry) if matches!(entry.state, EntryState::Queued) => Some(entry),
        Some(entry) if matches!(entry.state, EntryState::Prepared { .. }) => return Ok(()),
        _ => {
            let body = rtk_codec::to_vec(&DeviceRotationNotice {
                principal: ctx.principal()?,
                rotation: pending.rotation.clone(),
            })?;
            let id = outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: DEVICE_ROTATION_CONTROL.into(),
                        body,
                    }),
                ),
            )?;
            pending.notices.insert(space, id);
            store(ctx.tx, &pending)?;
            Some(outbox::load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?)
        }
    };
    if let Some(notice) = unsealed {
        // The announcement is sealed now and the commit linked right behind it, so the two go
        // out next, in this order; drafts queued before them wait for the new epoch like any
        // draft held behind a commit.
        record = space::load(ctx.tx, space)?;
        let sealed = outbox::prepare_entry(ctx, &mut record, notice)?;
        space::store(ctx.tx, &record)?;
        if !sealed {
            return Ok(());
        }
        record = space::load(ctx.tx, space)?;
    }
    let header = outbox::commit_header(ctx, &mut record)?;
    let current = ctx.inner.keys();
    let next = DeviceKeys::open(
        ctx.inner.keystore.as_ref(),
        &pending.seed,
        pending.rotation.new_key,
    )?;
    let certificate = pending.certificate.statement.clone();
    let commit = with_mls(ctx, |p, v| {
        Ok(Group::from_space(space).rotate_signer(
            p,
            current.mls(),
            next.mls(),
            &certificate,
            &header,
            v,
        )?)
    })?;
    let id = outbox::queue_commit(
        ctx,
        space,
        header,
        commit,
        CommitPurpose::Rotate(Box::new(KeyRotation {
            rotation: pending.rotation.clone(),
            certificate: pending.certificate.clone(),
        })),
    )?;
    record.pending_commit = Some(id);
    space::store(ctx.tx, &record)
}

/// The broker sequenced the commit that put the new key in this device's leaf in `space`.
pub(crate) fn rotated(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    if let Some(mut pending) = load(tx)? {
        pending.rotated.insert(space);
        store(tx, &pending)?;
    }
    Ok(())
}

/// Whether every space this device is active in carries the new key.
fn all_rotated(tx: &Tx<'_>, pending: &Pending) -> Result<bool> {
    Ok(space::all(tx)?
        .iter()
        .filter(|record| record.is_operational())
        .all(|record| pending.rotated.contains(&record.space)))
}

/// A rotation announced in a space by a device of `sender`: applied to the principal's device
/// set when its previous key signed it over the key that set names (§4.5).
pub(crate) fn receive(ctx: &Ctx<'_>, sender: PrincipalId, bytes: &[u8]) -> Result<()> {
    let notice: DeviceRotationNotice = rtk_codec::from_slice_with_limits(bytes, NOTICE_LIMITS)?;
    // Only a principal's own devices announce its rotations.
    if notice.principal != sender {
        return Err(Outcome::PolicyDenied.into());
    }
    notice.rotation.verify(sender)?;
    crate::device_history::hear(
        ctx,
        DeviceSetChange::KeyRotated {
            principal: notice.principal,
            rotation: notice.rotation,
        },
    )
}

/// The key `device`'s leaf holds in `space` at this endpoint's epoch, when this endpoint holds
/// the group: the key the device signs its headers there with from that epoch on.
pub(crate) fn leaf_key(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (principal, device): (PrincipalId, DeviceId),
) -> Result<Option<VerifyingKey>> {
    let Some(info) = crate::receive::verdict(with_mls_read(ctx, |p, v| {
        Ok(Group::from_space(space).info(p, v)?)
    }))?
    .ok() else {
        return Ok(None);
    };
    Ok(info
        .members
        .into_iter()
        .find(|member| member.principal == principal && member.device == device)
        .map(|member| member.device_key))
}

/// Whether this device signed `statement`, which names `device` as its signer. Another person's device
/// can have the same number.
pub(crate) fn signed_here<T: rtk_proto::Statement>(
    ctx: &Ctx<'_>,
    device: DeviceId,
    statement: &rtk_proto::Signed<T>,
) -> Result<bool> {
    Ok(device == ctx.inner.device
        && own_keys(ctx)?
            .iter()
            .any(|key| statement.verify(key).is_ok()))
}

/// Every key this device signed with: the one in use and the ones its rotations replaced.
pub(crate) fn own_keys(ctx: &Ctx<'_>) -> Result<Vec<VerifyingKey>> {
    let mut keys = vec![ctx.inner.keys().verifying_key()];
    if let Some(facts) = crate::facts::load(ctx.tx, ctx.principal()?)? {
        keys.extend(
            facts
                .rotations
                .iter()
                .filter(|record| record.rotation.device == ctx.inner.device)
                .map(|record| record.rotation.old_key),
        );
    }
    Ok(keys)
}

/// What a rotation in progress waits for.
enum Progress {
    /// No rotation is in progress.
    None,
    /// Spaces still take the new key.
    Spaces,
    /// Every space carries it; the journal does not have it yet.
    Journal(Box<DeviceKeyRotation>),
    /// It is journaled: KT must list this certificate.
    Kt(Box<DeviceCertificate>),
}

impl Endpoint {
    async fn rotation_progress(&self) -> Result<Progress> {
        self.run(|ctx| {
            let Some(pending) = load(ctx.tx)? else {
                return Ok(Progress::None);
            };
            Ok(if pending.journaled {
                Progress::Kt(Box::new(pending.certificate.statement))
            } else if all_rotated(ctx.tx, &pending)? {
                Progress::Journal(Box::new(pending.rotation))
            } else {
                Progress::Spaces
            })
        })
        .await
    }

    /// Journal the rotation once every space carries the new key, so the principal's other
    /// devices and its identity authority apply it and KT can list the new certificate.
    async fn journal_rotation(
        &self,
        client: &BrokerClient,
        rotation: DeviceKeyRotation,
    ) -> Result<()> {
        let principal = self.run(|ctx| ctx.principal()).await?;
        // What this device signed with the key before counts only ahead of the new one.
        self.submit_device_set_changes(client).await?;
        self.submit_identity_record(
            client,
            IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
                principal,
                rotation,
            }),
        )
        .await?;
        self.run(|ctx| {
            if let Some(mut pending) = load(ctx.tx)? {
                pending.journaled = true;
                store(ctx.tx, &pending)?;
            }
            Ok(())
        })
        .await
    }

    /// Carry this device's confirmed rotation through every space it is active in and into its
    /// principal's identity journal (§4.5). Returns once the rotation is journaled, or when no
    /// rotation is in progress. A rotation that does not reach every space in time goes on at
    /// each send and at each [`Endpoint::finish_device_rotation`].
    pub(crate) async fn rotate_device_key(&self, client: &BrokerClient) -> Result<()> {
        let deadline = tokio::time::Instant::now() + ROTATE_TIMEOUT;
        loop {
            match self.rotation_progress().await? {
                Progress::None | Progress::Kt(_) => return Ok(()),
                Progress::Journal(rotation) => {
                    return self.journal_rotation(client, *rotation).await;
                }
                Progress::Spaces if tokio::time::Instant::now() >= deadline => {
                    return Err(Outcome::TimedOut.into());
                }
                Progress::Spaces => {
                    client.flush();
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
    }

    /// Bring this device's key rotation as far as it goes now (§4.5): journal it once every
    /// space carries the new key, and once KT lists the certificate naming the new key, have
    /// `client` authenticate a new session with it, which takes the key into use before the
    /// session does anything else. Returns whether this device now acts with its newest key
    /// (also when no rotation is in progress).
    pub async fn finish_device_rotation(&self, client: &BrokerClient) -> Result<bool> {
        let certificate = match self.rotation_progress().await? {
            Progress::None => return Ok(true),
            Progress::Spaces => return Ok(false),
            Progress::Journal(rotation) => {
                self.journal_rotation(client, *rotation).await?;
                return Ok(false);
            }
            Progress::Kt(certificate) => *certificate,
        };
        let principal = certificate.principal;
        let current: KtCurrent = client
            .request(&KtRead { principal }, REQUEST_TIMEOUT)
            .await?;
        if !current
            .entry
            .is_some_and(|entry| entry.devices.contains(&certificate))
        {
            return Ok(false);
        }
        client.reconnect();
        let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
        while tokio::time::Instant::now() < deadline {
            if matches!(self.rotation_progress().await?, Progress::None) {
                return Ok(true);
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        Ok(false)
    }

    /// Whether a journaled rotation waits to be taken into use: a broker session may then be
    /// authenticated with the new key, as soon as KT lists it.
    pub(crate) async fn rotation_journaled(&self) -> Result<bool> {
        Ok(matches!(self.rotation_progress().await?, Progress::Kt(_)))
    }

    /// The installed identity and keys a journaled rotation takes into use.
    pub(crate) async fn rotated_identity(&self) -> Result<(Identity, std::sync::Arc<DeviceKeys>)> {
        self.run(|ctx| {
            let pending = load(ctx.tx)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let next = DeviceKeys::open(
                ctx.inner.keystore.as_ref(),
                &pending.seed,
                pending.rotation.new_key,
            )?;
            let mut identity = ctx.identity()?;
            identity.certificate = pending.certificate;
            identity.certificate_signer = pending.rotation.new_key;
            Ok((identity, std::sync::Arc::new(next)))
        })
        .await
    }

    /// Take the journaled rotation's new key into use, once the broker authenticated a session
    /// with it: the sealed MLS seed and the installed certificate first, then the key store (a
    /// stop in between is completed when the endpoint opens), then this endpoint's signing,
    /// which releases the held spaces.
    pub(crate) async fn switch_device_key(&self) -> Result<()> {
        let next = self
            .run_changed(|ctx| {
                let pending = load(ctx.tx)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
                if !pending.journaled {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let next = DeviceKeys::open(
                    ctx.inner.keystore.as_ref(),
                    &pending.seed,
                    pending.rotation.new_key,
                )?;
                let mut local: LocalDevice = ctx.local()?;
                local.seed = pending.seed.clone();
                ctx.tx.put(kind::SINGLETON, LOCAL, &local)?;
                let mut identity = ctx.identity()?;
                identity.certificate = pending.certificate.clone();
                identity.certificate_signer = pending.rotation.new_key;
                ctx.tx.put(kind::SINGLETON, IDENTITY, &identity)?;
                Ok(next)
            })
            .await?;
        let inner = self.inner.clone();
        let next = self
            .pool
            .submit(move || -> Result<DeviceKeys> {
                inner.keystore.put_signing_key(DEVICE_KEY, next.signing())?;
                inner.keystore.remove(NEXT_DEVICE_KEY)?;
                Ok(next)
            })?
            .await??;
        self.inner.replace_keys(next);
        self.run_changed(|ctx| ctx.tx.delete(kind::SINGLETON, PENDING))
            .await?;
        rtk_env::log::note!(Info, rtk_env::log::Step::Admission, "device key rotated");
        Ok(())
    }

    /// The key rotations of `principal`'s devices this endpoint recorded, oldest first: what
    /// members are shown as low-key events (§4.5).
    pub async fn device_rotations(&self, principal: PrincipalId) -> Result<Vec<DeviceKeyRotation>> {
        self.run(move |ctx| {
            Ok(crate::facts::load(ctx.tx, principal)?
                .map(|facts| {
                    facts
                        .rotations
                        .into_iter()
                        .map(|record| record.rotation)
                        .collect()
                })
                .unwrap_or_default())
        })
        .await
    }
}
