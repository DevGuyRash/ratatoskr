//! Admission HPKE keys (§13.9): only current invite/admit holders receive the private key.
//! The card/handle and admission-airlock service consumes these typed SDK artifacts.
use crate::endpoint::Ctx;
use crate::{Endpoint, OutboxId, Result, SdkError};
use rtk_crypto::{HpkeEnvelope, KeyClass, StatementClass, X25519Public, X25519Secret};
use rtk_proto::{ControlPayload, Payload, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, Generation, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;
const RECEIVER: &str = "admission-receiver";
const KEY: &str = "admission-shared-key";
pub(crate) const RECEIVER_CONTROL: &str = "rtk-sdk.admission-receiver";
pub(crate) const KEY_CONTROL: &str = "rtk-sdk.admission-key";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionReceiver {
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub public: X25519Public,
}
impl Statement for AdmissionReceiver {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.admission-receiver", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionPublicKey {
    pub space: SpaceId,
    pub generation: Generation,
    pub public: X25519Public,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Distribution {
    public: AdmissionPublicKey,
    holders: [u8; 32],
    issuer: DeviceId,
    shares: BTreeMap<DeviceId, HpkeEnvelope>,
}
impl Statement for Distribution {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.admission-key", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequestData {
    pub space: SpaceId,
    pub requester: PrincipalId,
    pub device: DeviceId,
    pub key_package: rtk_proto::KeyPackageRef,
    pub client_class: rtk_types::ClientClass,
    pub note: String,
    pub expires: Timestamp,
}
impl Statement for JoinRequestData {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.join-request", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedJoinRequest {
    pub key: AdmissionPublicKey,
    pub requester: PrincipalId,
    pub device: DeviceId,
    pub envelope: HpkeEnvelope,
}
fn receiver_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes().as_slice()].concat()
}
fn key_name(space: SpaceId) -> String {
    format!("rtk-sdk.admission-receiver.{space}")
}
fn holds(record: &crate::space::SpaceRecord, principal: PrincipalId) -> bool {
    record.policy.holds(principal, "admit") || record.policy.holds(principal, "invite")
}
fn holders(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<BTreeMap<DeviceId, PrincipalId>> {
    let record = crate::space::load(ctx.tx, space)?;
    Ok(crate::space::roster(ctx, space)?
        .into_iter()
        .filter(|m| holds(&record, m.principal))
        .map(|m| (m.device, m.principal))
        .collect())
}
fn holder_digest(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.sdk.admission-holders",
        &holders(ctx, space)?,
    )?)
}
pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    if !holds(&record, sender) {
        return Err(Outcome::PolicyDenied.into());
    }
    if name == RECEIVER_CONTROL {
        let receiver: Signed<AdmissionReceiver> = rtk_codec::from_slice(bytes)?;
        let r = &receiver.statement;
        if r.space != space || r.principal != sender {
            return Err(Outcome::PolicyDenied.into());
        }
        let signer = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, r.device)?;
        receiver.verify(&signer)?;
        // A receiver key is stable for the device's membership. A replacement must use a
        // new device identity; no stale control can change where a future secret is sealed.
        let key = receiver_key(space, r.device);
        if let Some(old) = ctx.tx.get::<Signed<AdmissionReceiver>>(RECEIVER, &key)? {
            old.verify(&crate::evidence::historical_signer(
                ctx,
                old.statement.device,
                &old,
            )?)
            .map_err(|_| crate::store::corrupt("admission receiver"))?;
            if old.statement != receiver.statement {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        return ctx.tx.put(RECEIVER, &key, &receiver);
    }
    let distribution: Signed<Distribution> = rtk_codec::from_slice(bytes)?;
    let d = &distribution.statement;
    distribution.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        sender,
        d.issuer,
    )?)?;
    if d.public.space != space
        || d.holders != holder_digest(ctx, space)?
        || d.shares.len() > 64
        || d.shares.keys().copied().collect::<Vec<_>>()
            != holders(ctx, space)?.keys().copied().collect::<Vec<_>>()
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let old: Option<Signed<Distribution>> = ctx.tx.get(KEY, space.as_bytes())?;
    if let Some(old) = &old {
        old.verify(
            &crate::receive::verdict(crate::evidence::historical_signer(
                ctx,
                old.statement.issuer,
                old,
            ))?
            .map_err(|_| crate::store::corrupt("admission key signer"))?,
        )
        .map_err(|_| crate::store::corrupt("admission key"))?;
    }
    if old.as_ref().is_some_and(|old| {
        old.statement.public.generation >= d.public.generation && old != &distribution
    }) {
        return Err(Outcome::PolicyInputStale.into());
    }
    let mut secret = None;
    if let Some(envelope) = d.shares.get(&ctx.inner.device) {
        // A peer can address a share to any holder, including one that never published a
        // receiver. Only our recorded publication makes a missing private key a local fault.
        let receiver = match ctx.inner.keystore.agreement_key(&key_name(space))? {
            Some(receiver) => receiver,
            None if ctx
                .tx
                .exists(RECEIVER, &receiver_key(space, ctx.inner.device))? =>
            {
                return Err(crate::store::missing("admission receiver key"));
            }
            None => return Err(Outcome::PolicyInputStale.into()),
        };
        let seed = rtk_crypto::hpke_open(
            &receiver,
            b"ratatoskr.admission-key",
            &rtk_codec::to_vec(&d.public)?,
            envelope,
        )?;
        let array = Zeroizing::new(
            seed.as_slice()
                .try_into()
                .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
        );
        if crate::keys::agreement_from_seed(&array).public_key() != d.public.public {
            return Err(Outcome::DecryptFailed.into());
        }
        secret = Some(seed);
    }
    ctx.tx.put_with_secret(
        KEY,
        space.as_bytes(),
        &distribution,
        secret.as_deref().map(|s| s.as_slice()),
    )
}
fn current(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<AdmissionPublicKey> {
    let value: Signed<Distribution> = ctx
        .tx
        .get(KEY, space.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    value
        .verify(
            &crate::receive::verdict(crate::evidence::historical_signer(
                ctx,
                value.statement.issuer,
                &value,
            ))?
            .map_err(|_| crate::store::corrupt("admission key signer"))?,
        )
        .map_err(|_| crate::store::corrupt("admission key"))?;
    if value.statement.holders != holder_digest(ctx, space)? {
        ctx.tx.clear_secret(KEY, space.as_bytes())?;
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(value.statement.public)
}
impl Endpoint {
    /// A newly admitted holder publishes this once before another holder can rotate to it.
    pub async fn publish_admission_receiver(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            let record = crate::space::load(ctx.tx, space)?;
            if !holds(&record, ctx.principal()?) {
                return Err(Outcome::PolicyDenied.into());
            }
            let name = key_name(space);
            let key = match ctx.inner.keystore.agreement_key(&name)? {
                Some(k) => k,
                None => {
                    let k = X25519Secret::generate(ctx.rng);
                    ctx.inner.keystore.put_agreement_key(&name, &k)?;
                    k
                }
            };
            let signed = Signed::sign(
                AdmissionReceiver {
                    space,
                    principal: ctx.principal()?,
                    device: ctx.inner.device,
                    public: key.public_key(),
                },
                ctx.inner.keys().signing(),
            )?;
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: RECEIVER_CONTROL.into(),
                        body: rtk_codec::to_vec(&signed)?,
                    }),
                ),
            )
        })
        .await
    }
    /// Rotation is sequenced. Any holder-set change makes the old public key unavailable
    /// immediately; until current holders publish receiving keys the service fails closed.
    pub async fn rotate_admission_key(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            let record = crate::space::load(ctx.tx, space)?;
            if !holds(&record, ctx.principal()?) {
                return Err(Outcome::PolicyDenied.into());
            }
            let owners = holders(ctx, space)?;
            if owners.len() > 64 {
                return Err(Outcome::Overloaded.into());
            }
            let old: Option<Signed<Distribution>> = ctx.tx.get(KEY, space.as_bytes())?;
            if let Some(old) = &old {
                old.verify(
                    &crate::receive::verdict(crate::evidence::historical_signer(
                        ctx,
                        old.statement.issuer,
                        old,
                    ))?
                    .map_err(|_| crate::store::corrupt("admission key signer"))?,
                )
                .map_err(|_| crate::store::corrupt("admission key"))?;
            }
            let generation = Generation(
                old.map_or(0, |d| d.statement.public.generation.0)
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?,
            );
            let seed = Zeroizing::new(ctx.random());
            let key = crate::keys::agreement_from_seed(&seed);
            let public = AdmissionPublicKey {
                space,
                generation,
                public: key.public_key(),
            };
            let aad = rtk_codec::to_vec(&public)?;
            let mut shares = BTreeMap::new();
            for device in owners.keys() {
                let receiver: Signed<AdmissionReceiver> = ctx
                    .tx
                    .get(RECEIVER, &receiver_key(space, *device))?
                    .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                receiver
                    .verify(
                        &crate::receive::verdict(crate::evidence::historical_signer(
                            ctx, *device, &receiver,
                        ))?
                        .map_err(|_| crate::store::corrupt("admission receiver signer"))?,
                    )
                    .map_err(|_| crate::store::corrupt("admission receiver"))?;
                shares.insert(
                    *device,
                    rtk_crypto::hpke_seal(
                        &receiver.statement.public,
                        b"ratatoskr.admission-key",
                        &aad,
                        seed.as_slice(),
                    )?,
                );
            }
            let signed = Signed::sign(
                Distribution {
                    public,
                    holders: holder_digest(ctx, space)?,
                    issuer: ctx.inner.device,
                    shares,
                },
                ctx.inner.keys().signing(),
            )?;
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: KEY_CONTROL.into(),
                        body: rtk_codec::to_vec(&signed)?,
                    }),
                ),
            )
        })
        .await
    }
    /// This is the only portion a card or L0 page publishes; it contains no roster.
    pub async fn admission_public_key(&self, space: SpaceId) -> Result<AdmissionPublicKey> {
        self.run_changed(move |ctx| match current(ctx, space) {
            Ok(key) => Ok(Ok(key)),
            Err(error) => Ok(Err(error)),
        })
        .await?
    }
    pub async fn seal_join_request(
        &self,
        key: AdmissionPublicKey,
        key_package: rtk_proto::KeyPackageRef,
        note: String,
    ) -> Result<EncryptedJoinRequest> {
        if note.len() > 4096 {
            return Err(Outcome::Malformed.into());
        }
        self.run(move |ctx| seal_join_request_ctx(ctx, key, key_package, note))
            .await
    }
    /// Verified data for the admission airlock. This API never queues a model instruction,
    /// creates membership or replaces the requester's subsequent join-consent ceremony.
    pub async fn open_join_request(
        &self,
        request: EncryptedJoinRequest,
    ) -> Result<JoinRequestData> {
        self.run_changed(move |ctx| {
            Ok(open_join_request_ctx(ctx, request)
                .map_err(|_| SdkError::Outcome(Outcome::NotAdmitted)))
        })
        .await?
    }
}

/// Open an admission-sealed join request inside an existing endpoint transaction. The broker
/// carries only the encrypted artifact; the approver endpoint is the only place that can inspect
/// the note, client class and KeyPackage reference.
pub(crate) fn open_join_request_ctx(
    ctx: &mut Ctx<'_>,
    request: EncryptedJoinRequest,
) -> Result<JoinRequestData> {
    crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
    let record = crate::space::load(ctx.tx, request.key.space)?;
    if !holds(&record, ctx.principal()?) {
        return Err(Outcome::NotAdmitted.into());
    }
    if current(ctx, request.key.space)? != request.key {
        return Err(Outcome::NotAdmitted.into());
    }
    let seed = ctx
        .tx
        .get_secret(KEY, request.key.space.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let seed = Zeroizing::new(crate::store::exact(&seed, "admission key seed")?);
    let key = crate::keys::agreement_from_seed(&seed);
    let bytes = rtk_crypto::hpke_open(
        &key,
        b"ratatoskr.join-request",
        &rtk_codec::to_vec(&(request.key.clone(), request.requester, request.device))?,
        &request.envelope,
    )?;
    let value: Signed<JoinRequestData> = rtk_codec::from_slice(&bytes)?;
    value.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        request.requester,
        request.device,
    )?)?;
    let data = value.statement;
    if data.space != request.key.space
        || data.requester != request.requester
        || data.device != request.device
        || data.note.len() > 4096
        || data.expires <= ctx.now
        || data.expires > ctx.now.saturating_add(DurationMs::from_days(14))
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(data)
}

pub(crate) fn seal_join_request_ctx(
    ctx: &mut Ctx<'_>,
    key: AdmissionPublicKey,
    key_package: rtk_proto::KeyPackageRef,
    note: String,
) -> Result<EncryptedJoinRequest> {
    let identity = ctx.identity()?;
    let requester = ctx.principal()?;
    let device = ctx.inner.device;
    let request = Signed::sign(
        JoinRequestData {
            space: key.space,
            requester,
            device,
            key_package,
            client_class: identity.certificate.statement.client_class,
            note,
            expires: ctx.now.saturating_add(DurationMs::from_days(14)),
        },
        ctx.inner.keys().signing(),
    )?;
    let aad = rtk_codec::to_vec(&(key.clone(), requester, device))?;
    let envelope = rtk_crypto::hpke_seal(
        &key.public,
        b"ratatoskr.join-request",
        &aad,
        &rtk_codec::to_vec(&request)?,
    )?;
    Ok(EncryptedJoinRequest {
        key,
        requester,
        device,
        envelope,
    })
}
