//! Opt-in endpoint backup (§7.9). The format explicitly enumerates metadata and selected
//! history; it has no database/MLS-state copy path. Restored policy and verification facts are
//! hints pending fresh authority synchronization, never live authority or executable requests.
use crate::{
    CallResult, Disclosure, EffectPermit, Endpoint, ExternalDeclaration, ExternalResponse,
    ExternalSystem, LookupAnswer, Result, SdkError,
};
use rtk_crypto::{
    AeadKey, AeadNonce, HpkeEnvelope, Passphrase, PassphraseWrapped, X25519Public, X25519Secret,
};
use rtk_proto::{DisclosedObject, DisclosurePath, Payload, RecipientClass, SealedBody};
use rtk_types::{DurationMs, MessageRef, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const BACKUP_OPERATION: &str = "rtk.sdk.backup";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPlan {
    pub space: SpaceId,
    /// Empty means metadata only. Only these explicitly opted-in messages are copied.
    pub history: Vec<MessageRef>,
    pub recovery: X25519Public,
    pub expires: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub identity: crate::Identity,
    pub contacts: Vec<crate::PrincipalFacts>,
    pub consent: Option<rtk_proto::ConsentManifest>,
    pub consent_generation: u64,
    pub policy_generation: rtk_types::Generation,
    pub verification: Vec<rtk_kt::ComparisonArtifacts>,
    pub at: Timestamp,
    /// The SDK has no secret-value or custody-key access. Custodian key backups use the
    /// custodian's own journaled adapter and must exclude partitioned slices.
    pub custody_included: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEnvelope {
    pub plan: BackupPlan,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub recovery_wrap: HpkeEnvelope,
    pub passphrase_wrap: Option<PassphraseWrapped>,
    pub prf_wrap: Option<([u8; 12], Vec<u8>)>,
}
/// Plaintext exists only in zeroizing buffers and exposes no serde/debug implementation.
pub struct RestoredBackup {
    pub metadata: BackupMetadata,
    history: Vec<(MessageRef, Zeroizing<Vec<u8>>)>,
    pub expires: Timestamp,
}
impl RestoredBackup {
    pub fn messages(&self) -> Vec<MessageRef> {
        self.history.iter().map(|(r, _)| *r).collect()
    }
    /// A restored copy is historical data. This never installs MLS state, inbox entries,
    /// effects, claims, budgets, feed freshness or a consent manifest in an endpoint.
    pub fn body(&self, source: MessageRef, now: Timestamp) -> Result<crate::SealedBodyView> {
        if now >= self.expires {
            return Err(Outcome::TargetBurned.into());
        }
        let (_, bytes) = self
            .history
            .iter()
            .find(|(r, _)| *r == source)
            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
        let body = SealedBody::from_plaintext(bytes)?;
        Ok(crate::SealedBodyView::of(&body, None, None))
    }
}
fn bound(envelope: &BackupEnvelope) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&envelope.plan)?)
}
fn decode(
    envelope: BackupEnvelope,
    key: Zeroizing<Vec<u8>>,
    now: Timestamp,
) -> Result<RestoredBackup> {
    if envelope.expires() <= now {
        return Err(Outcome::TargetBurned.into());
    }
    if envelope.ciphertext.len() > 16 * 1024 * 1024 {
        return Err(Outcome::Malformed.into());
    }
    let key = AeadKey::from_bytes(Zeroizing::new(
        key.as_slice()
            .try_into()
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
    ));
    let bytes = key.open(
        &AeadNonce(envelope.nonce),
        &bound(&envelope)?,
        &envelope.ciphertext,
    )?;
    let mut rest: &[u8] = &bytes;
    let metadata: BackupMetadata = rtk_codec::from_slice(rtk_codec::read_bytes(&mut rest)?)?;
    let mut history = Vec::new();
    for reference in &envelope.plan.history {
        let body = Zeroizing::new(rtk_codec::read_bytes(&mut rest)?.to_vec());
        if !body.is_empty() {
            let decoded = SealedBody::from_plaintext(&body)?;
            if matches!(decoded.payload, Payload::Secret(_)) {
                return Err(Outcome::Malformed.into());
            }
            history.push((*reference, body));
        }
    }
    if !rest.is_empty() || metadata.custody_included {
        return Err(Outcome::Malformed.into());
    }
    Ok(RestoredBackup {
        metadata,
        history,
        expires: envelope.plan.expires,
    })
}
impl BackupEnvelope {
    fn expires(&self) -> Timestamp {
        self.plan.expires
    }
}
pub struct BackupSystem {
    endpoint: Endpoint,
    plan: BackupPlan,
    target: String,
    passphrase: Option<Arc<Passphrase>>,
    prf: Option<Arc<AeadKey>>,
}
impl BackupSystem {
    /// Optional local passphrase factor; Argon2id runs on the endpoint compute pool.
    pub fn with_passphrase(mut self, value: Passphrase) -> Self {
        self.passphrase = Some(Arc::new(value));
        self
    }
    /// The platform PRF provider supplies this key without exposing it to an agent. The
    /// daemon owns authenticator interaction; the SDK owns the authenticated key wrapping.
    pub fn with_prf(mut self, key: AeadKey) -> Self {
        self.prf = Some(Arc::new(key));
        self
    }
}
impl Endpoint {
    pub fn backup_system(&self, plan: BackupPlan) -> Result<BackupSystem> {
        if plan.history.len() > 64
            || plan.history.iter().any(|m| m.space != plan.space)
            || plan.expires <= self.now()
        {
            return Err(Outcome::Malformed.into());
        }
        Ok(BackupSystem {
            endpoint: self.clone(),
            target: format!(
                "ratatoskr:backup/{}",
                data_encoding::HEXLOWER.encode(&plan.recovery.to_bytes())
            ),
            plan,
            passphrase: None,
            prf: None,
        })
    }
    pub async fn open_backup(
        &self,
        envelope: BackupEnvelope,
        recovery: X25519Secret,
    ) -> Result<RestoredBackup> {
        let now = self.now();
        self.pool
            .submit(move || {
                let key = rtk_crypto::hpke_open(
                    &recovery,
                    b"ratatoskr.endpoint-backup",
                    &bound(&envelope)?,
                    &envelope.recovery_wrap,
                )?;
                decode(envelope, key, now)
            })?
            .await?
    }
    pub async fn open_backup_with_passphrase(
        &self,
        envelope: BackupEnvelope,
        passphrase: Passphrase,
    ) -> Result<RestoredBackup> {
        let now = self.now();
        self.pool
            .submit(move || {
                let key = rtk_crypto::unwrap_with_passphrase(
                    envelope
                        .passphrase_wrap
                        .as_ref()
                        .ok_or(SdkError::Outcome(Outcome::DecryptFailed))?,
                    &passphrase,
                    &bound(&envelope)?,
                )?;
                decode(envelope, key, now)
            })?
            .await?
    }
    pub async fn open_backup_with_prf(
        &self,
        envelope: BackupEnvelope,
        prf: AeadKey,
    ) -> Result<RestoredBackup> {
        let now = self.now();
        self.pool
            .submit(move || {
                let (nonce, bytes) = envelope
                    .prf_wrap
                    .as_ref()
                    .ok_or(SdkError::Outcome(Outcome::DecryptFailed))?;
                let key = prf.open(&AeadNonce(*nonce), &bound(&envelope)?, bytes)?;
                decode(envelope, key, now)
            })?
            .await?
    }
}
const DONE: &str = "backup-effect";
const EXPIRY: &str = "backup-expiry";

pub(crate) fn purge_expired(ctx: &mut crate::endpoint::Ctx<'_>) -> Result<()> {
    let mut changed = false;
    for (at, (expires, key)) in ctx
        .tx
        .scan_after::<(Timestamp, Vec<u8>)>(EXPIRY, &[], None, 64)?
    {
        if expires > ctx.now {
            break;
        }
        ctx.tx.delete(DONE, &key)?;
        ctx.tx.delete(EXPIRY, &at)?;
        changed = true;
    }
    if changed {
        ctx.next_generation()?;
    }
    Ok(())
}

fn cached(ctx: &crate::endpoint::Ctx<'_>, key: &[u8]) -> Result<Option<Vec<u8>>> {
    let Some(bytes) = ctx.tx.get::<Vec<u8>>(DONE, key)? else {
        return Ok(None);
    };
    let envelope: BackupEnvelope = crate::store::stored("backup envelope", &bytes)?;
    if envelope.plan.expires <= ctx.now {
        ctx.tx.delete(DONE, key)?;
        return Ok(None);
    }
    Ok(Some(bytes))
}
impl ExternalSystem for BackupSystem {
    fn declaration(&self) -> ExternalDeclaration {
        ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(3650),
            duplicate_tolerant: true,
        }
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn disclosure(&self) -> Option<Disclosure> {
        Some(Disclosure {
            object: DisclosedObject::Space,
            path: DisclosurePath::Backup,
            recipient_class: RecipientClass::NamedSink,
            host_operated: false,
            expiry: Some(self.plan.expires),
        })
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        let plan = self.plan.clone();
        let permit = *permit;
        let op = op.to_owned();
        let args = args.to_vec();
        let target = self.target.clone();
        let passphrase = self.passphrase.clone();
        let prf = self.prf.clone();
        let result = self
            .endpoint
            .run_changed(move |ctx| {
                crate::effect::verify_local_permit(ctx, &permit, &op, &args, &target)?;
                if op != BACKUP_OPERATION
                    || permit.space != plan.space
                    || rtk_codec::from_slice::<BackupPlan>(&args)? != plan
                    || plan.expires <= ctx.now
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let request = crate::request::require(ctx.tx, permit.space, permit.request)?;
                if request.requester != ctx.principal()?
                    || request.header.statement.sender_device != ctx.inner.device
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(value) = cached(ctx, &permit.ext_key.0)? {
                    return Ok(value);
                }
                let record = crate::space::load(ctx.tx, plan.space)?;
                if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                    return Err(Outcome::PolicyDenied.into());
                }
                let contacts = ctx.tx.scan_after::<crate::PrincipalFacts>(
                    crate::store::kind::PEER,
                    &[],
                    None,
                    4097,
                )?;
                if contacts.len() > 4096 {
                    return Err(Outcome::Overloaded.into());
                }
                let (consent, _) = crate::ops::consent_config(ctx.tx)?;
                let verification = ctx
                    .tx
                    .scan_after::<rtk_kt::ComparisonArtifacts>(
                        "peer-checkpoint",
                        plan.space.as_bytes(),
                        None,
                        4096,
                    )?
                    .into_iter()
                    .map(|(_, v)| v)
                    .collect();
                let metadata = BackupMetadata {
                    identity: ctx.identity()?,
                    contacts: contacts.into_iter().map(|(_, v)| v).collect(),
                    consent_generation: consent.as_ref().map_or(0, |m| m.version),
                    consent,
                    policy_generation: record.policy.generation,
                    verification,
                    at: ctx.now,
                    custody_included: false,
                };
                let mut output = Zeroizing::new(Vec::with_capacity(16 * 1024 * 1024));
                rtk_codec::write_bytes(&mut output, &rtk_codec::to_vec(&metadata)?);
                for reference in &plan.history {
                    let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
                        .filter(|m| m.reference() == *reference && m.has_content());
                    let body = if let Some(held) = held {
                        if !held
                            .header
                            .statement
                            .burn_class
                            .triggers
                            .triggers()
                            .is_empty()
                            || held.header.statement.kind == rtk_types::Kind::Secret
                            || crate::dispatch::retention_gate(ctx, *reference)?.is_err()
                        {
                            None
                        } else {
                            // A body this endpoint kept and cannot return fails the backup; it
                            // is not left out of it, as if the message had been excluded.
                            Some(crate::receive::held_plaintext(ctx.tx, &held)?)
                        }
                    } else {
                        None
                    };
                    if let Some(body) = body {
                        if output.len() + body.len() + 10 > 16 * 1024 * 1024 {
                            return Err(Outcome::Overloaded.into());
                        }
                        rtk_codec::write_bytes(&mut output, &body);
                    } else {
                        rtk_codec::write_bytes(&mut output, &[]);
                    }
                }
                let key = AeadKey::generate(ctx.rng);
                let nonce = AeadNonce::random(ctx.rng);
                let aad = rtk_codec::to_vec(&plan)?;
                let recovery_wrap = rtk_crypto::hpke_seal(
                    &plan.recovery,
                    b"ratatoskr.endpoint-backup",
                    &aad,
                    key.expose_secret(),
                )?;
                let passphrase_wrap = passphrase
                    .as_ref()
                    .map(|p| {
                        rtk_crypto::wrap_with_passphrase(
                            ctx.rng,
                            p,
                            rtk_crypto::Argon2Params::DEFAULT,
                            &aad,
                            key.expose_secret(),
                        )
                    })
                    .transpose()?;
                let prf_wrap = prf
                    .as_ref()
                    .map(|p| {
                        let n = AeadNonce::random(ctx.rng);
                        p.seal(&n, &aad, key.expose_secret())
                            .map(|bytes| (n.0, bytes))
                    })
                    .transpose()?;
                let envelope = BackupEnvelope {
                    plan,
                    nonce: nonce.0,
                    ciphertext: key.seal(&nonce, &aad, &output)?,
                    recovery_wrap,
                    passphrase_wrap,
                    prf_wrap,
                };
                let bytes = rtk_codec::to_vec(&envelope)?;
                ctx.tx.put(DONE, &permit.ext_key.0, &bytes)?;
                let expiry_key = [
                    &envelope.plan.expires.as_millis().to_be_bytes()[..],
                    &permit.ext_key.0,
                ]
                .concat();
                ctx.tx.put(
                    EXPIRY,
                    &expiry_key,
                    &(envelope.plan.expires, permit.ext_key.0.to_vec()),
                )?;
                Ok(bytes)
            })
            .await;
        match result {
            Ok(body) => CallResult::Done(ExternalResponse {
                status: Some(200),
                body,
            }),
            Err(error) => CallResult::local_error(error),
        }
    }
    async fn lookup(&self, permit: &EffectPermit) -> LookupAnswer {
        let key = permit.ext_key;
        let expires = self.plan.expires;
        match self
            .endpoint
            .run(move |ctx| {
                // The immutable plan is the backup's declared retention (§7.9). Decide expiry
                // with the same time as cache cleanup and lookup, including when this job waits.
                if expires <= ctx.now {
                    return Ok(LookupAnswer::Burned);
                }
                Ok(match cached(ctx, &key.0)? {
                    Some(body) => LookupAnswer::Found(ExternalResponse {
                        status: Some(200),
                        body,
                    }),
                    None => LookupAnswer::NotFound,
                })
            })
            .await
        {
            Ok(answer) => answer,
            Err(_) => LookupAnswer::Unknown,
        }
    }
}
