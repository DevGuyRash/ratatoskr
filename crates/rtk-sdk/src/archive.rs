//! Per-message archive keys, custodian consent and epoch rewrapping (§7.9). An archive
//! package is ciphertext only. Old epoch erasure is conditional on every custodian destroying
//! its old key and on declared backup retention; it never claims to recall exported copies.
use crate::endpoint::Ctx;
use crate::store::{Tx, seq_key};
use crate::{
    CallResult, Disclosure, EffectPermit, Endpoint, ExternalDeclaration, ExternalResponse,
    ExternalSystem, LookupAnswer, Result, SdkError,
};
use rtk_crypto::{
    AeadKey, AeadNonce, HpkeEnvelope, KeyClass, StatementClass, X25519Public, X25519Secret,
};
use rtk_proto::{
    DisclosedObject, DisclosurePath, RecipientClass, Signed, SignedAnnotation, SignedHeader,
    Statement,
};
use rtk_types::{DeviceId, DurationMs, MessageRef, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ArchiveId(pub [u8; 16]);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveConsent {
    pub archive: ArchiveId,
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub key: X25519Public,
    pub epoch: u64,
    pub retention: DurationMs,
    pub expires: Timestamp,
}
impl Statement for ArchiveConsent {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.archive-consent", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivePlan {
    pub archive: ArchiveId,
    pub space: SpaceId,
    pub sources: Vec<MessageRef>,
    pub retention: DurationMs,
    pub custodians: Vec<Signed<ArchiveConsent>>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedCiphertext {
    pub header: SignedHeader,
    pub annotation: SignedAnnotation,
    pub expires: Timestamp,
    pub ciphertext: Vec<u8>,
    pub wrapping_nonce: [u8; 12],
    pub wrapped_key: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivePackage {
    /// Covered by the issuer's signature.
    pub format: rtk_codec::FormatV1,
    pub plan: ArchivePlan,
    pub epoch: u64,
    pub issuer: DeviceId,
    pub shares: BTreeMap<DeviceId, HpkeEnvelope>,
    pub entries: Vec<ArchivedCiphertext>,
}
impl Statement for ArchivePackage {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.archive", KeyClass::Device)
    }
}
pub(crate) const EPOCH: &str = "archive-epoch";
pub(crate) const ENTRY: &str = "archive-entry";
const SOURCE: &str = "archive-source";
pub(crate) const ERASED: &str = "archive-erased";
const DONE: &str = "archive-effect";

// Completion stores an archive ID, never a second recoverable copy of its message keys.
// Responses are rebuilt from the surviving entries in the current epoch (§7.9, §8.1).
fn cached_response(ctx: &Ctx<'_>, key: &[u8]) -> Result<Option<Vec<u8>>> {
    let Some(bytes) = ctx.tx.get::<Vec<u8>>(DONE, key)? else {
        return Ok(None);
    };
    let archive: ArchiveId = crate::store::stored("archive completion", &bytes)?;
    let (epoch, mut plan): (u64, ArchivePlan) =
        ctx.tx.require(EPOCH, &archive.0, "archive epoch")?;
    let mut entries = Vec::new();
    for (at, entry) in ctx
        .tx
        .scan_after::<ArchivedCiphertext>(ENTRY, &archive.0, None, 65)?
    {
        if entries.len() == 64 {
            return Err(Outcome::Overloaded.into());
        }
        if entry.expires <= ctx.now {
            ctx.tx.delete(ENTRY, &at)?;
            erase_mark(ctx.tx, archive, &at)?;
        } else {
            entries.push(entry);
        }
    }
    plan.sources = entries
        .iter()
        .map(|entry| entry.annotation.statement.message_ref())
        .collect();
    Ok(Some(rtk_codec::to_vec(&package(
        ctx,
        plan,
        epoch,
        &epoch_key(ctx.tx, archive)?,
        entries,
    )?)?))
}
fn key_name(id: ArchiveId, epoch: u64) -> String {
    format!(
        "rtk-sdk.archive.{}.{epoch}",
        data_encoding::HEXLOWER.encode(&id.0)
    )
}
pub(crate) fn entry_key(id: ArchiveId, source: MessageRef) -> Vec<u8> {
    [id.0.to_vec(), seq_key(source.space, source.seq)].concat()
}
pub(crate) fn aad(id: ArchiveId, entry: &ArchivedCiphertext) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(
        id,
        entry.annotation.statement.message_ref(),
        entry.expires,
    ))?)
}
pub(crate) fn epoch_key(tx: &Tx<'_>, id: ArchiveId) -> Result<AeadKey> {
    let bytes = tx
        .get_secret(EPOCH, &id.0)?
        .ok_or_else(|| crate::store::missing("archive epoch key"))?;
    Ok(AeadKey::from_bytes(Zeroizing::new(crate::store::exact(
        &bytes,
        "archive epoch key",
    )?)))
}
fn validate(ctx: &mut Ctx<'_>, plan: &ArchivePlan) -> Result<()> {
    if plan.sources.len() > 64
        || plan.custodians.is_empty()
        || plan.custodians.len() > 64
        || plan.retention == DurationMs::ZERO
    {
        return Err(Outcome::Malformed.into());
    }
    crate::facts::require_fresh_in(ctx, plan.space)?;
    crate::recovery_evidence::require_ready(ctx)?;
    let space = crate::space::load(ctx.tx, plan.space)?;
    crate::space::require_sendable(&space)?;
    if !space
        .policy
        .holds_at(ctx.principal()?, "declassify", ctx.now)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::identity_journal::require_high_risk(ctx)?;
    let own = (ctx.principal()?, ctx.inner.device);
    if !plan
        .custodians
        .iter()
        .any(|c| (c.statement.principal, c.statement.device) == own)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let roster = crate::space::roster(ctx, plan.space)?;
    for signed in &plan.custodians {
        let c = &signed.statement;
        let member = roster
            .iter()
            .find(|m| m.device == c.device && m.principal == c.principal)
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        signed.verify(&member.device_key)?;
        if c.archive != plan.archive
            || c.space != plan.space
            || c.retention != plan.retention
            || c.expires <= ctx.now
        {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    Ok(())
}
fn source_bytes(
    ctx: &Ctx<'_>,
    plan: &ArchivePlan,
    reference: MessageRef,
) -> Result<(crate::receive::MessageRecord, Zeroizing<Vec<u8>>)> {
    if reference.space != plan.space {
        return Err(Outcome::TargetMismatch.into());
    }
    crate::dispatch::retention_gate(ctx, reference)?.map_err(SdkError::Outcome)?;
    let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
        .filter(|m| m.reference() == reference && m.has_content())
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    // The source is this endpoint's own record of a message it validated: its body is read, and
    // opened against the commitment it was validated under, as the storage returns it.
    let (bytes, body) = crate::receive::held_opened(ctx.tx, &held)?;
    let record = crate::space::load(ctx.tx, reference.space)?;
    if crate::space_archive::tightened(&record, reference.seq, &held.header.statement)
        || !crate::space_archive::permitted(
            &crate::space_archive::periods(ctx.tx, reference.space)?,
            reference.seq,
            plan.retention,
        )
        || !eligible(
            &held.header.statement,
            &body,
            plan.retention,
            held.annotation.statement.delivered_at,
        )
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok((held, bytes))
}

/// Whether a message may be archived for `retention` (§7.3, §7.9, §12.9). The message itself
/// decides, by what its author sealed and signed into it when sending: its kind, its burn and
/// retention classes, and whether its author denied copies of it outside the log. Nothing said
/// later admits or withdraws it here; a burn or a shorter ceiling erases it.
pub(crate) fn eligible(
    header: &rtk_proto::PublicHeader,
    body: &rtk_proto::SealedBody,
    retention: DurationMs,
    accepted: rtk_types::Timestamp,
) -> bool {
    let history = rtk_mls::HistoryPolicy::Archive {
        custodians: Default::default(),
        retention,
    };
    body.first_file_end(accepted)
        .is_none_or(|end| end >= accepted.saturating_add(retention))
        && body.file_commitment().ok() == Some(header.file_commitment)
        && history.archive_allowed(header)
        && body.derivative_policy.snapshot != rtk_proto::DerivativeValue::Deny
}

/// Check a copy of a message that came another way than the log: its author's signature, the
/// broker's annotation, and that exactly this body was committed to. The author may have left or
/// rotated its key since.
pub(crate) fn verify_copy(
    ctx: &Ctx<'_>,
    header: &SignedHeader,
    annotation: &SignedAnnotation,
    body: &[u8],
) -> Result<()> {
    let device = header.statement.sender_device;
    let signer = crate::evidence::historical_signer(ctx, device, header)?;
    rtk_proto::UnvalidatedMessage::new(annotation.clone(), header.clone(), Vec::new())
        .open(
            &crate::sequencer::key_of(ctx, annotation)?,
            &signer,
            &header.aad()?,
            body,
        )
        .map(|_| ())
        .map_err(Into::into)
}
impl Endpoint {
    /// Declare this endpoint as an archive custodian and bind its HPKE receiving key to the
    /// exact archive and retention. The key stays in the endpoint keystore.
    pub async fn consent_to_archive(
        &self,
        archive: ArchiveId,
        space: SpaceId,
        retention: DurationMs,
        expires: Timestamp,
        epoch: u64,
    ) -> Result<Signed<ArchiveConsent>> {
        self.run(move |ctx| {
            crate::space::load(ctx.tx, space)?;
            if epoch == 0 || retention == DurationMs::ZERO || expires <= ctx.now {
                return Err(Outcome::Malformed.into());
            }
            let name = key_name(archive, epoch);
            let key = match ctx.inner.keystore.agreement_key(&name)? {
                Some(key) => key,
                None => {
                    let key = X25519Secret::generate(ctx.rng);
                    ctx.inner.keystore.put_agreement_key(&name, &key)?;
                    key
                }
            };
            Ok(Signed::sign(
                ArchiveConsent {
                    archive,
                    space,
                    principal: ctx.principal()?,
                    device: ctx.inner.device,
                    key: key.public_key(),
                    epoch,
                    retention,
                    expires,
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }
    /// Use canonical `ArchivePlan` arguments in an approved `declassify` request. A control is no source,
    /// nor then is a summary: its header does not say when its content goes (`docs/FOLLOWUPS.md`).
    pub async fn archive_system(&self, plan: ArchivePlan) -> Result<ArchiveSystem> {
        if plan.sources.is_empty() {
            return Err(Outcome::Malformed.into());
        }
        let checked = plan.clone();
        let host_operated = self.run(move |ctx| {
            validate(ctx, &checked)?;
            for source in &checked.sources {
                source_bytes(ctx, &checked, *source)?;
            }
            let record = crate::space::load(ctx.tx, checked.space)?;
            let hosts = crate::label_state::host_parties(ctx, checked.space, &record.policy)?;
            Ok(crate::space::roster(ctx, checked.space)?.iter().any(|device| {
                checked.custodians.iter().any(|c| {
                    (c.statement.principal, c.statement.device) == (device.principal, device.device)
                })
                    && matches!(&device.key_custody, rtk_types::KeyCustody::OperatedBy(party) if hosts.contains(party))
            }))
        })
        .await?;
        Ok(ArchiveSystem {
            host_operated,
            endpoint: self.clone(),
            target: format!(
                "ratatoskr:archive/{}",
                data_encoding::HEXLOWER.encode(&plan.archive.0)
            ),
            plan,
        })
    }
    /// Import only a package addressed to this consenting custodian. Monotonic epoch and
    /// deletion marks survive imports; old packages cannot restore an erased entry.
    pub async fn import_archive(&self, signed: Signed<ArchivePackage>) -> Result<()> {
        self.run_changed(move |ctx| {
            let package = &signed.statement;
            if package.entries.len() > 64 || package.shares.len() > 64 {
                return Err(Outcome::Overloaded.into());
            }
            let issuer = crate::facts::signed_by(ctx.tx, package.issuer, &signed)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let record = crate::space::load(ctx.tx, package.plan.space)?;
            if !record.policy.holds_at(issuer, "declassify", ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            signed.verify(&crate::facts::device_key(
                ctx.tx,
                ctx.now,
                &ctx.inner.trust,
                issuer,
                package.issuer,
            )?)?;
            let own = (ctx.principal()?, ctx.inner.device);
            let consent = package
                .plan
                .custodians
                .iter()
                .find(|c| (c.statement.principal, c.statement.device) == own)
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            consent.verify(&ctx.inner.keys().verifying_key())?;
            if consent.statement.epoch != package.epoch
                || consent.statement.archive != package.plan.archive
                || consent.statement.space != package.plan.space
                || consent.statement.retention != package.plan.retention
                || consent.statement.expires <= ctx.now
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let old: Option<(u64, ArchivePlan)> = ctx.tx.get(EPOCH, &package.plan.archive.0)?;
            if old
                .as_ref()
                .is_some_and(|(epoch, _)| *epoch > package.epoch)
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            let key = ctx
                .inner
                .keystore
                .agreement_key(&key_name(package.plan.archive, package.epoch))?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let envelope = package
                .shares
                .get(&ctx.inner.device)
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let epoch_aad = rtk_codec::to_vec(&(package.plan.archive, package.epoch))?;
            let secret =
                rtk_crypto::hpke_open(&key, b"ratatoskr.archive-epoch", &epoch_aad, envelope)?;
            let imported_key = AeadKey::from_bytes(Zeroizing::new(
                secret
                    .as_slice()
                    .try_into()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
            ));
            if let Some((old_epoch, _)) = &old {
                if *old_epoch == package.epoch
                    && epoch_key(ctx.tx, package.plan.archive)?.expose_secret()
                        != imported_key.expose_secret()
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                if *old_epoch < package.epoch {
                    ctx.tx.delete_prefix(ENTRY, &package.plan.archive.0)?;
                }
            }
            for entry in &package.entries {
                let source = entry.annotation.statement.message_ref();
                if entry.expires
                    != entry
                        .annotation
                        .statement
                        .delivered_at
                        .saturating_add(package.plan.retention)
                {
                    return Err(Outcome::PolicyDenied.into());
                }

                let at = entry_key(package.plan.archive, source);
                if !package.plan.sources.contains(&source) || source.space != package.plan.space {
                    return Err(Outcome::TargetMismatch.into());
                }
                if entry.expires <= ctx.now
                    || !crate::space_archive::permitted(
                        &crate::space_archive::periods(ctx.tx, source.space)?,
                        source.seq,
                        package.plan.retention,
                    )
                    || crate::space_archive::tightened(&record, source.seq, &entry.header.statement)
                    || ctx.tx.exists(ERASED, &at)?
                    || crate::facts::withdrawn(ctx, source.space, source.seq)?
                {
                    continue;
                }
                let raw_key = imported_key.open(
                    &AeadNonce(entry.wrapping_nonce),
                    &aad(package.plan.archive, entry)?,
                    &entry.wrapped_key,
                )?;
                let key = AeadKey::from_bytes(Zeroizing::new(
                    raw_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                ));
                let bytes = key.open(
                    &AeadNonce::ZERO,
                    &aad(package.plan.archive, entry)?,
                    &entry.ciphertext,
                )?;
                verify_copy(ctx, &entry.header, &entry.annotation, &bytes)?;
                let body = rtk_proto::SealedBody::from_plaintext(&bytes)?;
                if !eligible(
                    &entry.header.statement,
                    &body,
                    package.plan.retention,
                    entry.annotation.statement.delivered_at,
                ) {
                    return Err(Outcome::PolicyDenied.into());
                }
                ctx.tx.put(ENTRY, &at, entry)?;
                ctx.tx.put(
                    SOURCE,
                    &[
                        seq_key(source.space, source.seq),
                        package.plan.archive.0.to_vec(),
                    ]
                    .concat(),
                    &(package.plan.archive, source),
                )?;
            }
            ctx.tx.put_with_secret(
                EPOCH,
                &package.plan.archive.0,
                &(package.epoch, package.plan.clone()),
                Some(&secret),
            )?;
            if let Some((old_epoch, _)) = old
                && old_epoch < package.epoch
            {
                ctx.inner
                    .keystore
                    .remove(&key_name(package.plan.archive, old_epoch))?;
            }
            ctx.next_generation()?;
            Ok(())
        })
        .await
    }
    pub async fn archived_body(
        &self,
        archive: ArchiveId,
        source: MessageRef,
    ) -> Result<crate::SealedBodyView> {
        self.run_changed(move |ctx| {
            let at = entry_key(archive, source);
            // An entry that is gone was erased where this endpoint recorded that it erased it;
            // one it has no record of is not held.
            let Some(entry) = ctx.tx.get::<ArchivedCiphertext>(ENTRY, &at)? else {
                return if ctx.tx.exists(ERASED, &at)? {
                    Ok(Err(Outcome::TargetBurned))
                } else {
                    Err(SdkError::Outcome(Outcome::NotFound))
                };
            };
            if entry.expires <= ctx.now {
                ctx.tx.delete(ENTRY, &at)?;
                erase_mark(ctx.tx, archive, &at)?;
                return Ok(Err(Outcome::TargetBurned));
            }
            let bytes = entry_bytes(archive, &epoch_key(ctx.tx, archive)?, &entry)?;
            let body = crate::store::stored_body(&bytes)?;
            Ok(Ok(crate::SealedBodyView::of(&body, None, None)))
        })
        .await?
        .map_err(SdkError::Outcome)
    }
    /// Rotate this custodian's archive epoch, rewrap surviving message keys and destroy the
    /// old local epoch key. Deliver the returned signed package to every declared custodian;
    /// global crypto-erasure remains conditional until all those copies have rotated.
    pub async fn rotate_archive(
        &self,
        archive: ArchiveId,
        custodians: Vec<Signed<ArchiveConsent>>,
    ) -> Result<Signed<ArchivePackage>> {
        self.run_changed(move |ctx| {
            let (epoch, mut plan): (u64, ArchivePlan) = ctx
                .tx
                .get(EPOCH, &archive.0)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let next = epoch
                .checked_add(1)
                .ok_or_else(|| crate::store::corrupt("archive epoch"))?;
            let original: std::collections::BTreeSet<_> =
                plan.custodians.iter().map(|c| c.statement.device).collect();
            if custodians
                .iter()
                .map(|c| c.statement.device)
                .collect::<std::collections::BTreeSet<_>>()
                != original
                || custodians.iter().any(|c| c.statement.epoch != next)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            plan.custodians = custodians;
            validate(ctx, &plan)?;
            let old = epoch_key(ctx.tx, archive)?;
            let new = AeadKey::generate(ctx.rng);
            let mut entries = Vec::new();
            for (at, mut entry) in ctx
                .tx
                .scan_after::<ArchivedCiphertext>(ENTRY, &archive.0, None, 65)?
            {
                if entries.len() == 64 {
                    return Err(Outcome::Overloaded.into());
                }
                if entry.expires <= ctx.now {
                    ctx.tx.delete(ENTRY, &at)?;
                    erase_mark(ctx.tx, archive, &at)?;
                    continue;
                }
                rewrap(ctx, archive, &old, &new, &at, &mut entry)?;
                entries.push(entry);
            }
            plan.sources = entries
                .iter()
                .map(|e| e.annotation.statement.message_ref())
                .collect();
            let package = package(ctx, plan, next, &new, entries)?;
            ctx.inner.keystore.remove(&key_name(archive, epoch))?;
            ctx.next_generation()?;
            Ok(package)
        })
        .await
    }
}
/// Archive one message: encrypt it under a key of its own and wrap that key under the epoch key.
pub(crate) fn keep(
    ctx: &mut Ctx<'_>,
    archive: ArchiveId,
    epoch: &AeadKey,
    header: SignedHeader,
    annotation: SignedAnnotation,
    expires: Timestamp,
    bytes: &[u8],
) -> Result<ArchivedCiphertext> {
    let source = annotation.statement.message_ref();
    let key = AeadKey::generate(ctx.rng);
    let nonce = AeadNonce::random(ctx.rng);
    let mut entry = ArchivedCiphertext {
        header,
        annotation,
        expires,
        ciphertext: Vec::new(),
        wrapping_nonce: nonce.0,
        wrapped_key: Vec::new(),
    };
    let bound = aad(archive, &entry)?;
    entry.ciphertext = key.seal(&AeadNonce::ZERO, &bound, bytes)?;
    entry.wrapped_key = epoch.seal(&nonce, &bound, key.expose_secret())?;
    ctx.tx.put(ENTRY, &entry_key(archive, source), &entry)?;
    ctx.tx.put(
        SOURCE,
        &[seq_key(source.space, source.seq), archive.0.to_vec()].concat(),
        &(archive, source),
    )?;
    Ok(entry)
}

/// The archived plaintext. The entry opened when it was imported or made: what no longer opens
/// was damaged in this endpoint's storage.
pub(crate) fn entry_bytes(
    archive: ArchiveId,
    epoch: &AeadKey,
    entry: &ArchivedCiphertext,
) -> Result<Zeroizing<Vec<u8>>> {
    let damaged = |_| crate::store::corrupt("archive entry");
    let bound = aad(archive, entry)?;
    let wrapped = epoch
        .open(&AeadNonce(entry.wrapping_nonce), &bound, &entry.wrapped_key)
        .map_err(damaged)?;
    let key = AeadKey::from_bytes(Zeroizing::new(crate::store::exact(
        &wrapped,
        "archive entry key",
    )?));
    key.open(&AeadNonce::ZERO, &bound, &entry.ciphertext)
        .map_err(damaged)
}

/// Wrap a surviving message key under the next epoch key (§7.9).
pub(crate) fn rewrap(
    ctx: &mut Ctx<'_>,
    archive: ArchiveId,
    old: &AeadKey,
    new: &AeadKey,
    at: &[u8],
    entry: &mut ArchivedCiphertext,
) -> Result<()> {
    let bound = aad(archive, entry)?;
    let secret = old.open(&AeadNonce(entry.wrapping_nonce), &bound, &entry.wrapped_key)?;
    let nonce = AeadNonce::random(ctx.rng);
    entry.wrapped_key = new.seal(&nonce, &bound, &secret)?;
    entry.wrapping_nonce = nonce.0;
    ctx.tx.put(ENTRY, at, entry)
}

fn package(
    ctx: &Ctx<'_>,
    plan: ArchivePlan,
    epoch: u64,
    key: &AeadKey,
    entries: Vec<ArchivedCiphertext>,
) -> Result<Signed<ArchivePackage>> {
    let aad = rtk_codec::to_vec(&(plan.archive, epoch))?;
    let mut shares = BTreeMap::new();
    for c in &plan.custodians {
        shares.insert(
            c.statement.device,
            rtk_crypto::hpke_seal(
                &c.statement.key,
                b"ratatoskr.archive-epoch",
                &aad,
                key.expose_secret(),
            )?,
        );
    }
    ctx.tx.put_with_secret(
        EPOCH,
        &plan.archive.0,
        &(epoch, plan.clone()),
        Some(key.expose_secret()),
    )?;
    Ok(Signed::sign(
        ArchivePackage {
            format: rtk_codec::FormatV1,
            plan,
            epoch,
            issuer: ctx.inner.device,
            shares,
            entries,
        },
        ctx.inner.keys().signing(),
    )?)
}
pub struct ArchiveSystem {
    host_operated: bool,
    endpoint: Endpoint,
    plan: ArchivePlan,
    target: String,
}
impl ExternalSystem for ArchiveSystem {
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
            path: DisclosurePath::Archive,
            recipient_class: RecipientClass::Custodian,
            host_operated: self.host_operated,
            expiry: None,
        })
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        let plan = self.plan.clone();
        let permit = *permit;
        let op = op.to_owned();
        let args = args.to_vec();
        let target = self.target.clone();
        let result = self
            .endpoint
            .run_changed(move |ctx| {
                crate::effect::verify_local_permit(ctx, &permit, &op, &args, &target)?;
                if op != "declassify"
                    || permit.space != plan.space
                    || rtk_codec::from_slice::<ArchivePlan>(&args)? != plan
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(bytes) = cached_response(ctx, &permit.ext_key.0)? {
                    return Ok(bytes);
                }
                validate(ctx, &plan)?;
                if plan.custodians.iter().any(|c| c.statement.epoch != 1) {
                    return Err(Outcome::PolicyDenied.into());
                }
                // An archive ID denotes one immutable selected set; use a fresh ID for another set.
                if ctx.tx.exists(EPOCH, &plan.archive.0)? {
                    return Err(Outcome::CasConflict.into());
                }
                let epoch = AeadKey::generate(ctx.rng);
                let mut entries = Vec::new();
                for source in &plan.sources {
                    // The plan was checked against the sources this endpoint holds when the
                    // system was made: a record that is gone now is a fault of its storage.
                    crate::receive::held(ctx.tx, *source)?;
                    let (held, bytes) = source_bytes(ctx, &plan, *source)?;
                    let expires = held
                        .annotation
                        .statement
                        .delivered_at
                        .saturating_add(plan.retention);
                    if expires <= ctx.now {
                        return Err(Outcome::TargetBurned.into());
                    }
                    entries.push(keep(
                        ctx,
                        plan.archive,
                        &epoch,
                        held.header,
                        held.annotation,
                        expires,
                        &bytes,
                    )?);
                }
                let sealed = package(ctx, plan, 1, &epoch, entries)?;
                let bytes = rtk_codec::to_vec(&sealed)?;
                ctx.tx.put(
                    DONE,
                    &permit.ext_key.0,
                    &rtk_codec::to_vec(&sealed.statement.plan.archive)?,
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
        match self
            .endpoint
            .run(move |ctx| cached_response(ctx, &key.0))
            .await
        {
            Ok(Some(body)) => LookupAnswer::Found(ExternalResponse {
                status: Some(200),
                body,
            }),
            Ok(None) => LookupAnswer::NotFound,
            Err(_) => LookupAnswer::Unknown,
        }
    }
}
/// Erase affected wrappings in the policy transaction, including manually
/// approved packages and copies imported by later members.
pub(crate) fn restrict(
    tx: &Tx<'_>,
    space: SpaceId,
    periods: &crate::space_archive::Periods,
) -> Result<()> {
    retain(tx, space, |source, entry| {
        crate::space_archive::permitted(
            periods,
            source.seq,
            entry
                .expires
                .saturating_since(entry.annotation.statement.delivered_at),
        )
    })
}

/// Go through every archived copy of a space's messages and erase what may not stay.
fn retain(
    tx: &Tx<'_>,
    space: SpaceId,
    stays: impl Fn(MessageRef, &ArchivedCiphertext) -> bool,
) -> Result<()> {
    let mut after = None;
    loop {
        let page = tx.scan_after::<(ArchiveId, MessageRef)>(
            SOURCE,
            space.as_bytes(),
            after.as_deref(),
            64,
        )?;
        if page.is_empty() {
            return Ok(());
        }
        for (key, (archive, source)) in page {
            let at = entry_key(archive, source);
            if let Some(entry) = tx.get::<ArchivedCiphertext>(ENTRY, &at)?
                && !stays(source, &entry)
            {
                tx.delete(ENTRY, &at)?;
                erase_mark(tx, archive, &at)?;
            }
            after = Some(key);
        }
    }
}

/// Erase what a confirmed retrospective time limit covers, in the transaction that applies the
/// change (§8.3). The entry's own signed header decides, so it reaches a manually approved copy
/// and an imported one whose chat message this custodian never held.
pub(crate) fn tighten(
    tx: &Tx<'_>,
    space: SpaceId,
    rules: &[rtk_retention::policy::Tightening],
) -> Result<()> {
    retain(tx, space, |source, entry| {
        rtk_retention::policy::timed_class(rules, source.seq, &entry.header.statement)
            == entry.header.statement.burn_class
    })
}

/// Whether an archived copy of `source` may be held here.
pub(crate) fn holds(tx: &Tx<'_>, source: MessageRef) -> Result<bool> {
    tx.any_with_prefix(SOURCE, &seq_key(source.space, source.seq))
}

pub(crate) fn burn(tx: &Tx<'_>, source: MessageRef) -> Result<()> {
    let prefix = seq_key(source.space, source.seq);
    let mut after = None;
    loop {
        let page =
            tx.scan_after::<(ArchiveId, MessageRef)>(SOURCE, &prefix, after.as_deref(), 64)?;
        if page.is_empty() {
            break;
        }
        for (key, (archive, original)) in page {
            if original == source {
                let at = entry_key(archive, source);
                tx.delete(ENTRY, &at)?;
                let (epoch, _): (u64, ArchivePlan) =
                    tx.require(EPOCH, &archive.0, "archive epoch")?;
                if !tx.exists(ERASED, &at)? {
                    tx.put(ERASED, &at, &epoch)?;
                }
            }
            after = Some(key);
        }
    }
    Ok(())
}

pub(crate) fn erase_mark(tx: &Tx<'_>, archive: ArchiveId, at: &[u8]) -> Result<()> {
    let (epoch, _): (u64, ArchivePlan) = tx.require(EPOCH, &archive.0, "archive epoch")?;
    if !tx.exists(ERASED, at)? {
        tx.put(ERASED, at, &epoch)?;
    }
    Ok(())
}
pub(crate) fn remaining(tx: &Tx<'_>, source: MessageRef) -> Result<bool> {
    let mut after = None;
    loop {
        let page = tx.scan_after::<(ArchiveId, MessageRef)>(
            SOURCE,
            &seq_key(source.space, source.seq),
            after.as_deref(),
            64,
        )?;
        if page.is_empty() {
            return Ok(false);
        }
        for (key, (archive, original)) in page {
            let at = entry_key(archive, source);
            if original == source {
                if tx.exists(ENTRY, &at)? {
                    return Ok(true);
                }
                if let Some(erased_at) = tx.get::<u64>(ERASED, &at)? {
                    let current: Option<(u64, ArchivePlan)> = tx.get(EPOCH, &archive.0)?;
                    if current.is_some_and(|(epoch, _)| epoch <= erased_at) {
                        return Ok(true);
                    }
                }
            }
            after = Some(key);
        }
    }
}
