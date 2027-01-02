//! Opt-in endpoint backup (§7.9). The format explicitly enumerates metadata and selected
//! history; it has no database/MLS-state copy path. Restored policy and verification facts are
//! hints pending fresh authority synchronization, never live authority or executable requests.
use crate::store::seq_key;
use crate::{
    BackupRecipient, CallResult, DelegateAttribution, Disclosure, EffectPermit, Endpoint,
    ExternalDeclaration, ExternalResponse, ExternalSystem, LookupAnswer, Result, SdkError,
};
use rtk_crypto::{
    AeadKey, AeadNonce, HpkeEnvelope, Passphrase, PassphraseWrapped, X25519Public, X25519Secret,
};
use rtk_proto::{
    DisclosedObject, DisclosurePath, Payload, RecipientClass, SealedBody, Signed, SignedAnnotation,
    SignedHeader,
};
use rtk_types::{DurationMs, Kind, MessageRef, Outcome, PrincipalId, SpaceId, ThreadId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const BACKUP_OPERATION: &str = "rtk.sdk.backup";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPlan {
    /// Its ledger records the backup, as does that of every space history is taken from.
    pub space: SpaceId,
    /// Empty means metadata only. Only these explicitly opted-in messages are copied.
    pub history: Vec<MessageRef>,
    /// The key of the code that opens it. Every new backup has one. Only some made before that rule
    /// open with a passphrase or a passkey alone.
    pub recovery: Option<X25519Public>,
    pub expires: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub identity: crate::Identity,
    /// Every principal this endpoint authenticated, itself included: the device-set state.
    pub contacts: Vec<crate::PrincipalFacts>,
    /// This principal's external-key bindings (§4.11), as this endpoint installed them.
    pub bindings: Vec<crate::identity_bindings::StoredBinding>,
    pub consent: Option<rtk_proto::ConsentManifest>,
    /// What this principal's sealed consent statements say. Its journal has the statements
    /// themselves, so what is decided there counts again on a device that restores this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub openings: Vec<rtk_proto::ConsentOpening>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) blocks: Vec<crate::blocks::Refusal>,
    pub consent_generation: u64,
    pub policy_generation: rtk_types::Generation,
    /// Every retained peer comparison in every space.
    pub verification: Vec<rtk_kt::ComparisonArtifacts>,
    pub at: Timestamp,
    /// The SDK has no secret-value or custody-key access. Custodian key backups use the
    /// custodian's own journaled adapter and must exclude partitioned slices.
    pub custody_included: bool,
    /// What the backup holds of each space, and why it holds no more.
    pub contents: Vec<SpaceContents>,
}
/// Why messages a device holds of a space are not in its backup (§7.9), or did not come back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BackupOmission {
    /// The space's history was not opted into.
    NotRequested,
    /// The message carries a burn class.
    BurnClass,
    Secret,
    /// Burned, past its retention, or its content is not held here.
    Gone,
    /// This principal no longer reads in the space, so its ledger cannot record the backup.
    NotMember,
    /// Past what one backup takes.
    SizeLimit,
    /// In the backup and refused on restore: expired, burned since, or not as its author signed it.
    NotRestored,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceContents {
    pub space: SpaceId,
    /// The author's sequenced copy generation here, separate from the private manifest version.
    pub copy_generation: u64,
    pub name: String,
    pub messages: u64,
    pub omitted: Vec<(BackupOmission, u64)>,
}
/// What [`Endpoint::create_backup`] made. The envelope leaves only once every disclosure is
/// sequenced.
pub struct CreatedBackup {
    pub envelope: BackupEnvelope,
    pub contents: Vec<SpaceContents>,
    pub disclosed: Vec<(SpaceId, crate::OutboxId)>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEnvelope {
    /// Authenticated together with the plan and every key wrap.
    pub format: rtk_codec::FormatV1,
    pub plan: BackupPlan,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub recovery_wrap: Option<HpkeEnvelope>,
    pub passphrase_wrap: Option<PassphraseWrapped>,
    pub prf_wrap: Option<([u8; 12], Vec<u8>)>,
    /// Whether the code that opens it is a backup code of its own and not the recovery code. It only
    /// tells the person which paper to take: like the rest of the header it proves nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backup_code: bool,
}
/// Plaintext exists only in zeroizing buffers and exposes no serde/debug implementation.
pub struct RestoredBackup {
    pub metadata: BackupMetadata,
    history: Vec<BackedUpMessage>,
    pub expires: Timestamp,
}
struct BackedUpMessage {
    source: MessageRef,
    header: SignedHeader,
    annotation: SignedAnnotation,
    /// When the ceiling it had in its space ends it (§8.3).
    until: Option<Timestamp>,
    /// Its author's statement that a delegate wrote it (§12.5).
    attribution: Option<Signed<DelegateAttribution>>,
    redaction: Option<Signed<Redaction>>,
    body: Zeroizing<Vec<u8>>,
}

// The original opening was checked at receipt and destroyed on burn. Only a device
// of the restoring principal can attest the remaining local copy (§8.5).
#[derive(Serialize, Deserialize)]
struct Redaction {
    device: rtk_types::DeviceId,
    source: MessageRef,
    until: Option<Timestamp>,
    digest: [u8; 32],
}
impl rtk_proto::Statement for Redaction {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.sdk.backup-redaction/1",
            rtk_crypto::KeyClass::Device,
        )
    }
}
type RedactedCopy = (
    SignedHeader,
    SignedAnnotation,
    Option<Timestamp>,
    Option<Signed<DelegateAttribution>>,
    Signed<Redaction>,
);

/// What a backup says of a message beside its body. A message that a delegate wrote carries its
/// author's statement of that as a fourth element; any other keeps the three it always had.
type Described = (
    SignedHeader,
    SignedAnnotation,
    Option<Timestamp>,
    Signed<DelegateAttribution>,
);

/// What a backup may carry of one space's history: its plan travels in the request that journals
/// the backup.
pub const MAX_BACKUP_HISTORY: usize = 1024;
const MAX_CIPHERTEXT: usize = 16 * 1024 * 1024;
const MAX_PLAINTEXT: usize = MAX_CIPHERTEXT - rtk_crypto::AEAD_TAG_LEN;
/// What a backup may name over all spaces, subject to the encrypted size limit.
const MAX_BACKUP_MESSAGES: usize = 1 << 16;

/// What [`Endpoint::restore_backup`] took from a backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupRestored {
    /// Contacts whose authenticated facts were new or newer here.
    pub contacts: usize,
    /// Whether the restrictions of the backed-up consent manifest are in force here now. What it
    /// allowed is not: only the controller's signature loosens (§12.9).
    pub consent: bool,
    pub messages: usize,
    /// What came back of each space the backup names, and what did not.
    pub spaces: Vec<SpaceContents>,
    pub expires: Timestamp,
}

/// A message this endpoint holds only from a restored backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredMessage {
    pub message: MessageRef,
    pub sender: PrincipalId,
    /// The sender's delegate that wrote it, where this endpoint knows of one (§12.5).
    pub on_behalf_of: Option<PrincipalId>,
    pub thread: ThreadId,
    pub kind: Kind,
    pub at: Timestamp,
    pub expires: Timestamp,
    /// Whether the host could read it where it was sent (§6.2); unknown for a space this endpoint
    /// has not joined again.
    pub host_readable: Option<bool>,
    pub body: crate::SealedBodyView,
}
impl RestoredBackup {
    pub fn messages(&self) -> Vec<MessageRef> {
        self.history.iter().map(|held| held.source).collect()
    }
    /// A restored copy is historical data. This never installs MLS state, inbox entries,
    /// effects, claims, budgets, feed freshness or a consent manifest in an endpoint.
    pub fn body(&self, source: MessageRef, now: Timestamp) -> Result<crate::SealedBodyView> {
        if now >= self.expires {
            return Err(Outcome::TargetBurned.into());
        }
        let held = self
            .history
            .iter()
            .find(|held| held.source == source)
            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
        let body = SealedBody::from_plaintext(&held.body)?;
        Ok(crate::SealedBodyView::of(&body, None, None))
    }
}
fn bound(envelope: &BackupEnvelope) -> Result<Vec<u8>> {
    backup_aad(envelope.format, &envelope.plan)
}
fn backup_aad(format: rtk_codec::FormatV1, plan: &BackupPlan) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(format, plan))?)
}
fn decode(
    envelope: BackupEnvelope,
    key: Zeroizing<Vec<u8>>,
    now: Timestamp,
) -> Result<RestoredBackup> {
    let bytes = plaintext(&envelope, key, now)?;
    unpack(&envelope, &bytes)
}
fn plaintext(
    envelope: &BackupEnvelope,
    key: Zeroizing<Vec<u8>>,
    now: Timestamp,
) -> Result<Zeroizing<Vec<u8>>> {
    if envelope.expires() <= now {
        return Err(Outcome::TargetBurned.into());
    }
    if envelope.ciphertext.len() > MAX_CIPHERTEXT {
        return Err(Outcome::Malformed.into());
    }
    let key = AeadKey::from_bytes(Zeroizing::new(
        key.as_slice()
            .try_into()
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
    ));
    Ok(key.open(
        &AeadNonce(envelope.nonce),
        &bound(envelope)?,
        &envelope.ciphertext,
    )?)
}
fn unpack(envelope: &BackupEnvelope, bytes: &[u8]) -> Result<RestoredBackup> {
    let mut rest = bytes;
    let metadata: BackupMetadata = rtk_codec::from_slice(rtk_codec::read_bytes(&mut rest)?)?;
    let mut history = Vec::new();
    for reference in &envelope.plan.history {
        let public = rtk_codec::read_bytes(&mut rest)?;
        if public.is_empty() {
            continue;
        }
        let (header, annotation, until, attribution, redaction) =
            if let Ok((h, a, u, d, r)) = rtk_codec::from_slice::<RedactedCopy>(public) {
                (h, a, u, d, Some(r))
            } else {
                match rtk_codec::from_slice::<Described>(public) {
                    Ok((header, annotation, until, signed)) => {
                        (header, annotation, until, Some(signed), None)
                    }
                    Err(_) => {
                        let (header, annotation, until) = rtk_codec::from_slice(public)?;
                        (header, annotation, until, None, None)
                    }
                }
            };
        let body = Zeroizing::new(rtk_codec::read_bytes(&mut rest)?.to_vec());
        let decoded = SealedBody::from_plaintext(&body)?;
        if decoded.has_timed_attachments()
            || matches!(decoded.payload, Payload::Secret(_))
            || annotation.statement.message_ref() != *reference
            || header.digest()? != reference.header_digest
        {
            return Err(Outcome::Malformed.into());
        }
        history.push(BackedUpMessage {
            source: *reference,
            header,
            annotation,
            until,
            attribution,
            redaction,
            body,
        });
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
    fn phrase_key(&self, phrase: &Passphrase) -> Result<Zeroizing<Vec<u8>>> {
        Ok(rtk_crypto::unwrap_with_passphrase(
            self.passphrase_wrap
                .as_ref()
                .ok_or(SdkError::Outcome(Outcome::DecryptFailed))?,
            phrase,
            &bound(self)?,
        )?)
    }
    fn prf_key(&self, prf: &AeadKey) -> Result<Zeroizing<Vec<u8>>> {
        let (nonce, bytes) = self
            .prf_wrap
            .as_ref()
            .ok_or(SdkError::Outcome(Outcome::DecryptFailed))?;
        Ok(prf.open(&AeadNonce(*nonce), &bound(self)?, bytes)?)
    }
    pub fn expires(&self) -> Timestamp {
        self.plan.expires
    }
    /// This backup's own key, unwrapped with the key of the recovery code it was sealed to (§7.9).
    /// It opens this backup and no other, so it is what goes to the machine that restores it.
    /// Refused (`decrypt-failed`) with the key of any other code.
    pub fn unwrap_key(&self, recovery: &X25519Secret) -> Result<Zeroizing<Vec<u8>>> {
        let wrapped = self
            .recovery_wrap
            .as_ref()
            .ok_or(SdkError::Outcome(Outcome::DecryptFailed))?;
        Ok(rtk_crypto::hpke_open(
            recovery,
            b"ratatoskr.endpoint-backup",
            &bound(self)?,
            wrapped,
        )?)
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
fn check(plan: &BackupPlan, now: Timestamp) -> Result<()> {
    let mut per_space = BTreeMap::<SpaceId, usize>::new();
    for message in &plan.history {
        *per_space.entry(message.space).or_default() += 1;
    }
    if plan.history.len() > MAX_BACKUP_MESSAGES
        || per_space.values().any(|count| *count > MAX_BACKUP_HISTORY)
        || plan.expires <= now
    {
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}
/// Whether this user may still take a space's history: they read there, and the space's ledger can
/// record the backup (§7.9, §7.10).
fn may_back_up(record: &crate::space::SpaceRecord, me: PrincipalId, now: Timestamp) -> bool {
    record.policy.holds_at(me, "read", now) && crate::space::require_sendable(record).is_ok()
}
/// The message at a position, when it is one a person would count rather than what carries the
/// group along.
fn counted(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    seq: rtk_types::Seq,
) -> Result<Option<crate::receive::MessageRecord>> {
    use crate::receive::MessageStatus;
    Ok(crate::receive::message(tx, space, seq)?.filter(|held| {
        !matches!(
            held.status,
            MessageStatus::Denied(_) | MessageStatus::Commit
        ) && !matches!(held.header.statement.kind, Kind::Control | Kind::Receipt)
    }))
}
/// Why no backup may carry this message, whatever was asked for (§7.9).
fn never(
    held: &crate::receive::MessageRecord,
    record: &crate::space::SpaceRecord,
) -> Option<BackupOmission> {
    if held.header.statement.kind == Kind::Secret {
        Some(BackupOmission::Secret)
    } else if !rtk_retention::policy::timed_class(
        &record.policy.tightenings,
        held.reference().seq,
        &held.header.statement,
    )
    .triggers
    .is_none()
    {
        Some(BackupOmission::BurnClass)
    } else if !held.has_content() {
        Some(BackupOmission::Gone)
    } else {
        None
    }
}
impl Endpoint {
    /// Back up this endpoint for its own user (§7.9). The plan's space, and every space history
    /// is taken from, records the disclosure in the transaction that reads what the backup holds.
    /// The caller releases the envelope only once every returned disclosure is sequenced (§7.10).
    pub async fn create_backup(
        &self,
        plan: BackupPlan,
        passphrase: Option<Passphrase>,
    ) -> Result<CreatedBackup> {
        self.create_portable_backup(plan, passphrase, None, false)
            .await
    }

    /// Refused (`malformed`) without the key of a code in the plan: a passphrase and a passkey only
    /// open it as well. Add a PRF wrap when available and disclose any host retrieval path (§4.2, §4.11).
    /// The caller must wait for the disclosures and publish the corresponding declarations
    /// before uploading the encrypted file.
    pub async fn create_portable_backup(
        &self,
        plan: BackupPlan,
        passphrase: Option<Passphrase>,
        prf: Option<AeadKey>,
        at_authority: bool,
    ) -> Result<CreatedBackup> {
        let wrapping = std::sync::Arc::new((passphrase, prf));
        self.change_disclosing(move |ctx| {
            let (passphrase, prf) = wrapping.as_ref();
            check(&plan, ctx.now)?;
            if plan.recovery.is_none() || (at_authority && passphrase.is_none()) {
                return Err(Outcome::Malformed.into());
            }
            let (mut envelope, contents) =
                build(ctx, plan.clone(), passphrase.as_ref(), prf.as_ref())?;
            envelope.backup_code = plan.recovery.map(BackupRecipient::Own)
                == Some(crate::recovery_handoff::recipient(ctx)?.0);
            let mut spaces = vec![plan.space];
            spaces.extend(
                contents
                    .iter()
                    .filter(|held| held.messages > 0 && held.space != plan.space)
                    .map(|held| held.space),
            );
            let mut disclosed = Vec::with_capacity(spaces.len());
            for space in spaces {
                let host_operated = at_authority
                    && contents
                        .iter()
                        .any(|held| held.space == space && held.messages > 0);
                if host_operated {
                    crate::space::host_export_gate(ctx, &crate::space::load(ctx.tx, space)?)?;
                }
                let outbox = crate::derivation::disclose_locally(
                    ctx,
                    crate::derivation::LocalDisclosure {
                        space,
                        path: DisclosurePath::Backup,
                        recipient_class: RecipientClass::NamedSink,
                        host_operated,
                        expiry: Some(plan.expires),
                        operation: BACKUP_OPERATION,
                    },
                    &plan,
                    &plan.recovery,
                )?;
                disclosed.push((space, outbox));
            }
            Ok(CreatedBackup {
                envelope,
                contents,
                disclosed,
            })
        })
        .await
    }

    /// The same backup as an external system, for a request another component journals.
    pub fn backup_system(&self, plan: BackupPlan) -> Result<BackupSystem> {
        check(&plan, self.now())?;
        // Its one disclosure is in the request's space, and the request names the key.
        let Some(recovery) = plan.recovery else {
            return Err(Outcome::Malformed.into());
        };
        if plan.history.iter().any(|m| m.space != plan.space) {
            return Err(Outcome::Malformed.into());
        }
        Ok(BackupSystem {
            endpoint: self.clone(),
            target: format!(
                "ratatoskr:backup/{}",
                data_encoding::HEXLOWER.encode(&recovery.to_bytes())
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
        let key = envelope.unwrap_key(&recovery)?;
        self.open_backup_with_key(envelope, key).await
    }
    /// Open a backup with its own key, as [`BackupEnvelope::unwrap_key`] gave it.
    pub async fn open_backup_with_key(
        &self,
        envelope: BackupEnvelope,
        key: Zeroizing<Vec<u8>>,
    ) -> Result<RestoredBackup> {
        let now = self.now();
        self.pool
            .submit(move || decode(envelope, key, now))?
            .await?
    }
    /// Re-encrypt the authenticated original bytes with a fresh data key. Merely
    /// swapping wraps would leave a copied old wrap valid for the replacement.
    /// Require each existing optional factor so none is silently dropped. The result is a new backup,
    /// so it is sealed to the code that counts now. Where this device knows none it keeps the code of
    /// the original, and is refused (`capability-absent`) if that had none.
    pub async fn change_backup(
        &self,
        mut envelope: BackupEnvelope,
        phrase: Option<Passphrase>,
        prf: Option<AeadKey>,
        new_phrase: Option<Passphrase>,
        new_prf: Option<AeadKey>,
    ) -> Result<BackupEnvelope> {
        let principal = self.identity().await?.credential.statement.principal_id;
        let recipient = self.backup_recipient().await?;
        let now = self.now();
        let cost = rtk_crypto::Argon2Params::chosen(&self.security_bounds().await?);
        self.pool
            .submit(move || {
                if phrase.is_some() != envelope.passphrase_wrap.is_some()
                    || prf.is_some() != envelope.prf_wrap.is_some()
                    || (new_phrase.is_none() && new_prf.is_none())
                    || new_phrase.as_ref().is_some_and(|new| {
                        phrase
                            .as_ref()
                            .is_none_or(|old| old.expose_secret() == new.expose_secret())
                    })
                    || new_prf.as_ref().is_some_and(|new| {
                        prf.as_ref()
                            .is_none_or(|old| old.expose_secret() == new.expose_secret())
                    })
                {
                    return Err(Outcome::Malformed.into());
                }
                let by_phrase = phrase
                    .as_ref()
                    .map(|p| envelope.phrase_key(p))
                    .transpose()?;
                let by_prf = prf.as_ref().map(|p| envelope.prf_key(p)).transpose()?;
                if let (Some(a), Some(b)) = (&by_phrase, &by_prf)
                    && a != b
                {
                    return Err(Outcome::DecryptFailed.into());
                }
                let key = by_phrase
                    .or(by_prf)
                    .ok_or(SdkError::Outcome(Outcome::DecryptFailed))?;
                let bytes = plaintext(&envelope, key, now)?;
                let original = unpack(&envelope, &bytes)?;
                if original.metadata.identity.credential.statement.principal_id != principal {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(key) = recipient.key() {
                    envelope.plan.recovery = Some(key);
                    envelope.backup_code = recipient == BackupRecipient::Own(key);
                }
                if envelope.plan.recovery.is_none() {
                    return Err(Outcome::CapabilityAbsent.into());
                }
                let backup_code = envelope.backup_code;
                let mut changed = seal_backup(
                    &mut rtk_crypto::OsRng,
                    envelope.plan,
                    new_phrase.or(phrase).as_ref(),
                    cost,
                    new_prf.or(prf).as_ref(),
                    &bytes,
                )?;
                changed.backup_code = backup_code;
                Ok(changed)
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
                let key = envelope.phrase_key(&passphrase)?;
                decode(envelope, key, now)
            })?
            .await?
    }
    /// Take from an opened backup what this endpoint may still use (§4.6(c), §7.9): contacts and
    /// their device sets, external-key bindings, the consent manifest and the opted-in history,
    /// readable until the backup expires. Nothing in it is trusted for freshness, and it holds no
    /// MLS state: every space is rejoined with a fresh leaf. Another principal's backup is
    /// `policy-denied`.
    pub async fn restore_backup(&self, backup: RestoredBackup) -> Result<BackupRestored> {
        self.run_changed(move |ctx| {
            let RestoredBackup {
                metadata,
                history,
                expires,
            } = backup;
            if expires <= ctx.now {
                return Err(Outcome::TargetBurned.into());
            }
            if metadata.identity.credential.statement.principal_id != ctx.principal()? {
                return Err(Outcome::PolicyDenied.into());
            }
            let contacts = restore_contacts(ctx, metadata.contacts)?;
            crate::identity_bindings::import(ctx, metadata.bindings)?;
            for artifacts in metadata.verification {
                // A comparison counts only for a peer of a space this device is in again; the
                // others are made again when it rejoins. When it was made only the
                // backup says, which proves nothing (§7.9): it can contradict, never verify.
                if crate::space::find(ctx.tx, artifacts.checkpoint.statement.space)?
                    .is_some_and(|record| record.is_operational())
                {
                    let observed = crate::receive::verdict(crate::verification::observe(
                        ctx, artifacts, None,
                    ))?;
                    if let Err(outcome) = observed {
                        rtk_env::log::note!(
                            Debug,
                            rtk_env::log::Step::Storage,
                            "backed-up comparison not restored",
                            outcome
                        );
                    }
                }
            }
            // First, so that what the backup restricts is added to what the controllers decided.
            crate::openings::take(ctx, &metadata.openings)?;
            let consent = restore_consent(ctx, metadata.consent, metadata.blocks)?;
            let came = restore_history(ctx, history, expires)?;
            let messages = came.values().sum::<u64>() as usize;
            let mut spaces = metadata.contents;
            for space in &mut spaces {
                crate::derivation::restored(ctx, space.space, space.copy_generation)?;
                let got = came.get(&space.space).copied().unwrap_or(0);
                if got < space.messages {
                    let lost = space.messages - got;
                    space.omitted.push((BackupOmission::NotRestored, lost));
                }
                space.messages = got;
            }
            ctx.next_generation()?;
            Ok(BackupRestored {
                contacts,
                consent,
                messages,
                spaces,
                expires,
            })
        })
        .await
    }

    /// The history restored from backups, in space and sequence order after a position.
    pub async fn restored_messages(
        &self,
        after: Option<MessageRef>,
        limit: usize,
    ) -> Result<Vec<RestoredMessage>> {
        self.run(move |ctx| {
            let after = after.map(|message| seq_key(message.space, message.seq));
            let rows: Vec<(Vec<u8>, (Timestamp, SignedHeader, SignedAnnotation))> =
                ctx.tx.scan_after(HISTORY, &[], after.as_deref(), limit)?;
            let mut messages = Vec::new();
            for (key, (expires, header, annotation)) in rows {
                if expires <= ctx.now {
                    continue; // Its deletion is due.
                }
                let bytes = ctx
                    .tx
                    .get_secret(HISTORY, &key)?
                    .ok_or_else(|| crate::store::missing("restored message"))?;
                let statement = &header.statement;
                messages.push(RestoredMessage {
                    message: annotation.statement.message_ref(),
                    sender: crate::facts::sender(ctx.tx, &header)?
                        .ok_or_else(|| crate::store::missing("restored author"))?,
                    on_behalf_of: crate::delegate::writer(ctx, statement)?,
                    thread: statement.thread,
                    kind: statement.kind.clone(),
                    at: annotation.statement.delivered_at,
                    expires,
                    host_readable: crate::space::find(ctx.tx, statement.space)?
                        .map(|space| crate::transparent::travels(&space, &statement.kind))
                        .transpose()?,
                    body: crate::SealedBodyView::of(
                        &crate::store::stored_body(&bytes)?,
                        None,
                        None,
                    ),
                });
            }
            Ok(messages)
        })
        .await
    }

    /// The messages a backup may carry of `only`, or of every space, newest first in each: held,
    /// readable, without a burn class and not a secret (§7.9).
    pub async fn backup_history(&self, only: Option<SpaceId>) -> Result<Vec<MessageRef>> {
        self.run(move |ctx| {
            let me = ctx.principal()?;
            let records = match only {
                Some(space) => vec![crate::space::load(ctx.tx, space)?],
                None => crate::space::all(ctx.tx)?,
            };
            let mut history = Vec::new();
            for record in records {
                if !may_back_up(&record, me, ctx.now) {
                    continue;
                }
                let mut taken = 0;
                let mut before = record.cursor;
                while taken < MAX_BACKUP_HISTORY
                    && history.len() < MAX_BACKUP_MESSAGES
                    && before.0 > 0
                {
                    if let Some(held) = counted(ctx.tx, record.space, before)?
                        && never(&held, &record).is_none()
                    {
                        history.push(held.reference());
                        taken += 1;
                    }
                    before = rtk_types::Seq(before.0 - 1);
                }
            }
            Ok(history)
        })
        .await
    }

    pub async fn open_backup_with_prf(
        &self,
        envelope: BackupEnvelope,
        prf: AeadKey,
    ) -> Result<RestoredBackup> {
        let now = self.now();
        self.pool
            .submit(move || {
                let key = envelope.prf_key(&prf)?;
                decode(envelope, key, now)
            })?
            .await?
    }
}
const DONE: &str = "backup-effect";
const EXPIRY: &str = "backup-expiry";
/// Messages held only from a restored backup, by position.
const HISTORY: &str = "backup-history";

/// Restored copies can exist without a chat row on this device (§7.9).
pub(crate) fn tighten(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    rules: &[rtk_retention::policy::Tightening],
) -> Result<()> {
    for (key, (_, header, annotation)) in
        tx.scan::<(Timestamp, SignedHeader, SignedAnnotation)>(HISTORY, space.as_bytes())?
    {
        let seq = annotation.statement.seq;
        if !rtk_retention::policy::timed_class(rules, seq, &header.statement)
            .triggers
            .is_none()
        {
            tx.delete(HISTORY, &key)?;
        }
    }
    Ok(())
}

/// Whether a copy of `message` was restored here.
pub(crate) fn holds(tx: &crate::store::Tx<'_>, message: MessageRef) -> Result<bool> {
    tx.exists(HISTORY, &seq_key(message.space, message.seq))
}

/// A burn reaches restored copies. The original backup keeps its own expiry (§8.10).
pub(crate) fn burn(tx: &crate::store::Tx<'_>, message: MessageRef) -> Result<()> {
    tx.delete(HISTORY, &seq_key(message.space, message.seq))
}

fn expiry_key(expires: Timestamp, key: &[u8]) -> Vec<u8> {
    [&expires.as_millis().to_be_bytes()[..], key].concat()
}

fn restore_contacts(
    ctx: &mut crate::endpoint::Ctx<'_>,
    contacts: Vec<crate::PrincipalFacts>,
) -> Result<usize> {
    let mut restored = 0;
    for facts in contacts {
        let principal = facts.credential.statement.principal_id;
        let before = crate::facts::load(ctx.tx, principal)?;
        // The facts are verified as if just received: an older chain than the one held here, or
        // one this endpoint's trust anchors do not certify, is refused.
        let taken = crate::device_history::take_card(ctx, facts, |facts| {
            crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)
        });
        let recorded = crate::receive::verdict(taken)?;
        match recorded {
            Ok(()) if crate::facts::load(ctx.tx, principal)? != before => restored += 1,
            Ok(()) => {}
            Err(outcome) => rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Storage,
                "backed-up contact not restored",
                principal,
                outcome
            ),
        }
    }
    crate::receive::retry_waiting(ctx)?;
    Ok(restored)
}

/// Add what the backed-up consent manifest restricts to the one in force here, if any (§7.9,
/// §12.9): somebody the controller had blocked stays blocked on a replacement device, whatever
/// manifest that one started with. What the backup allowed is not restored. It is no evidence that
/// an allowance still stands, or that the controller ever gave it: anyone who knows the public
/// key of the recovery code can make a backup.
fn restore_consent(
    ctx: &mut crate::endpoint::Ctx<'_>,
    manifest: Option<rtk_proto::ConsentManifest>,
    blocks: Vec<crate::blocks::Refusal>,
) -> Result<bool> {
    let Some(manifest) = manifest else {
        return Ok(false);
    };
    if manifest.principal != ctx.principal()? {
        return Ok(false);
    }
    let (held, _) = crate::ops::consent_config(ctx.tx)?;
    let seen = crate::governance::highest_narrowing(ctx, manifest.principal)?;
    let kind = ctx.identity()?.credential.statement.kind;
    let restored = rtk_policy::restrictions_of(held.as_ref(), &manifest, kind, seen, ctx.now)?;
    if let Some(restored) = &restored {
        crate::consent::changing(ctx)?;
        crate::consent_review::denied_here(ctx, held.as_ref(), restored)?;
        ctx.tx
            .put(crate::store::kind::SINGLETON, b"consent-manifest", restored)?;
    }
    // Another device can have made the same refusal independently, even if the
    // manifest itself did not change.
    let changed = match restored.as_ref().or(held.as_ref()) {
        Some(current) => crate::blocks::restore(ctx, blocks, &manifest, current)?,
        None => false,
    };
    if changed || restored.is_some() {
        if let Err(outcome) = crate::receive::verdict(crate::identity_journal::settle(ctx))? {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Storage,
                "whether a restored block was lifted is decided later",
                outcome
            );
        }
        crate::blocks::tell(ctx, None)?;
    }
    Ok(true)
}

fn verify_history(ctx: &crate::endpoint::Ctx<'_>, held: &BackedUpMessage) -> Result<()> {
    let Some(proof) = &held.redaction else {
        return crate::archive::verify_copy(ctx, &held.header, &held.annotation, &held.body);
    };
    let own = crate::facts::load(ctx.tx, ctx.principal()?)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let key = crate::evidence::historical_signer_in(&own, proof.statement.device, proof)?;
    let redacted = proof.verify(&key)?;
    if redacted.source != held.source
        || redacted.until != held.until
        || redacted.digest != rtk_crypto::sha256(&held.body)
    {
        return Err(Outcome::Malformed.into());
    }
    let header = &held.header;
    let signer = crate::evidence::historical_signer(ctx, header.statement.sender_device, header)?;
    rtk_proto::UnvalidatedMessage::new(held.annotation.clone(), header.clone(), Vec::new())
        .open_redacted(
            &crate::sequencer::kept_key(ctx, header.statement.space, &held.annotation)?,
            &signer,
            &header.aad()?,
            &held.body,
        )?;
    Ok(())
}

fn restore_history(
    ctx: &mut crate::endpoint::Ctx<'_>,
    history: Vec<BackedUpMessage>,
    expires: Timestamp,
) -> Result<BTreeMap<SpaceId, u64>> {
    let mut restored = BTreeMap::new();
    for held in history {
        let source = held.source;
        let statement = &held.header.statement;
        let sent = held.annotation.statement.delivered_at;
        let ceiling = statement.retention_class.ceiling();
        let until = [
            Some(expires),
            held.until,
            ceiling.map(|c| sent.saturating_add(c)),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(expires);
        if until <= ctx.now
            || !statement.burn_class.triggers.is_none()
            || crate::space::find(ctx.tx, source.space)?.is_some_and(|space| {
                !rtk_retention::policy::timed_class(
                    &space.policy.tightenings,
                    source.seq,
                    statement,
                )
                .triggers
                .is_none()
            })
            || crate::facts::withdrawn(ctx, source.space, source.seq)?
        {
            continue;
        }
        if let Err(outcome) = crate::receive::verdict(verify_history(ctx, &held))? {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Storage,
                "backed-up message refused",
                seq = source.seq,
                outcome
            );
            continue;
        }
        if let Some(attribution) = &held.attribution
            && let Err(outcome) = crate::receive::verdict(crate::delegate::keep_attribution(
                ctx,
                statement,
                attribution,
            ))?
        {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Storage,
                "backed-up attribution refused",
                seq = source.seq,
                outcome
            );
            continue;
        }
        let key = seq_key(source.space, source.seq);
        ctx.tx.put_with_secret(
            HISTORY,
            &key,
            &(until, held.header, held.annotation),
            Some(&held.body),
        )?;
        ctx.tx
            .put(EXPIRY, &expiry_key(until, &key), &(until, key))?;
        *restored.entry(source.space).or_default() += 1;
    }
    Ok(restored)
}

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
        // The same message may have been restored since from a backup that keeps it longer.
        let held: Option<(Timestamp, SignedHeader, SignedAnnotation)> =
            ctx.tx.get(HISTORY, &key)?;
        if held.is_some_and(|(until, ..)| until <= ctx.now) {
            ctx.tx.delete(HISTORY, &key)?;
        }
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
/// Seal what `plan` names: metadata, and only the opted-in history that may be backed up. Says
/// what it holds of every space and why it holds no more.
fn build(
    ctx: &mut crate::endpoint::Ctx<'_>,
    plan: BackupPlan,
    passphrase: Option<&Passphrase>,
    prf: Option<&AeadKey>,
) -> Result<(BackupEnvelope, Vec<SpaceContents>)> {
    let me = ctx.principal()?;
    let record = crate::space::load(ctx.tx, plan.space)?;
    if !record.policy.holds_at(me, "read", ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    let contacts =
        ctx.tx
            .scan_after::<crate::PrincipalFacts>(crate::store::kind::PEER, &[], None, 4097)?;
    if contacts.len() > 4096 {
        return Err(Outcome::Overloaded.into());
    }
    let (consent, _) = crate::ops::consent_config(ctx.tx)?;
    // Claims are bounded per device and space, not per contact. Bound the
    // complete scan by the encoded bytes before allocating the records.
    let bytes: i64 = ctx.tx.raw().query_row(
        "SELECT coalesce(sum(length(value)),0) FROM sdk_records WHERE kind=?1",
        [crate::verification::PEER],
        |row| row.get(0),
    )?;
    if bytes > MAX_PLAINTEXT as i64 {
        return Err(Outcome::Overloaded.into());
    }
    let verification = ctx
        .tx
        .scan::<rtk_kt::ComparisonArtifacts>(crate::verification::PEER, &[])?
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    let records: BTreeMap<_, _> = crate::space::all(ctx.tx)?
        .into_iter()
        .map(|record| (record.space, record))
        .collect();
    let mut metadata = BackupMetadata {
        identity: ctx.identity()?,
        contacts: contacts.into_iter().map(|(_, v)| v).collect(),
        bindings: crate::identity_bindings::export(ctx)?,
        consent_generation: consent.as_ref().map_or(0, |m| m.version),
        consent,
        openings: crate::openings::all(ctx)?,
        blocks: crate::blocks::backup(ctx)?,
        policy_generation: record.policy.generation,
        verification,
        at: ctx.now,
        custody_included: false,
        contents: Vec::new(),
    };
    // The metadata, which says what follows it, is written before the history: leave it room.
    let room = MAX_PLAINTEXT
        .checked_sub(rtk_codec::to_vec(&metadata)?.len() + records.len() * 512)
        .ok_or(SdkError::Outcome(Outcome::Overloaded))?;
    let mut entries = Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT));
    let (mut carried, mut too_big) = (BTreeSet::new(), BTreeSet::new());
    let mut timed = BTreeSet::new();
    for reference in &plan.history {
        let held = counted(ctx.tx, reference.space, reference.seq)?
            .filter(|m| m.reference() == *reference);
        let record = records
            .get(&reference.space)
            .filter(|record| may_back_up(record, me, ctx.now));
        let kept = match (held, record) {
            (Some(held), Some(record))
                if never(&held, record).is_none()
                    && crate::dispatch::retention_gate(ctx, *reference)?.is_ok() =>
            {
                // A body this endpoint kept and cannot return fails the backup; it is not left
                // out of it, as if the message had been excluded.
                let body = crate::receive::held_plaintext(ctx.tx, &held)?;
                let sent = held.annotation.statement.delivered_at;
                let until = crate::space_management::message_envelope(
                    ctx.tx,
                    record,
                    &held.header.statement,
                )?
                .ceiling_at(sent)?;
                let attribution = crate::delegate::attribution_of(ctx, &held.header.statement)?;
                let public = if crate::burn::redacted(ctx.tx, *reference)? {
                    let proof = Signed::sign(
                        Redaction {
                            device: ctx.inner.device,
                            source: *reference,
                            until,
                            digest: rtk_crypto::sha256(&body),
                        },
                        ctx.inner.keys().signing(),
                    )?;
                    rtk_codec::to_vec(&(&held.header, &held.annotation, until, attribution, proof))?
                } else {
                    match attribution {
                        Some(signed) => {
                            rtk_codec::to_vec(&(&held.header, &held.annotation, until, signed))?
                        }
                        None => rtk_codec::to_vec(&(&held.header, &held.annotation, until))?,
                    }
                };
                if crate::store::stored_body(&body)?.has_timed_attachments() {
                    timed.insert(*reference);
                    None
                } else {
                    Some((public, body))
                }
            }
            _ => None,
        };
        match kept {
            Some((public, body)) if entries.len() + public.len() + body.len() + 20 <= room => {
                rtk_codec::write_bytes(&mut entries, &public);
                rtk_codec::write_bytes(&mut entries, &body);
                carried.insert(*reference);
            }
            kept => {
                if kept.is_some() {
                    too_big.insert(*reference);
                }
                rtk_codec::write_bytes(&mut entries, &[]);
            }
        }
    }
    let chosen: BTreeSet<_> = plan.history.iter().copied().collect();
    for record in records.values() {
        let allowed = may_back_up(record, me, ctx.now);
        let full = chosen.len() >= MAX_BACKUP_MESSAGES
            || chosen.iter().filter(|m| m.space == record.space).count() >= MAX_BACKUP_HISTORY;
        let mut messages = 0;
        let mut omitted = BTreeMap::<BackupOmission, u64>::new();
        for seq in 1..=record.cursor.0 {
            let Some(held) = counted(ctx.tx, record.space, rtk_types::Seq(seq))? else {
                continue;
            };
            let reference = held.reference();
            if carried.contains(&reference) {
                messages += 1;
                continue;
            }
            let why = never(&held, record).unwrap_or(if !allowed {
                BackupOmission::NotMember
            } else if timed.contains(&reference) {
                BackupOmission::BurnClass
            } else if too_big.contains(&reference) {
                BackupOmission::SizeLimit
            } else if chosen.contains(&reference) {
                BackupOmission::Gone
            } else if full {
                BackupOmission::SizeLimit
            } else {
                BackupOmission::NotRequested
            });
            *omitted.entry(why).or_default() += 1;
        }
        let copy_generation =
            crate::derivation::last_published(ctx, record.space, me)?.map_or(0, |held| held.cg);
        metadata.contents.push(SpaceContents {
            copy_generation,
            space: record.space,
            name: if record.policy.name.is_empty() {
                record.policy.template.id().to_owned()
            } else {
                record.policy.name.clone()
            },
            messages,
            omitted: omitted.into_iter().collect(),
        });
    }
    let mut output = Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT));
    rtk_codec::write_bytes(&mut output, &rtk_codec::to_vec(&metadata)?);
    output.extend_from_slice(&entries);
    if output.len() > MAX_PLAINTEXT {
        return Err(Outcome::Overloaded.into());
    }
    let cost = rtk_crypto::Argon2Params::chosen(&ctx.bounds()?);
    let envelope = seal_backup(ctx.rng, plan, passphrase, cost, prf, &output)?;
    Ok((envelope, metadata.contents))
}

fn seal_backup(
    rng: &mut dyn rtk_crypto::Rng,
    plan: BackupPlan,
    passphrase: Option<&Passphrase>,
    cost: rtk_crypto::Argon2Params,
    prf: Option<&AeadKey>,
    output: &[u8],
) -> Result<BackupEnvelope> {
    // §7.9. Whatever else opens it, the person's own code always does.
    let recovery = plan.recovery.ok_or(SdkError::Outcome(Outcome::Malformed))?;
    let key = AeadKey::generate(rng);
    let nonce = AeadNonce::random(rng);
    let format = rtk_codec::FormatV1;
    let aad = backup_aad(format, &plan)?;
    let recovery_wrap = Some(rtk_crypto::hpke_seal(
        &recovery,
        b"ratatoskr.endpoint-backup",
        &aad,
        key.expose_secret(),
    )?);
    let passphrase_wrap = passphrase
        .map(|p| rtk_crypto::wrap_with_passphrase(rng, p, cost, &aad, key.expose_secret()))
        .transpose()?;
    let prf_wrap = prf
        .map(|p| {
            let n = AeadNonce::random(rng);
            p.seal(&n, &aad, key.expose_secret())
                .map(|bytes| (n.0, bytes))
        })
        .transpose()?;
    Ok(BackupEnvelope {
        format,
        plan,
        nonce: nonce.0,
        ciphertext: key.seal(&nonce, &aad, output)?,
        recovery_wrap,
        passphrase_wrap,
        prf_wrap,
        backup_code: false,
    })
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
                let (envelope, _) = build(ctx, plan, passphrase.as_deref(), prf.as_deref())?;
                let bytes = rtk_codec::to_vec(&envelope)?;
                ctx.tx.put(DONE, &permit.ext_key.0, &bytes)?;
                ctx.tx.put(
                    EXPIRY,
                    &expiry_key(envelope.plan.expires, &permit.ext_key.0),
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
