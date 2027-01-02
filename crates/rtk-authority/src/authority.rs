use crate::{
    Error, Result,
    error::{denied, missing, overloaded},
    persistence::{Database, Transaction, key},
};
use rtk_crypto::{ComputePool, KeyClass, KeyStore, Rng, StatementClass, VerifyingKey};
use rtk_identity::{
    DeviceSetChange, EnrollmentMode, EnrollmentProof, EnrollmentTicket, EnrollmentTicketId,
    EnrollmentToken, IdentityAuthorityKeyCertificate, OrgRoot, TicketIssuer,
};
use rtk_proto::{
    Admitter, ControllerSet, DeviceCertificate, PrincipalCredential, PrincipalKind, Signed,
    Statement,
};
use rtk_store::{JournalApplier, JournalStore, SequencerLease};
use rtk_types::{
    ClientClass, DeviceId, DurationMs, KeyCustody, OrgId, Outcome, PrincipalId, Timestamp,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeSet, sync::Arc};

/// A private page of current organization membership (§13.9).
#[derive(Clone, Serialize, Deserialize)]
pub struct MemberQuery {
    pub from: u64,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct MemberPage {
    pub members: Vec<Member>,
    /// Whoever no longer belongs to the organization, for the line of descent of those who do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub former: Vec<Former>,
    pub next: Option<u64>,
}
/// A member that was revoked.
#[derive(Clone, Serialize, Deserialize)]
pub struct Former {
    pub principal: PrincipalId,
    pub agent_of: Option<PrincipalId>,
}
/// What the operator does about tickets nobody used yet (§4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketAction {
    List,
    Withdraw(EnrollmentTicketId),
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Member {
    pub principal: PrincipalId,
    pub kind: PrincipalKind,
    pub handle: Option<String>,
    /// The member that added this agent (§4.2).
    pub agent_of: Option<PrincipalId>,
    /// Since when it is on probation (§13.3). `rtkd org-root end-probation` ends that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probation_since: Option<Timestamp>,
    pub added_at: Timestamp,
    pub devices: Vec<DeviceId>,
}

/// End the probation of one member (§13.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndProbation {
    pub principal: PrincipalId,
}

/// Root-certified namespace and the exact operator keys authorized to manage this authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgConfiguration {
    /// Root-signed monotonic configuration version, including routine authority-key rotation.
    pub version: u64,
    pub org: OrgId,
    pub namespace: String,
    pub operators: Vec<VerifyingKey>,
    /// Broker keys permitted to consume the private replication feed.
    pub feed_readers: Vec<VerifyingKey>,
    pub security_owners: Vec<PrincipalId>,
    /// Offline org recovery controller, provisioned separately from agent hosts.
    pub org_recovery_controller: VerifyingKey,
    /// Number of distinct configured operators attesting the out-of-band re-identification.
    pub reidentification_threshold: u8,
    pub authority: IdentityAuthorityKeyCertificate,
    pub kt_vrf: rtk_kt::VrfPublicKey,
    pub kt_log: rtk_kt::TransparencyPublicKey,
}
impl Statement for OrgConfiguration {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.configuration", KeyClass::OrgRoot)
    }
}

/// A scoped, expiring operator authorization. The action is covered by the signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorCommand<T> {
    pub org: OrgId,
    pub signer: VerifyingKey,
    pub nonce: [u8; 16],
    pub issued_at: Timestamp,
    pub expiry: Timestamp,
    pub action: T,
}
impl<T: Serialize> Statement for OperatorCommand<T> {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.operator-command", KeyClass::Controller)
    }
}

/// Immutable ticket-bound credential fields reviewed by the admitting party.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentPlan {
    /// For a federated principal, the public nonce used in PrincipalCredential::id_for_home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_nonce: Option<[u8; 16]>,
    pub principal: PrincipalId,
    pub kind: PrincipalKind,
    /// Absent on a human invitation; the first device supplies its own keys in the ceremony.
    pub controllers: Option<ControllerSet>,
    pub client_class: ClientClass,
    pub key_custody: KeyCustody,
    pub credential_expiry: Timestamp,
    pub recovery_key: Option<VerifyingKey>,
}
impl EnrollmentPlan {
    /// Whether a device without a screen of its own may enroll as this: an agent, or a service
    /// that tells every member who operates it, as a bridge does (§4.2, §17.6).
    pub fn is_headless(&self) -> bool {
        match self.kind {
            PrincipalKind::Agent => true,
            PrincipalKind::Service => matches!(self.key_custody, KeyCustody::OperatedBy(_)),
            _ => false,
        }
    }
}
/// Public first-device decision. The recovery secret stays on the enrolling device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanEnrollment {
    pub ticket: EnrollmentTicketId,
    pub certificate: Signed<DeviceCertificate>,
    pub working_controller: VerifyingKey,
    pub recovery_controller: VerifyingKey,
    pub recovery_key: VerifyingKey,
    pub credential_expiry: Timestamp,
}
impl Statement for HumanEnrollment {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.human-enrollment", KeyClass::Device)
    }
}
impl HumanEnrollment {
    pub fn render(&self) -> String {
        let hex = |key: VerifyingKey| -> String {
            key.to_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        };
        format!(
            "Enroll human {} with device {} (key {}), client {}, custody {}, issued at {}, credential expiry {}. Working controller {}; offline controller {}; recovery signer {}. These keys were generated on your first device. Recovery codes are bearer secrets and can be phished. Losing all devices and recovery material makes your encrypted content unrecoverable; re-identification creates a new identity without continuity.",
            self.certificate.statement.principal,
            self.certificate.statement.device,
            hex(self.certificate.statement.device_key),
            self.certificate.statement.client_class,
            self.certificate.statement.key_custody,
            self.certificate.statement.issued_at.as_millis(),
            self.credential_expiry.as_millis(),
            hex(self.working_controller),
            hex(self.recovery_controller),
            hex(self.recovery_key)
        )
    }
    pub fn proposal(&self, ticket: &EnrollmentTicket) -> Result<rtk_proto::Proposal> {
        if self.ticket != ticket.id {
            return Err(denied());
        }
        let digest =
            rtk_proto::tagged_digest("ratatoskr.authority.human-enrollment-proposal", self)?;
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(rtk_proto::Proposal {
            id: rtk_types::ProposalId::from_bytes(id),
            principal: self.certificate.statement.principal,
            class: rtk_proto::CeremonyClass::FirstDeviceEnrollment,
            decision: crate::persistence::encode(self)?,
            created_at: self.certificate.statement.issued_at,
            expiry: ticket.expiry.min(
                self.certificate
                    .statement
                    .issued_at
                    .saturating_add(crate::DEVICE_CODE_LIFETIME),
            ),
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueTicket {
    pub admitting_device: Option<DeviceId>,
    pub plan: EnrollmentPlan,
    pub mode: EnrollmentMode,
    pub lifetime: DurationMs,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentTicketRequest {
    pub parent: PrincipalId,
    pub device: DeviceId,
    pub nonce: [u8; 16],
    pub expiry: Timestamp,
    pub request: IssueTicket,
}
impl Statement for ParentTicketRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.parent-ticket", KeyClass::Device)
    }
}
/// The token intentionally has no Debug or serialization; transports must handle it as a secret.
pub struct IssuedTicket {
    pub ticket: EnrollmentTicket,
    pub token: EnrollmentToken,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct TicketRecord {
    pub admitting_device: Option<DeviceId>,
    pub ticket: EnrollmentTicket,
    pub plan: EnrollmentPlan,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentResult {
    pub credential: Signed<PrincipalCredential>,
    pub certificate: Signed<DeviceCertificate>,
    pub admitted_by_label: Option<String>,
}
/// When this authority last renewed a principal's credential.
const RENEWED_AT: &str = "credential-renewed-at";

/// Authoritative state, retaining signed admission evidence and revocation tombstones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRecord {
    pub authority_certificate: IdentityAuthorityKeyCertificate,
    pub enrollment: EnrollmentResult,
    pub recovery_key: Option<VerifyingKey>,
    pub revoked: bool,
    pub revoked_devices: BTreeSet<DeviceId>,
    pub reissued_from: Option<PrincipalId>,
    pub high_risk_withheld_until: Option<Timestamp>,
    /// Signed device admissions, including subsequently revoked devices.
    pub devices: Vec<Signed<DeviceCertificate>>,
    /// Evidence for each non-initial admission, indexed by the immutable device ID.
    pub proofs: std::collections::BTreeMap<DeviceId, rtk_identity::DeviceProof>,
    /// The first device's word for the first recovery signer, once it sent it (§4.6).
    #[serde(default)]
    pub recovery_binding: Option<Signed<rtk_identity::RecoveryBinding>>,
    /// Every recovery done here, in order. `recovery_key` is the signer the last one left.
    #[serde(default)]
    pub recoveries: Vec<Recovery>,
}
/// One use of a recovery code: it is spent by it (§4.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recovery {
    /// The recovery signer that admitted the device.
    pub signer: VerifyingKey,
    /// The device it admitted.
    pub certificate: Signed<DeviceCertificate>,
    /// The rotation that spent the code.
    pub rotation: Signed<rtk_identity::RecoveryKeyRotation>,
    /// The device's signature over the rotation.
    pub device_signature: rtk_crypto::Signature,
    /// The device's announcement, for the journal its principal's devices read. A recovery this
    /// authority took over from another was announced there.
    pub announcement: Option<Signed<rtk_identity::RecoveryAnnouncement>>,
    /// The controllers it brings, which go to that journal with the announcement (§12.9).
    #[serde(default)]
    pub controllers: Option<rtk_identity::RecoveredControllers>,
}
impl PrincipalRecord {
    fn require_room(&self, by: Admitter) -> Result<()> {
        let admissions = self.devices.iter().map(|c| c.statement.admitted_by);
        rtk_identity::history::check_devices(admissions.chain([by]))?;
        Ok(())
    }

    /// The recovery signer the device set began with.
    pub fn first_recovery_key(&self) -> Option<VerifyingKey> {
        self.recovery_binding
            .as_ref()
            .map(|binding| binding.statement.key)
            .or_else(|| self.recoveries.first().map(|recovery| recovery.signer))
            .or(self.recovery_key)
    }

    /// The latest date a change to this principal's device set may carry at `now`. Its device dates
    /// a change after everything in the history, and a clock that ran ahead may have written that.
    /// Any later date is refused, so nobody signs a change that only begins to count in years.
    pub(crate) fn latest_change(&self, now: Timestamp) -> Timestamp {
        // The devices' clocks and this one differ by a little.
        const SKEW: DurationMs = DurationMs::from_mins(1);
        self.devices
            .iter()
            .map(|device| device.statement.issued_at)
            .chain(
                self.recovery_binding
                    .iter()
                    .map(|binding| binding.statement.bound_at),
            )
            .chain(
                self.recoveries
                    .iter()
                    .map(|recovery| recovery.rotation.statement.rotated_at),
            )
            .fold(now, Timestamp::max)
            .saturating_add(SKEW)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorityNotification {
    Enrolled(Box<EnrollmentResult>),
    DeviceAdded(Box<Signed<DeviceCertificate>>),
    HandleChanged(crate::HandleEvent),
    Reidentified(crate::ReissueNotice),
}
/// Cursor pages advance even across journal entries containing no public notifications.
/// Broker fanout persists `next_cursor` only after applying the complete page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityFeed {
    pub next_cursor: u64,
    pub events: Vec<(u64, rtk_proto::AuthorityEvent)>,
    pub notifications: Vec<(u64, AuthorityNotification)>,
}
pub use rtk_identity::DeviceAdmissionProof;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityFeedRequest {
    pub reader: VerifyingKey,
    pub from: u64,
    pub max: usize,
    pub expiry: Timestamp,
}
impl Statement for AuthorityFeedRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.replication-feed", KeyClass::Broker)
    }
}

/// Opaque broker-derived identity for a requester. The broker must derive
/// this from its connection/session state; it is never supplied in the request body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequesterKey([u8; 32]);
impl RequesterKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// Each operation has independent bounded capacity. OPAQUE account counters live
// separately from these requester and authenticated-write buckets.
#[derive(Clone, Copy)]
pub(crate) enum RateTable {
    DeviceCode,
    CodeProbe,
    Handle,
    DeviceKt,
    #[cfg(feature = "opaque")]
    OpaqueBackupRequester,
    #[cfg(feature = "opaque")]
    OpaqueBridgeRequester,
    #[cfg(feature = "opaque")]
    OpaqueGatewayRequester,
    #[cfg(feature = "opaque")]
    OpaqueWrite,
}
type RateBuckets = std::collections::BTreeMap<[u8; 32], (Timestamp, u32)>;
/// One org authority. Storage types are the repository's existing backend seam.
pub struct Authority<P, J, K> {
    pub(crate) trace: std::sync::OnceLock<Arc<dyn rtk_env::TraceSink>>,
    pub(crate) db: Database<P, J>,
    pub(crate) config: OrgConfiguration,
    configuration_signature: rtk_crypto::Signature,
    restore_status: rtk_store::RestoreDecision,
    pub(crate) root: OrgRoot,
    pub(crate) keys: Arc<K>,
    pub(crate) authority_key: String,
    agent_tickets: rtk_identity::AgentTicketRules,
    pub(crate) objection_window: DurationMs,
    pub(crate) clock: Arc<dyn rtk_env::Clock>,
    pub(crate) compute: Arc<ComputePool>,
    pub(crate) pending_devices:
        tokio::sync::Mutex<std::collections::BTreeMap<[u8; 16], crate::device_code::PendingDevice>>,
    #[cfg(feature = "opaque")]
    pub(crate) opaque_guesses: [tokio::sync::Mutex<Vec<(Timestamp, u32)>>; 3],
    pub(crate) rates: [tokio::sync::Mutex<RateBuckets>; 8],
    pub(crate) kt_seeds: (zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>),
    pub(crate) kt_cache: Arc<std::sync::Mutex<Option<crate::transparency::CachedLog>>>,
    pub(crate) kt_guard: Arc<tokio::sync::Mutex<()>>,
    pub(crate) writer_guard: Arc<tokio::sync::Mutex<()>>,
    pub(crate) approval_signer: crate::approval::ApprovalSource,
    pub(crate) verifier_keys: Option<Arc<K>>,
    pub(crate) verifier_guard: tokio::sync::Mutex<()>,
}
impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    /// Startup replays committed work before serving. The caller must have granted `lease` in
    /// the journal; this handler never elects itself. The assembler supplies restore detection
    /// and its last authenticated witness/mirror head. LocalOnly journals cannot resume a
    /// restored authority. Root signatures bind the DNS namespace.
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        primary: Arc<P>,
        journal: Arc<J>,
        lease: SequencerLease,
        configuration: Signed<OrgConfiguration>,
        root: OrgRoot,
        keys: Arc<K>,
        authority_key: String,
        clock: Arc<dyn rtk_env::Clock>,
        compute: Arc<ComputePool>,
        kt_seeds: (zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>),
        restored: bool,
        last_verified_journal_head: Option<rtk_store::JournalHead>,
    ) -> Result<Self> {
        configuration.verify(&root.key())?;
        let configuration_signature = configuration.signature;
        let config = configuration.statement;
        config.authority.verify(&root, clock.now())?;
        if config.org != root.org()
            || config.authority.org != config.org
            || config.operators.is_empty()
            || config.reidentification_threshold == 0
            || usize::from(config.reidentification_threshold)
                > config
                    .operators
                    .iter()
                    .map(|key| key.to_bytes())
                    .collect::<BTreeSet<_>>()
                    .len()
        {
            return Err(denied());
        }
        let normalized =
            rtk_identity::normalize_handle(&format!("namespace@{}", config.namespace))?;
        if normalized.org != config.namespace {
            return Err(denied());
        }
        let store = keys.clone();
        let name = authority_key.clone();
        let signer = compute
            .submit(move || store.signing_key(&name))?
            .await??
            .ok_or_else(missing)?;
        if signer.class() != KeyClass::IdentityAuthority
            || signer.verifying_key() != config.authority.key
        {
            return Err(denied());
        }
        let vrf = rtk_kt::VrfKey::from_secret(&kt_seeds.0).public_key();
        let log = rtk_kt::TransparencySigningKey::from_seed(
            format!("rtk.{}/kt/1", config.namespace),
            rtk_kt::NoteRole::Log,
            &kt_seeds.1,
        )?
        .public_key();
        if vrf != config.kt_vrf || log != config.kt_log {
            return Err(denied());
        }
        let scope = rtk_store::Scope::Org(config.org);
        let applied = primary
            .applied_head(rtk_store::JournalKind::Authority, scope)
            .await?;
        let health = rtk_store::inspect_journal(
            journal.as_ref(),
            scope,
            applied.position,
            last_verified_journal_head,
        )
        .await;
        let qualification = journal.qualification();
        // This role owns only the authority journal. Use the shared decision and retain its
        // authority failures, rather than asserting health for an evidence journal we do not own.
        let mut restore_status =
            rtk_store::decide_restore(&health, &health, qualification, qualification, vec![]);
        if let rtk_store::RestoreDecision::FailClosed { failures, .. } = &mut restore_status {
            failures.retain(|(kind, _)| *kind == rtk_store::JournalKind::Authority);
        }
        if restored
            && last_verified_journal_head.is_none()
            && matches!(restore_status, rtk_store::RestoreDecision::Serve)
        {
            restore_status = rtk_store::RestoreDecision::FailClosed {
                failures: vec![(
                    rtk_store::JournalKind::Authority,
                    rtk_store::RestoreFailure::BehindWitness,
                )],
                evidence_gaps: vec![],
            };
        }
        let fail_closed = !health.complete()
            || (restored && !matches!(restore_status, rtk_store::RestoreDecision::Serve));
        let db = Database::open(primary, journal, config.org, lease, fail_closed).await?;
        let configuration_key = key("configuration", &())?;
        let mut tx = if fail_closed {
            None
        } else {
            Some(db.begin().await?)
        };
        let prior = db.read::<OrgConfiguration>(configuration_key).await?;
        if let Some(old) = &prior
            && *old != config
            && (config.version <= old.version
                || old.org != config.org
                || old.namespace != config.namespace
                || old.kt_vrf != config.kt_vrf
                || old.kt_log != config.kt_log
                // Only a certificate that has not begun is followed by one from before it: a clock
                // that ran ahead made it (§4.1).
                || config.authority.issued_at < old.authority.issued_at.min(clock.now()))
        {
            return Err(denied());
        }
        if prior.as_ref() != Some(&config)
            && let Some(mut tx) = tx.take()
        {
            tx.changes
                .push(db.change(configuration_key, &config).await?);
            db.commit(tx).await?;
        }
        let authority = Self {
            trace: Default::default(),
            db,
            restore_status,
            config,
            configuration_signature,
            root,
            approval_signer: crate::approval::ApprovalSource::Unconfigured,
            verifier_keys: None,
            keys,
            authority_key,
            agent_tickets: Default::default(),
            objection_window: rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
            clock,
            compute,
            kt_seeds,
            kt_cache: Arc::new(std::sync::Mutex::new(None)),
            kt_guard: Arc::new(tokio::sync::Mutex::new(())),
            writer_guard: Arc::new(tokio::sync::Mutex::new(())),
            verifier_guard: tokio::sync::Mutex::new(()),
            #[cfg(feature = "opaque")]
            opaque_guesses: std::array::from_fn(|_| {
                tokio::sync::Mutex::new(vec![(Timestamp::from_millis(0), 0); 4096])
            }),
            rates: std::array::from_fn(|_| tokio::sync::Mutex::new(Default::default())),
            pending_devices: tokio::sync::Mutex::new(Default::default()),
        };
        #[cfg(feature = "opaque")]
        if !authority.is_fail_closed() {
            authority.finish_retirement().await?;
        }
        Ok(authority)
    }
    /// Hold the authority to the deployment's security bounds: the objection window of the
    /// credentials it issues and renews from now on (§3.9).
    pub fn held_to(mut self, bounds: rtk_types::SecurityBounds) -> Self {
        self.objection_window = bounds.controller_objection_window();
        self
    }
    pub fn with_agent_tickets(mut self, rules: rtk_identity::AgentTicketRules) -> Self {
        self.agent_tickets = rules;
        self
    }
    pub fn configuration(&self) -> &OrgConfiguration {
        &self.config
    }
    pub fn signed_configuration(&self) -> Signed<OrgConfiguration> {
        Signed {
            statement: self.config.clone(),
            signature: self.configuration_signature,
        }
    }
    /// Whether this startup permits only authenticated cursor reads.
    pub fn is_fail_closed(&self) -> bool {
        self.db.fail_closed
    }
    /// Qualification for restoration, including the LocalOnly label on ordinary development startup.
    pub fn restore_status(&self) -> &rtk_store::RestoreDecision {
        &self.restore_status
    }
    pub fn journal_qualification(&self) -> rtk_store::Qualification {
        self.db.journal.qualification()
    }
    /// Start an in-process journal write after acquiring the single FIFO writer gate.
    pub(crate) async fn begin_write(&self) -> Result<Transaction> {
        let guard = self.writer_guard.clone().lock_owned().await;
        let mut tx = self.db.begin().await?;
        tx.writer_guard = Some(guard);
        Ok(tx)
    }
    pub async fn journal_head(&self) -> Result<rtk_store::JournalHead> {
        Ok(self.db.journal.head(self.db.scope).await?)
    }
    pub(crate) async fn sign<T: Statement + Send + 'static>(&self, value: T) -> Result<Signed<T>> {
        if self
            .db
            .read::<OrgConfiguration>(key("configuration", &())?)
            .await?
            .as_ref()
            != Some(&self.config)
        {
            return Err(Error::Refused(Outcome::PolicyInputStale));
        }
        self.config.authority.verify(&self.root, self.clock.now())?;
        let keys = self.keys.clone();
        let name = self.authority_key.clone();
        self.compute
            .submit(move || {
                let signing = keys.signing_key(&name)?.ok_or_else(missing)?;
                Ok(Signed::sign(value, &signing)?)
            })?
            .await?
    }
    pub(crate) async fn verify_operator<
        T: Serialize + DeserializeOwned + Clone + Send + 'static,
    >(
        &self,
        command: &Signed<OperatorCommand<T>>,
    ) -> Result<()> {
        let c = &command.statement;
        if self
            .db
            .read::<OrgConfiguration>(key("configuration", &())?)
            .await?
            .as_ref()
            != Some(&self.config)
        {
            return Err(Error::Refused(Outcome::PolicyInputStale));
        }
        let now = self.clock.now();
        if c.org != self.config.org
            || !self.config.operators.contains(&c.signer)
            || c.issued_at.is_ahead_of(now)
            || c.expiry <= now
            || c.expiry <= c.issued_at
            || c.expiry.saturating_since(c.issued_at) > DurationMs::from_hours(1)
        {
            return Err(denied());
        }
        let owned = command.clone();
        self.compute
            .submit(move || owned.verify(&owned.statement.signer).map(|_| ()))?
            .await??;
        Ok(())
    }
    pub(crate) async fn operator<T: Serialize + DeserializeOwned + Clone + Send + 'static>(
        &self,
        command: &Signed<OperatorCommand<T>>,
        tx: &mut Transaction,
    ) -> Result<T> {
        self.verify_operator(command).await?;
        let c = &command.statement;
        let nonce = key("operator-nonce", &(c.signer, c.nonce))?;
        if self.db.raw(nonce).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        tx.changes.push(
            self.db
                .change(
                    nonce,
                    &rtk_proto::tagged_digest("operator-command", command)?,
                )
                .await?,
        );
        Ok(c.action.clone())
    }
    pub(crate) fn validate_plan(&self, plan: &EnrollmentPlan) -> Result<()> {
        if plan.home_nonce.is_some_and(|nonce| {
            plan.principal != PrincipalCredential::id_for_home(self.config.org, nonce)
        }) || plan.credential_expiry <= self.clock.now()
            || plan.credential_expiry > self.config.authority.expiry
        {
            return Err(denied());
        }
        let Some(controllers) = &plan.controllers else {
            return if plan.kind == PrincipalKind::Human && plan.recovery_key.is_none() {
                Ok(())
            } else {
                Err(denied())
            };
        };
        let unique = controllers
            .keys()
            .iter()
            .map(|k| k.id())
            .collect::<std::result::Result<BTreeSet<_>, _>>()?;
        if unique.len() != controllers.keys().len() {
            return Err(denied());
        }
        Ok(())
    }
    /// Administrator-only membership, in enrollment order (§13.9). Advance
    /// across unrelated journal pages too. Expelled principals are not members.
    pub async fn members(
        &self,
        command: Signed<OperatorCommand<MemberQuery>>,
    ) -> Result<MemberPage> {
        self.db.sync().await?;
        self.verify_operator(&command).await?;
        let from = command.statement.action.from.max(1);
        let page = self.db.notifications(from, 128).await?;
        let (mut members, mut former) = (Vec::new(), Vec::new());
        for (_, notice) in page.notifications {
            if let AuthorityNotification::Enrolled(result) = notice {
                let principal = result.credential.statement.principal_id;
                let record = self.principal(principal).await?;
                let credential = record.enrollment.credential.statement;
                if record.revoked {
                    former.push(Former {
                        principal,
                        agent_of: credential.agent_of,
                    });
                } else {
                    members.push(Member {
                        principal,
                        kind: credential.kind,
                        handle: credential.handle,
                        agent_of: credential.agent_of,
                        probation_since: self.on_probation(principal).await?,
                        added_at: credential.issued_at,
                        devices: record
                            .devices
                            .iter()
                            .map(|c| c.statement.device)
                            .filter(|d| !record.revoked_devices.contains(d))
                            .collect(),
                    });
                }
            }
        }
        Ok(MemberPage {
            members,
            former,
            next: (page.next_cursor > from).then_some(page.next_cursor),
        })
    }

    pub async fn issue_ticket(
        &self,
        command: Signed<OperatorCommand<IssueTicket>>,
        rng: &mut dyn Rng,
    ) -> Result<IssuedTicket> {
        let mut tx = self.begin_write().await?;
        let request = self.operator(&command, &mut tx).await?;
        if !matches!(
            request.mode,
            EnrollmentMode::AgentTicket
                | EnrollmentMode::OrgManaged
                | EnrollmentMode::HumanFirstDevice
        ) {
            return Err(denied());
        }
        self.validate_plan(&request.plan)?;
        if request.mode == EnrollmentMode::OrgManaged {
            self.validate_org_managed_plan(&request.plan).await?;
        }
        if self
            .db
            .raw(key("reissue", &request.plan.principal)?)
            .await?
            .is_some()
        {
            return Err(denied());
        }
        if request.mode == EnrollmentMode::HumanFirstDevice
            && (request.plan.controllers.is_some() || request.plan.recovery_key.is_some())
        {
            return Err(denied());
        }
        if request.mode == EnrollmentMode::OrgManaged
            && !matches!(
                request.plan.kind,
                PrincipalKind::Agent | PrincipalKind::Service
            )
        {
            return Err(denied());
        }
        if (request.mode == EnrollmentMode::HumanFirstDevice)
            != (request.plan.kind == PrincipalKind::Human)
        {
            return Err(denied());
        }
        let (ticket, token) = EnrollmentTicket::issue(
            TicketIssuer::Org(self.config.org),
            self.config.org,
            Some(request.plan.principal),
            request.mode,
            self.clock.now(),
            request.lifetime,
            rng,
        )?;
        let admitting_device = if request.mode == EnrollmentMode::AgentTicket {
            let device = request.admitting_device.ok_or_else(denied)?;
            self.active_device(device).await?;
            Some(device)
        } else {
            if request.admitting_device.is_some() {
                return Err(denied());
            }
            None
        };
        let record = TicketRecord {
            admitting_device,
            ticket,
            plan: request.plan,
        };
        let record_key = key("ticket", &record.ticket.id)?;
        if self.db.raw(record_key).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        tx.changes.push(self.db.change(record_key, &record).await?);
        self.list_open(&record.ticket, &mut tx).await?;
        self.db.commit(tx).await?;
        Ok(IssuedTicket {
            ticket: record.ticket,
            token,
        })
    }
    /// Under the writer fence: list `ticket` among those its operator can still withdraw.
    async fn list_open(&self, ticket: &EnrollmentTicket, tx: &mut Transaction) -> Result<()> {
        let listed = key("open-tickets", &())?;
        let now = self.clock.now();
        let mut open: Vec<(Timestamp, EnrollmentTicketId)> =
            self.db.read(listed).await?.unwrap_or_default();
        open.retain(|(expires, _)| *expires > now);
        open.push((ticket.expiry, ticket.id));
        tx.changes.push(self.db.change(listed, &open).await?);
        Ok(())
    }

    /// Whose agent a ticket makes, and the device that asked for it or is to admit the agent.
    async fn asked_for(&self, record: &TicketRecord) -> Result<Option<(PrincipalId, DeviceId)>> {
        let asked: Option<(PrincipalId, DeviceId, bool)> = self
            .db
            .read(key("agent-parent", &record.ticket.id)?)
            .await?;
        if let Some((parent, device, _)) = asked {
            return Ok(Some((parent, device)));
        }
        let Some(device) = record.admitting_device else {
            return Ok(None);
        };
        let parent: Option<PrincipalId> = self.db.read(key("device", &device)?).await?;
        Ok(parent.map(|parent| (parent, device)))
    }

    /// Every ticket that is still open, in the order they were issued.
    async fn all_open(&self) -> Result<Vec<rtk_identity::OpenTicket>> {
        let now = self.clock.now();
        let listed: Vec<(Timestamp, EnrollmentTicketId)> = self
            .db
            .read(key("open-tickets", &())?)
            .await?
            .unwrap_or_default();
        let mut open = Vec::new();
        for (_, id) in listed {
            let Some(record) = self.db.read::<TicketRecord>(key("ticket", &id)?).await? else {
                continue;
            };
            let ticket = &record.ticket;
            if ticket.is_used() || ticket.expiry <= now {
                continue;
            }
            let asked = self.asked_for(&record).await?;
            let stands = match &asked {
                Some((parent, device)) => match self.current_parent(*parent, *device).await {
                    Ok(_) => true,
                    Err(Error::Refused(_)) => false,
                    Err(error) => return Err(error),
                },
                None => true,
            };
            open.push(rtk_identity::OpenTicket {
                id,
                mode: ticket.mode,
                parent: asked.map(|(parent, _)| parent),
                issued_at: ticket.issued_at,
                expires: ticket.expiry,
                stands,
            });
        }
        Ok(open)
    }

    /// Whether `id` is `parent`, or came in through it over any number of generations, whoever
    /// still belongs to the organization.
    async fn came_through(&self, parent: PrincipalId, mut id: PrincipalId) -> Result<bool> {
        let mut seen = BTreeSet::new();
        while id != parent {
            let record = self.principal(id).await?;
            match record.enrollment.credential.statement.agent_of {
                Some(next) if seen.insert(id) => id = next,
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Under the writer fence: nobody can use the ticket `id` any more. Returns who already had.
    async fn withdraw(
        &self,
        id: EnrollmentTicketId,
        tx: &mut Transaction,
    ) -> Result<Option<PrincipalId>> {
        let at = key("ticket", &id)?;
        let mut record: TicketRecord = self.db.read(at).await?.ok_or_else(missing)?;
        if record.ticket.is_used() {
            return Ok(Some(record.plan.principal));
        }
        let now = self.clock.now();
        record.ticket.expiry = record.ticket.expiry.min(now);
        tx.changes.push(self.db.change(at, &record).await?);
        Ok(None)
    }

    /// The operator reads which tickets nobody used yet, and withdraws one (§4.2).
    pub async fn operate_tickets(
        &self,
        command: Signed<OperatorCommand<TicketAction>>,
    ) -> Result<rtk_identity::OpenTickets> {
        let mut used_by = None;
        if command.statement.action == TicketAction::List {
            self.verify_operator(&command).await?;
        } else {
            let mut tx = self.begin_write().await?;
            if let TicketAction::Withdraw(id) = self.operator(&command, &mut tx).await? {
                used_by = self.withdraw(id, &mut tx).await?;
            }
            self.db.commit(tx).await?;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Operator,
                "the operator withdrew an invitation",
                used = used_by.is_some()
            );
        }
        Ok(rtk_identity::OpenTickets {
            open: self.all_open().await?,
            used_by,
        })
    }

    /// Answer a member about the tickets for its agents and theirs, and end the one it names. It
    /// learns nothing of any other.
    pub async fn member_tickets(
        &self,
        request: Signed<rtk_identity::OpenTicketsRequest>,
    ) -> Result<rtk_identity::OpenTickets> {
        let asked = &request.statement;
        let mut tx = self.begin_write().await?;
        request.verify(&self.active_device(asked.device).await?)?;
        if self
            .db
            .read::<PrincipalId>(key("device", &asked.device)?)
            .await?
            != Some(asked.parent)
        {
            return Err(denied());
        }
        if !asked.is_fresh(self.clock.now()) {
            return Err(Error::Refused(Outcome::PolicyInputStale));
        }
        let mut used_by = None;
        if let Some(id) = asked.withdraw {
            let record: TicketRecord = self
                .db
                .read(key("ticket", &id)?)
                .await?
                .ok_or_else(missing)?;
            let (parent, _) = self.asked_for(&record).await?.ok_or_else(missing)?;
            if !self.came_through(asked.parent, parent).await? {
                return Err(missing());
            }
            used_by = self.withdraw(id, &mut tx).await?;
            self.db.commit(tx).await?;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Operator,
                "a member withdrew an invitation for an agent",
                principal = asked.parent,
                device = asked.device,
                used = used_by.is_some()
            );
        }
        let mut open = Vec::new();
        for ticket in self.all_open().await? {
            if let Some(parent) = ticket.parent
                && self.came_through(asked.parent, parent).await?
            {
                open.push(ticket);
            }
        }
        Ok(rtk_identity::OpenTickets { open, used_by })
    }

    // Under the writer fence. An invitation consumes a place until redemption or expiry.
    // The membership feed identifies descendants, including those admitted by device code.
    async fn reserve_agent(
        &self,
        parent: &PrincipalCredential,
        ticket: &EnrollmentTicket,
        tx: &mut Transaction,
    ) -> Result<std::result::Result<(), rtk_identity::AgentTicketRefusal>> {
        if let Err(reason) = self.agent_tickets.permits(parent) {
            return Ok(Err(reason));
        }
        let now = self.clock.now();
        let mut families = rtk_identity::AgentFamilies::default();
        let mut from = 1;
        loop {
            let page = self.db.notifications(from, 128).await?;
            for (_, notice) in page.notifications {
                if let AuthorityNotification::Enrolled(enrollment) = notice
                    && enrollment.credential.statement.agent_of.is_some()
                {
                    let id = enrollment.credential.statement.principal_id;
                    let record: PrincipalRecord = self
                        .db
                        .read(key("principal", &id)?)
                        .await?
                        .ok_or_else(missing)?;
                    let member = &record.enrollment.credential.statement;
                    let active = !record.revoked && member.expiry > now;
                    families.record(member, active.then_some(member.issued_at));
                }
            }
            if page.next_cursor <= from {
                break;
            }
            from = page.next_cursor;
        }
        let family = families.root(parent.principal_id);
        let issued = key("agent-tickets", &family)?;
        let held: Vec<(Timestamp, EnrollmentTicketId)> =
            self.db.read(issued).await?.unwrap_or_default();
        let (mut today, mut unused) = (0, 0);
        let day = DurationMs::from_days(1);
        let mut keep = Vec::new();
        for (date, id) in held {
            let recent = date.saturating_add(day) > now;
            let prior: TicketRecord = self
                .db
                .read(key("ticket", &id)?)
                .await?
                .ok_or_else(missing)?;
            let pending = prior.ticket.expiry > now && !prior.ticket.is_used();
            today += usize::from(recent);
            unused += usize::from(pending);
            if recent || pending {
                keep.push((date, id));
            }
        }
        let live = families.live(family).count();
        if let Err(reason) = self.agent_tickets.capacity(today, unused, live) {
            return Ok(Err(reason));
        }
        keep.push((ticket.issued_at, ticket.id));
        tx.changes.push(self.db.change(issued, &keep).await?);
        Ok(Ok(()))
    }

    /// §4.2. The parent's signed request names the key that can open the invitation.
    pub async fn issue_agent_ticket(
        &self,
        request: Signed<rtk_identity::AgentTicketRequest>,
        rng: &mut dyn Rng,
    ) -> Result<std::result::Result<rtk_identity::TicketGrant, rtk_identity::AgentTicketRefusal>>
    {
        let r = &request.statement;
        request.verify(&self.active_device(r.device).await?)?;
        if self
            .db
            .read::<PrincipalId>(key("device", &r.device)?)
            .await?
            != Some(r.parent)
        {
            return Err(denied());
        }
        self.require_high_risk_identity(r.parent).await?;
        self.charge_device_write(r.device).await?;
        let mut tx = self.begin_write().await?;
        request.verify(&self.active_device(r.device).await?)?;
        let parent = self.current_parent(r.parent, r.device).await?;
        let now = self.clock.now();
        if !r.is_fresh(now) {
            return Err(Error::Refused(Outcome::PolicyInputStale));
        }
        let nonce = key("agent-recipient", &(r.parent, r.recipient))?;
        if self.db.raw(nonce).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        let (mut ticket, token) = EnrollmentTicket::issue(
            TicketIssuer::Principal(r.parent),
            self.config.org,
            None,
            EnrollmentMode::AgentTicket,
            now,
            rtk_types::defaults::TICKET_LIFETIME,
            rng,
        )?;
        let mut opening = [0; 16];
        rng.fill_bytes(&mut opening);
        let principal = PrincipalCredential::id_for_home(self.config.org, opening);
        ticket.principal = Some(principal);
        if let Err(reason) = self.reserve_agent(&parent, &ticket, &mut tx).await? {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Operator,
                "family cannot add another agent",
                parent = r.parent,
                outcome = rtk_types::HasOutcome::outcome(&reason)
            );
            return Ok(Err(reason));
        }
        let tk = key("ticket", &ticket.id)?;
        if self.db.raw(tk).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        let record = TicketRecord {
            admitting_device: None,
            ticket,
            plan: EnrollmentPlan {
                principal,
                home_nonce: Some(opening),
                kind: PrincipalKind::Agent,
                controllers: None,
                recovery_key: None,
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                credential_expiry: now
                    .saturating_add(rtk_identity::CREDENTIAL_LIFETIME)
                    .min(self.config.authority.expiry),
            },
        };
        tx.changes.push(self.db.change(tk, &record).await?);
        self.list_open(&record.ticket, &mut tx).await?;
        let grant = rtk_identity::TicketGrant {
            claim_key: self.storage_public().await?,
            sealed_token: rtk_crypto::hpke_seal(
                &r.recipient,
                rtk_identity::TICKET_GRANT_CONTEXT,
                &record.ticket.id.0,
                token.expose(),
            )?,
            ticket: record.ticket,
        };
        tx.changes.push(self.db.change(nonce, &true).await?);
        tx.changes.push(
            self.db
                .change(
                    key("agent-parent", &grant.ticket.id)?,
                    &(r.parent, r.device, r.may_add_agents),
                )
                .await?,
        );
        self.db.commit(tx).await?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Operator,
            "issued agent ticket under family limits",
            parent = r.parent,
            principal
        );
        Ok(Ok(grant))
    }

    async fn current_parent(
        &self,
        parent: PrincipalId,
        device: DeviceId,
    ) -> Result<PrincipalCredential> {
        let record: PrincipalRecord = self
            .db
            .read(key("principal", &parent)?)
            .await?
            .ok_or_else(missing)?;
        self.active_device(device).await?;
        if self.db.read::<PrincipalId>(key("device", &device)?).await? != Some(parent)
            || record
                .high_risk_withheld_until
                .is_some_and(|end| self.clock.now() < end)
        {
            return Err(denied());
        }
        Ok(record.enrollment.credential.statement)
    }

    pub async fn issue_parent_ticket(
        &self,
        request: Signed<ParentTicketRequest>,
        rng: &mut dyn Rng,
    ) -> Result<IssuedTicket> {
        let r = &request.statement;
        request.verify(&self.active_device(r.device).await?)?;
        if self
            .db
            .read::<PrincipalId>(key("device", &r.device)?)
            .await?
            != Some(r.parent)
            || r.expiry <= self.clock.now()
            || r.expiry.saturating_since(self.clock.now()) > DurationMs::from_hours(1)
            || r.request.mode != EnrollmentMode::AgentTicket
            || r.request.plan.kind != PrincipalKind::Agent
        {
            return Err(denied());
        }
        // Finalization itself is a journal write. Run it before taking the writer gate so this
        // operation never recursively waits on its own FIFO lock.
        self.require_high_risk_identity(r.parent).await?;
        self.validate_plan(&r.request.plan)?;
        self.charge_device_write(r.device).await?;
        let nonce = key("parent-ticket-nonce", &(r.parent, r.nonce))?;
        if self.db.raw(nonce).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        let mut tx = self.begin_write().await?;
        // All mutable authorization and replay state is checked at the writer fence.
        // The checks above only reject bad requests before they enter the queue.
        request.verify(&self.active_device(r.device).await?)?;
        let parent: PrincipalRecord = self
            .db
            .read(key("principal", &r.parent)?)
            .await?
            .ok_or_else(missing)?;
        if self
            .db
            .read::<PrincipalId>(key("device", &r.device)?)
            .await?
            != Some(r.parent)
            || parent.revoked
            || self.clock.now() >= parent.enrollment.credential.statement.expiry
            || parent
                .high_risk_withheld_until
                .is_some_and(|until| self.clock.now() < until)
            || r.expiry <= self.clock.now()
        {
            return Err(denied());
        }
        if self
            .db
            .raw(key("reissue", &r.request.plan.principal)?)
            .await?
            .is_some()
        {
            return Err(denied());
        }
        if self.db.raw(nonce).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        let (ticket, token) = EnrollmentTicket::issue(
            TicketIssuer::Principal(r.parent),
            self.config.org,
            Some(r.request.plan.principal),
            EnrollmentMode::AgentTicket,
            self.clock.now(),
            r.request.lifetime,
            rng,
        )?;
        if r.request
            .admitting_device
            .is_some_and(|device| device != r.device)
        {
            return Err(denied());
        }
        if let Err(reason) = self
            .reserve_agent(&parent.enrollment.credential.statement, &ticket, &mut tx)
            .await?
        {
            return Err(Error::Refused(rtk_types::HasOutcome::outcome(&reason)));
        }
        let record = TicketRecord {
            admitting_device: Some(r.device),
            ticket,
            plan: r.request.plan.clone(),
        };
        let tk = key("ticket", &record.ticket.id)?;
        if self.db.raw(tk).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        tx.changes.push(self.db.change(tk, &record).await?);
        tx.changes.push(self.db.change(nonce, &true).await?);
        // As for a ticket the member asked for with a sealed answer, so that it finds it again.
        tx.changes.push(
            self.db
                .change(
                    key("agent-parent", &record.ticket.id)?,
                    &(r.parent, r.device, false),
                )
                .await?,
        );
        self.list_open(&record.ticket, &mut tx).await?;
        self.db.commit(tx).await?;
        Ok(IssuedTicket {
            ticket: record.ticket,
            token,
        })
    }
    /// Redeems PoP once. Org enrollment signs with the certified authority; ordinary tickets
    /// carry an admitting device's certificate. A human's first device must self-sign.
    pub async fn enroll(
        &self,
        id: EnrollmentTicketId,
        token: EnrollmentToken,
        proof: EnrollmentProof,
        certificate: Option<Signed<DeviceCertificate>>,
    ) -> Result<EnrollmentResult> {
        self.enroll_ticket(id, token, proof, certificate, false)
            .await
    }

    /// Redeem an org-managed ticket handed over by an enrollment link (§13.5).
    pub async fn enroll_by_link(
        &self,
        token: EnrollmentToken,
        proof: EnrollmentProof,
    ) -> Result<EnrollmentResult> {
        self.enroll_ticket(proof.ticket, token, proof, None, true)
            .await
    }

    /// Since when `principal` is on probation.
    async fn on_probation(&self, principal: PrincipalId) -> Result<Option<Timestamp>> {
        let status = self.link_status(principal).await?;
        Ok(status
            .filter(|status| status.statement.probationary)
            .map(|status| status.statement.issued_at))
    }

    /// End a member's probation on the operator's word (§13.3). Whoever was expelled, or whose
    /// identity was issued again and is still open to an objection, stays on it.
    pub async fn end_probation(
        &self,
        command: Signed<OperatorCommand<EndProbation>>,
    ) -> Result<Signed<rtk_identity::PrincipalStatus>> {
        let mut tx = self.begin_write().await?;
        let principal = self.operator(&command, &mut tx).await?.principal;
        let record: PrincipalRecord = self
            .db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)?;
        let now = self.clock.now();
        if record.revoked
            || record
                .high_risk_withheld_until
                .is_some_and(|until| now < until)
        {
            return Err(denied());
        }
        let status = self.link_status(principal).await?.ok_or_else(missing)?;
        if !status.statement.probationary {
            return Ok(status);
        }
        let ended = self
            .sign(rtk_identity::PrincipalStatus {
                version: status.statement.version.saturating_add(1),
                probationary: false,
                issued_at: now,
                ..status.statement
            })
            .await?;
        tx.changes.push(
            self.db
                .change(key("link-status", &principal)?, &ended)
                .await?,
        );
        self.db.commit(tx).await?;
        Ok(ended)
    }

    /// The latest signed word on a principal's probation. An enrollment that lost its reply is
    /// answered with it again.
    pub async fn link_status(
        &self,
        principal: PrincipalId,
    ) -> Result<Option<Signed<rtk_identity::PrincipalStatus>>> {
        self.db.read(key("link-status", &principal)?).await
    }

    async fn enroll_ticket(
        &self,
        id: EnrollmentTicketId,
        token: EnrollmentToken,
        proof: EnrollmentProof,
        certificate: Option<Signed<DeviceCertificate>>,
        by_link: bool,
    ) -> Result<EnrollmentResult> {
        let mut presented: TicketRecord = self
            .db
            .read(key("ticket", &id)?)
            .await?
            .ok_or_else(missing)?;
        presented.ticket.redeem(&token, &proof, self.clock.now())?;
        let mut tx = self.begin_kt().await?;
        let mut record: TicketRecord = self
            .db
            .read(key("ticket", &id)?)
            .await?
            .ok_or_else(missing)?;
        if matches!(
            record.ticket.mode,
            EnrollmentMode::DeviceCode | EnrollmentMode::HumanFirstDevice
        ) {
            return Err(denied());
        }
        self.validate_plan(&record.plan)?;
        let now = self.clock.now();
        let (record_back, claim) = self
            .compute
            .submit(move || {
                let claim = record.ticket.redeem(&token, &proof, now)?;
                Ok::<_, Error>((record, claim))
            })?
            .await??;
        record = record_back;
        let certificate = if record.ticket.mode == EnrollmentMode::OrgManaged {
            self.validate_org_managed_plan(&record.plan).await?;
            let cert = record.ticket.certificate_template(
                &claim,
                record.plan.principal,
                record.plan.client_class,
                record.plan.key_custody.clone(),
                now,
                None,
            )?;
            let signed = self.sign(cert).await?;
            rtk_identity::DeviceSet::from_initial_org(
                signed.clone(),
                &self.config.authority,
                &self.root,
                now,
                record.plan.kind,
                record.plan.recovery_key,
            )?;
            signed
        } else {
            let cert = certificate.ok_or_else(missing)?;
            let Admitter::Device(device) = cert.statement.admitted_by else {
                return Err(denied());
            };
            if record.admitting_device != Some(device) {
                return Err(denied());
            }
            let signer = self.active_device(device).await?;
            cert.verify(&signer)?;
            self.check_certificate(
                &cert.statement,
                &record.plan,
                claim.device,
                claim.device_key,
                now,
            )?;
            cert
        };
        let result = self
            .record_enrollment(&record.plan, certificate, record.ticket.id, None, &mut tx)
            .await?;
        if by_link {
            let credential = &result.credential.statement;
            let status = self
                .sign(rtk_identity::PrincipalStatus::enrolled_by_link(
                    credential.org,
                    credential.principal_id,
                    credential.issued_at,
                ))
                .await?;
            tx.changes.push(
                self.db
                    .change(key("link-status", &credential.principal_id)?, &status)
                    .await?,
            );
        }
        tx.changes
            .push(self.db.change(key("ticket", &id)?, &record).await?);
        self.commit_kt(tx).await?;
        Ok(result)
    }
    /// The invitation identifies the human; only the first device can authorize its keys.
    pub async fn enroll_human(
        &self,
        token: EnrollmentToken,
        proof: EnrollmentProof,
        enrollment: Signed<HumanEnrollment>,
        confirmation: Signed<rtk_proto::CeremonyConfirmation>,
    ) -> Result<EnrollmentResult> {
        use rtk_proto::{CeremonyChannel, CeremonyDecision, KeyMaterial, rendered_digest};
        let mut presented: TicketRecord = self
            .db
            .read(key("ticket", &enrollment.statement.ticket)?)
            .await?
            .ok_or_else(missing)?;
        let claim = presented.ticket.redeem(&token, &proof, self.clock.now())?;
        enrollment.verify(&claim.device_key)?;
        confirmation.verify(&claim.device_key)?;
        let mut tx = self.begin_kt().await?;
        let value = &enrollment.statement;
        let mut record: TicketRecord = self
            .db
            .read(key("ticket", &value.ticket)?)
            .await?
            .ok_or_else(missing)?;
        if record.ticket.mode != EnrollmentMode::HumanFirstDevice
            || record.plan.kind != PrincipalKind::Human
            || record.plan.controllers.is_some()
            || record.plan.recovery_key.is_some()
            || value.certificate.statement.principal != record.plan.principal
        {
            return Err(denied());
        }
        let now = self.clock.now();
        let claim = record.ticket.redeem(&token, &proof, now)?;
        enrollment.verify(&claim.device_key)?;
        let proposal = value.proposal(&record.ticket)?;
        let confirmed = confirmation.verify(&claim.device_key)?;
        if confirmed.proposal != proposal.id
            || confirmed.class != proposal.class
            || confirmed.device != claim.device
            || confirmed.decision != CeremonyDecision::Confirm
            || confirmed.confirmed_at < proposal.created_at
            || confirmed.confirmed_at.is_ahead_of(now)
            || confirmed.confirmed_at >= proposal.expiry
            || now >= proposal.expiry
            || proposal.created_at < record.ticket.issued_at
            || confirmed.channel != CeremonyChannel::SeparateDevice
            || confirmed.rendered != rendered_digest(&proposal, &value.render())?
            || value.working_controller == value.recovery_controller
            || [
                value.working_controller,
                value.recovery_controller,
                value.recovery_key,
            ]
            .contains(&claim.device_key)
            || [value.working_controller, value.recovery_controller].contains(&value.recovery_key)
        {
            return Err(Error::CeremonyRequired {
                proposal: proposal.id,
            });
        }
        let plan = EnrollmentPlan {
            home_nonce: record.plan.home_nonce,
            principal: record.plan.principal,
            kind: PrincipalKind::Human,
            controllers: Some(ControllerSet::new(
                0,
                vec![
                    KeyMaterial::Ed25519(value.working_controller),
                    KeyMaterial::Ed25519(value.recovery_controller),
                ],
                1,
                2,
            )?),
            client_class: value.certificate.statement.client_class,
            key_custody: value.certificate.statement.key_custody.clone(),
            credential_expiry: value.credential_expiry,
            recovery_key: Some(value.recovery_key),
        };
        self.validate_plan(&plan)?;
        self.check_certificate(
            &value.certificate.statement,
            &plan,
            claim.device,
            claim.device_key,
            now,
        )?;
        rtk_identity::DeviceSet::from_initial(
            value.certificate.clone(),
            &claim.device_key,
            Some(value.recovery_key),
        )?;
        let result = self
            .record_enrollment(
                &plan,
                value.certificate.clone(),
                record.ticket.id,
                None,
                &mut tx,
            )
            .await?;
        tx.changes.push(
            self.db
                .change(key("ticket", &value.ticket)?, &record)
                .await?,
        );
        self.commit_kt(tx).await?;
        Ok(result)
    }
    /// The native first-device ceremony of §4.2. The driver supplies the SDK's
    /// rendering and the deployment's WebAuthn verifier, never a remote rendering.
    pub async fn enroll_first_device(
        &self,
        claim: rtk_identity::TicketClaim,
        rendering: String,
        verifier: impl rtk_identity::WebAuthnVerifier + Send + 'static,
    ) -> Result<EnrollmentResult> {
        self.enroll_presentation(claim, Some(rendering), verifier)
            .await
    }

    /// Determine whose current journal must authorize a sealed enrollment.
    pub async fn agent_parent(
        &self,
        ticket: EnrollmentTicketId,
    ) -> Result<(PrincipalId, DeviceId)> {
        let (parent, device, _): (PrincipalId, DeviceId, bool) = self
            .db
            .read(key("agent-parent", &ticket)?)
            .await?
            .ok_or_else(denied)?;
        Ok((parent, device))
    }

    pub async fn enroll_agent(
        &self,
        claim: rtk_identity::TicketClaim,
        verifier: impl rtk_identity::WebAuthnVerifier + Send + 'static,
    ) -> Result<EnrollmentResult> {
        self.enroll_presentation(claim, None, verifier).await
    }

    async fn enroll_presentation(
        &self,
        claim: rtk_identity::TicketClaim,
        rendering: Option<String>,
        verifier: impl rtk_identity::WebAuthnVerifier + Send + 'static,
    ) -> Result<EnrollmentResult> {
        let presentation = claim.presentation;
        let digest = presentation.digest()?;
        let id = presentation.proof.ticket;
        let mut tx = self.begin_kt().await?;
        let receipt = key("first-device-receipt", &id)?;
        if let Some((prior, result)) = self
            .db
            .read::<([u8; 32], EnrollmentResult)>(receipt)
            .await?
        {
            return if prior == digest {
                Ok(result)
            } else {
                Err(denied())
            };
        }
        let tk = key("ticket", &id)?;
        let mut record: TicketRecord = self.db.read(tk).await?.ok_or_else(missing)?;
        match (rendering.is_some(), record.ticket.mode, record.plan.kind) {
            (true, EnrollmentMode::HumanFirstDevice, PrincipalKind::Human) => {}
            (false, EnrollmentMode::AgentTicket, PrincipalKind::Agent) => {
                let (parent, device) = self.agent_parent(id).await?;
                self.current_parent(parent, device).await?;
            }
            _ => return Err(denied()),
        }
        let now = self.clock.now();
        let keys = self.keys.clone();
        let (ticket, presentation, checked) = self
            .compute
            .submit(move || -> Result<_> {
                let key = keys
                    .agreement_key(crate::STORAGE_KEY)?
                    .ok_or_else(missing)?;
                let token = rtk_crypto::hpke_open(
                    &key,
                    rtk_identity::TICKET_CLAIM_CONTEXT,
                    &digest,
                    &claim.sealed_token,
                )?;
                let mut ticket = record.ticket;
                let checked = ticket.redeem_presentation(
                    &EnrollmentToken::from_bytes(&token)?,
                    &presentation,
                    rendering.as_deref(),
                    Some(&verifier),
                    now,
                )?;
                Ok((ticket, presentation, checked))
            })?
            .await??;
        record.ticket = ticket;
        let recovery = presentation.recovery.ok_or_else(denied)?;
        let binding = Signed {
            statement: rtk_identity::RecoveryBinding {
                principal: record.plan.principal,
                key: recovery.key,
                bound_at: recovery.bound_at,
            },
            signature: recovery.signature,
        };
        binding.verify(&checked.device_key)?;
        if recovery.bound_at > now
            || recovery.bound_at < presentation.certificate.statement.issued_at
        {
            return Err(denied());
        }
        let mut plan = record.plan.clone();
        plan.controllers = Some(presentation.controllers);
        plan.recovery_key = Some(recovery.key);
        self.validate_plan(&plan)?;
        self.check_certificate(
            &presentation.certificate.statement,
            &plan,
            checked.device,
            checked.device_key,
            now,
        )?;
        let result = self
            .record_enrollment(
                &plan,
                presentation.certificate,
                id,
                presentation
                    .authentication
                    .as_ref()
                    .and_then(|auth| rtk_proto::PasskeyKind::from_assertion(&auth.assertion)),
                &mut tx,
            )
            .await?;
        tx.changes.push(self.db.change(tk, &record).await?);
        tx.changes
            .push(self.db.change(receipt, &(digest, &result)).await?);
        self.commit_kt(tx).await?;
        Ok(result)
    }

    pub(crate) fn check_certificate(
        &self,
        cert: &DeviceCertificate,
        plan: &EnrollmentPlan,
        device: DeviceId,
        public_key: VerifyingKey,
        now: Timestamp,
    ) -> Result<()> {
        if cert.principal != plan.principal
            || cert.device != device
            || cert.device_key != public_key
            || cert.client_class != plan.client_class
            || cert.key_custody != plan.key_custody
            || cert.issued_at > now
        {
            return Err(denied());
        }
        Ok(())
    }
    pub(crate) async fn record_enrollment(
        &self,
        plan: &EnrollmentPlan,
        certificate: Signed<DeviceCertificate>,
        ticket: EnrollmentTicketId,
        enrollment_passkey: Option<rtk_proto::PasskeyKind>,
        tx: &mut Transaction,
    ) -> Result<EnrollmentResult> {
        let pk = key("principal", &plan.principal)?;
        let dk = key("device", &certificate.statement.device)?;
        let public_key = key("device-public-key", &certificate.statement.device_key)?;
        let controllers = plan.controllers.as_ref().ok_or_else(denied)?;
        if controllers
            .keys()
            .contains(&rtk_proto::KeyMaterial::Ed25519(
                certificate.statement.device_key,
            ))
        {
            return Err(denied());
        }
        if self.db.raw(pk).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        if self.db.raw(dk).await?.is_some() || self.db.raw(public_key).await?.is_some() {
            return Err(Error::Refused(Outcome::DeviceDuplicate));
        }
        let reissue = self
            .db
            .read::<crate::ReissueNotice>(key("reissue", &plan.principal)?)
            .await?;
        // An agent that a member's device let in is that member's.
        let parent: Option<(PrincipalId, DeviceId, bool)> = if plan.kind == PrincipalKind::Agent {
            self.db.read(key("agent-parent", &ticket)?).await?
        } else {
            None
        };
        let agent_of = match (plan.kind, &certificate.statement.admitted_by) {
            (PrincipalKind::Agent, Admitter::Device(device))
                if *device == certificate.statement.device =>
            {
                parent.map(|(id, _, _)| id)
            }
            (PrincipalKind::Agent, Admitter::Device(device)) => {
                self.db.read::<PrincipalId>(key("device", device)?).await?
            }
            _ => None,
        };
        let credential = self
            .sign(PrincipalCredential {
                agent_of,
                may_add_agents: parent.is_some_and(|(_, _, allowed)| allowed),
                recovery_receipts: Vec::new(),
                external_roles: Vec::new(),
                enrollment_passkey,
                reissued: reissue.is_some(),
                home_nonce: plan.home_nonce,
                principal_id: plan.principal,
                kind: plan.kind,
                org: self.config.org,
                handle: None,
                controller_set: Some(controllers.clone()),
                objection_windows: rtk_proto::ObjectionWindows::issued(
                    self.objection_window,
                    self.clock.now(),
                ),
                issued_at: self.clock.now(),
                expiry: plan.credential_expiry,
            })
            .await?;
        rtk_identity::verify_principal_credential(
            &credential,
            &self.config.authority,
            &self.root,
            self.clock.now(),
        )?;
        let result = EnrollmentResult {
            admitted_by_label: matches!(
                certificate.statement.admitted_by,
                Admitter::OrgEnrollment(_)
            )
            .then(|| format!("admitted by {} enrollment", self.config.namespace)),
            credential,
            certificate,
        };
        let mut record = PrincipalRecord {
            authority_certificate: self.config.authority.clone(),
            enrollment: result.clone(),
            recovery_key: plan.recovery_key,
            revoked: false,
            revoked_devices: BTreeSet::new(),
            reissued_from: None,
            high_risk_withheld_until: None,
            devices: vec![result.certificate.clone()],
            proofs: Default::default(),
            recovery_binding: None,
            recoveries: Vec::new(),
        };
        if let Some(notice) = reissue {
            // Re-read under the same KT transaction that records the replacement.
            // An operator may have expelled the person since the invitation was issued.
            let previous: PrincipalRecord = self
                .db
                .read(key("principal", &notice.old)?)
                .await?
                .ok_or_else(missing)?;
            if previous.revoked || notice.vetoed || notice.ticket != ticket {
                return Err(denied());
            }
            record.reissued_from = Some(notice.old);
            record.high_risk_withheld_until = Some(notice.objection_until);
        }
        // Whom somebody on probation adds begins on it, and so does whoever replaces them (§13.3).
        let from = record.reissued_from.or(agent_of);
        if let Some(from) = from
            && self.on_probation(from).await?.is_some()
        {
            let status = self
                .sign(rtk_identity::PrincipalStatus::enrolled_by_link(
                    self.config.org,
                    plan.principal,
                    result.credential.statement.issued_at,
                ))
                .await?;
            tx.changes.push(
                self.db
                    .change(key("link-status", &plan.principal)?, &status)
                    .await?,
            );
        }
        let mut entry = crate::transparency::entry(&record);
        let first = &result.certificate;
        if let Admitter::Device(approver) = first.statement.admitted_by
            && approver != first.statement.device
        {
            let signer = self.active_device(approver).await?;
            let admission = self
                .sign(rtk_proto::SponsoredAdmission::new(
                    self.config.org,
                    plan.kind,
                    signer,
                    result.credential.statement.issued_at,
                    first,
                )?)
                .await?;
            rtk_identity::DeviceSet::from_sponsored(
                first.clone(),
                &admission,
                &self.config.authority,
                &self.root,
                plan.kind,
                plan.recovery_key,
            )?;
            entry
                .attributes
                .push(rtk_kt::KtAttribute::SponsoredAdmission(Box::new(admission)));
        }
        self.stage_kt(
            tx,
            vec![(rtk_kt::LookupIdentifier::Principal(plan.principal), entry)],
        )
        .await?;
        tx.changes.push(self.db.change(pk, &record).await?);
        tx.changes.push(self.db.change(dk, &plan.principal).await?);
        tx.changes
            .push(self.db.change(public_key, &plan.principal).await?);
        tx.notifications
            .push(AuthorityNotification::Enrolled(Box::new(result.clone())));
        Ok(result)
    }
    pub async fn principal(&self, principal: PrincipalId) -> Result<PrincipalRecord> {
        self.db.sync().await?;
        self.db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)
    }

    /// Migrate a locally issued enrollment into its durable authority. The configured
    /// operator signs the exact record; existing principals can never be overwritten.
    pub async fn adopt_principal(
        &self,
        command: Signed<OperatorCommand<PrincipalRecord>>,
    ) -> Result<()> {
        let mut tx = self.begin_kt().await?;
        let record = self.operator(&command, &mut tx).await?;
        self.adopt_record(tx, record, crate::DeviceHistory::default())
            .await
    }

    /// Adopt an enrollment together with its signed sequence of code changes.
    /// The record starts with the first code. Each recovery spends the code
    /// immediately after its own certificate, before any ordinary changes there.
    pub async fn adopt_with_codes(
        &self,
        command: Signed<
            OperatorCommand<(PrincipalRecord, Vec<rtk_identity::history::RecoveryChange>)>,
        >,
    ) -> Result<()> {
        let mut tx = self.begin_kt().await?;
        let (mut record, changes) = self.operator(&command, &mut tx).await?;
        if !record.recoveries.is_empty() {
            return Err(denied());
        }
        let mut history = crate::DeviceHistory {
            first_code: record.recovery_key,
            ..Default::default()
        };
        let mut changes = changes.into_iter().peekable();
        for (index, certificate) in record.devices.iter().enumerate() {
            let after = index + 1;
            if matches!(
                certificate.statement.admitted_by,
                Admitter::RecoverySigner(_)
            ) {
                let change = changes
                    .next_if(|c| {
                        c.after_certificates == after
                            && c.signer == certificate.statement.device_key
                    })
                    .ok_or_else(denied)?;
                let signer = record
                    .recovery_key
                    .replace(change.rotation.statement.new_key)
                    .ok_or_else(denied)?;
                record.recoveries.push(Recovery {
                    signer,
                    certificate: certificate.clone(),
                    rotation: change.rotation,
                    device_signature: change.device_signature,
                    announcement: None,
                    controllers: None,
                });
            }
            while let Some(change) = changes.next_if(|c| c.after_certificates == after) {
                record.recovery_key = Some(change.rotation.statement.new_key);
                history.changes.push(crate::PlacedChange {
                    after_certificates: after,
                    change: DeviceSetChange::RecoveryRotated {
                        rotation: change.rotation,
                        device_signature: change.device_signature,
                        signer: change.signer,
                    },
                });
            }
        }
        if changes.next().is_some() {
            return Err(denied());
        }
        self.adopt_record(tx, record, history).await
    }

    async fn adopt_record(
        &self,
        mut tx: Transaction,
        record: PrincipalRecord,
        history: crate::DeviceHistory,
    ) -> Result<()> {
        let principal = record.enrollment.credential.statement.principal_id;
        rtk_identity::verify_principal_credential(
            &record.enrollment.credential,
            self.root.certified(&record.authority_certificate),
            &self.root,
            self.clock.now(),
        )?;
        if record.authority_certificate.key != self.config.authority.key
            || record.revoked
            || !record.revoked_devices.is_empty()
            || record.devices.is_empty()
            || record.devices.first() != Some(&record.enrollment.certificate)
            || record.enrollment.certificate.statement.principal != principal
        {
            return Err(denied());
        }
        let recovered = rtk_identity::history::check_devices(
            record.devices.iter().map(|c| c.statement.admitted_by),
        )?;
        if recovered != record.recoveries.len() {
            return Err(denied());
        }
        rtk_identity::history::check_codes(history.changes.len(), 0)?;
        let set = self
            .rebuild_device_set(&record, &history)
            .await?
            .ok_or_else(denied)?;
        if set.principal() != principal {
            return Err(denied());
        }
        if self.db.raw(key("principal", &principal)?).await?.is_some() {
            return Ok(());
        }
        for device in &record.devices {
            let id = device.statement.device;
            if device.statement.principal != principal
                || self.db.raw(key("device", &id)?).await?.is_some()
                || self
                    .db
                    .raw(key("device-public-key", &device.statement.device_key)?)
                    .await?
                    .is_some()
            {
                return Err(denied());
            }
            tx.changes
                .push(self.db.change(key("device", &id)?, &principal).await?);
            tx.changes.push(
                self.db
                    .change(
                        key("device-public-key", &device.statement.device_key)?,
                        &principal,
                    )
                    .await?,
            );
        }
        if !history.changes.is_empty() {
            self.index_rotations(&mut tx, principal, &history).await?;
            tx.changes.push(
                self.db
                    .change(key("device-history", &principal)?, &history)
                    .await?,
            );
        }
        self.stage_kt(
            &mut tx,
            vec![(
                rtk_kt::LookupIdentifier::Principal(principal),
                crate::transparency::entry(&record),
            )],
        )
        .await?;
        tx.changes.push(
            self.db
                .change(key("principal", &principal)?, &record)
                .await?,
        );
        tx.notifications
            .push(AuthorityNotification::Enrolled(Box::new(
                record.enrollment.clone(),
            )));
        self.commit_kt(tx).await
    }
    /// The record of `principal` with its credential renewed, if that is due (§4.1, §4.7). It is
    /// decided from this authority's own record: whoever is revoked, or has no device left, is
    /// refused and nothing is signed. Whoever asks gets nothing by it that KT does not show.
    pub async fn renew_credential(&self, principal: PrincipalId) -> Result<PrincipalRecord> {
        let record = self.principal(principal).await?;
        let active = |device: &Signed<DeviceCertificate>| {
            !record.revoked_devices.contains(&device.statement.device)
        };
        if record.revoked || !record.devices.iter().any(active) {
            return Err(missing());
        }
        let now = self.clock.now();
        let held = &record.enrollment.credential.statement;
        // What was issued first may last longer than a renewal. What this authority renewed while
        // its clock ran ahead is recognized by the day it says it did.
        let renewed: Option<Timestamp> = self.db.read(key(RENEWED_AT, &principal)?).await?;
        if !rtk_identity::renewal_due(held.expiry, now)
            && !rtk_identity::window_differs(held, self.objection_window, now)
            && held.issued_at <= now
            && renewed.is_none_or(|at| at <= now)
        {
            return Ok(record);
        }
        let authority = &self.config.authority;
        let Some(next) =
            rtk_identity::CredentialRenewal::next(held, authority, self.objection_window, now)
        else {
            return Ok(record);
        };
        self.record_renewal(rtk_identity::CredentialRenewal {
            credential: self.sign(next).await?,
            authority: authority.clone(),
        })
        .await?;
        self.principal(principal).await
    }
    /// Take on a credential this authority's key renewed for a principal it holds (§4.1). A
    /// revoked principal keeps the one it had, which lapses.
    pub async fn record_renewal(&self, renewal: rtk_identity::CredentialRenewal) -> Result<()> {
        let mut tx = self.begin_kt().await?;
        let next = &renewal.credential.statement;
        let pk = key("principal", &next.principal_id)?;
        let mut record: PrincipalRecord = self.db.read(pk).await?.ok_or_else(missing)?;
        let held = &record.enrollment.credential.statement;
        if record.revoked
            || renewal.authority.key != self.config.authority.key
            || next.handle != held.handle
            || next.recovery_receipts != held.recovery_receipts
            || next.external_roles != held.external_roles
        {
            return Err(denied());
        }
        renewal.verify(held, &self.root, self.clock.now())?;
        let mut entry = self.kt_entry(&record).await?;
        entry.credentials = vec![next.clone()];
        let principal = next.principal_id;
        record.enrollment.credential = renewal.credential;
        record.authority_certificate = renewal.authority;
        entry.credential_proof(
            record.enrollment.credential.signature,
            rtk_codec::to_vec(&record.authority_certificate)?,
        );
        tx.changes.push(self.db.change(pk, &record).await?);
        let renewed_at = self.clock.now();
        tx.changes.push(
            self.db
                .change(key(RENEWED_AT, &principal)?, &renewed_at)
                .await?,
        );
        self.stage_kt(
            &mut tx,
            vec![(rtk_kt::LookupIdentifier::Principal(principal), entry)],
        )
        .await?;
        self.commit_kt(tx).await
    }
    /// The device set `record` began with, whose first recovery signer was `code`. `None` for a
    /// device a person approved before approvals were published: its set cannot be built.
    pub(crate) async fn initial_set(
        &self,
        record: &PrincipalRecord,
        code: Option<VerifyingKey>,
    ) -> Result<Option<rtk_identity::DeviceSet>> {
        let sponsor = self.sponsor(record).await?;
        initial_devices(record, code, &self.root, sponsor.as_ref())
    }

    pub(crate) async fn sponsor(
        &self,
        record: &PrincipalRecord,
    ) -> Result<Option<Signed<rtk_proto::SponsoredAdmission>>> {
        let first = &record.enrollment.certificate.statement;
        if matches!(first.admitted_by, Admitter::Device(by) if by != first.device) {
            return Ok(self.kt_entry(record).await?.sponsored_admission().cloned());
        }
        Ok(None)
    }
    /// The device set of `record`, with what the principal's journal changed in it.
    pub(crate) async fn device_set(
        &self,
        record: &PrincipalRecord,
    ) -> Result<Option<rtk_identity::DeviceSet>> {
        let principal = record.enrollment.credential.statement.principal_id;
        let history = self.device_history(principal).await?;
        self.rebuild_device_set(record, &history).await
    }

    async fn rebuild_device_set(
        &self,
        record: &PrincipalRecord,
        history: &crate::DeviceHistory,
    ) -> Result<Option<rtk_identity::DeviceSet>> {
        let first_code = history.first_code.or(record.first_recovery_key());
        let Some(mut set) = self.initial_set(record, first_code).await? else {
            // Earlier records predate approval publication. They retain the existing
            // signed removal and addition checks, but cannot establish a new set.
            return Ok(None);
        };
        set = set
            .with_enrolled_controllers(&record.enrollment.credential.statement)?
            .with_history_root(&self.root);
        let mut recoveries = record.recoveries.iter();
        let mut changes = history.changes.iter().peekable();
        let mut removed = rtk_identity::history::KeysOfRemoved::new();
        for (index, certificate) in record.devices.iter().enumerate() {
            if index > 0 {
                let signer = match certificate.statement.admitted_by {
                    Admitter::Device(id) => set.device(id).ok_or_else(missing)?.current_key(),
                    Admitter::RecoverySigner(_) => {
                        match record.proofs.get(&certificate.statement.device) {
                            Some(rtk_identity::DeviceProof::ExternalRecovery(_, role)) => {
                                role.mandate.delegate
                            }
                            _ => set.recovery_key().ok_or_else(missing)?,
                        }
                    }
                    _ => return Err(denied()),
                };
                set.admit_certificate(
                    certificate.clone(),
                    &signer,
                    record
                        .proofs
                        .get(&certificate.statement.device)
                        .ok_or_else(denied)?,
                    certificate.statement.issued_at,
                )?;
                if matches!(
                    certificate.statement.admitted_by,
                    Admitter::RecoverySigner(_)
                ) {
                    let recovery = recoveries.next().ok_or_else(missing)?;
                    set.rotate_recovery_key(
                        recovery.rotation.clone(),
                        recovery.device_signature,
                        &certificate.statement.device_key,
                    )?;
                }
                set.remove_ahead(certificate.statement.device);
            }
            while let Some(placed) =
                changes.next_if(|placed| placed.after_certificates == index + 1)
            {
                match placed.change.clone() {
                    // A device may be removed before it is there.
                    DeviceSetChange::Removed { removal, signer } => {
                        if set.device(removal.statement.device).is_some() {
                            set.remove(removal, &signer)?;
                        } else {
                            set.remove_later(removal, &signer)?;
                        }
                    }
                    DeviceSetChange::KeyRotated { rotation, .. } => {
                        if set
                            .device(rotation.device)
                            .is_some_and(|device| !device.is_active())
                        {
                            rtk_identity::history::check_of_removed(
                                &mut set,
                                &mut removed,
                                &rotation,
                            )?;
                        } else {
                            set.apply_device_key_rotation(rotation)?;
                        }
                    }
                    DeviceSetChange::RecoveryRotated {
                        rotation,
                        device_signature,
                        signer,
                    } => set.rotate_recovery_key(rotation, device_signature, &signer)?,
                    // A certificate and the first recovery code are in the record.
                    DeviceSetChange::Admitted { .. } | DeviceSetChange::RecoveryBound { .. } => {
                        return Err(denied());
                    }
                }
            }
        }
        Ok(Some(set))
    }
    /// The key an active device signs with.
    pub async fn active_device(&self, device: DeviceId) -> Result<VerifyingKey> {
        let principal: PrincipalId = self
            .db
            .read(key("device", &device)?)
            .await?
            .ok_or_else(missing)?;
        let record: PrincipalRecord = self
            .db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)?;
        if record.revoked
            || record.revoked_devices.contains(&device)
            || self.clock.now() >= record.enrollment.credential.statement.expiry
        {
            return Err(missing());
        }
        let certified = record
            .devices
            .iter()
            .find(|c| c.statement.device == device)
            .map(|c| c.statement.device_key)
            .ok_or_else(missing)?;
        let history = self.device_history(principal).await?;
        Ok(history.rotated_key(device).unwrap_or(certified))
    }
    pub async fn authenticate_device(
        &self,
        device: DeviceId,
        challenge: &[u8],
        signature: &rtk_crypto::Signature,
    ) -> Result<PrincipalId> {
        self.db.sync().await?;
        let public = self.active_device(device).await?;
        public.verify(DEVICE_AUTHENTICATION, &challenge, signature)?;
        self.db
            .read(key("device", &device)?)
            .await?
            .ok_or_else(missing)
    }
    /// Private broker replication. Public discovery uses exact KT/handle lookups.
    pub async fn authority_feed(
        &self,
        request: Signed<AuthorityFeedRequest>,
    ) -> Result<AuthorityFeed> {
        let r = request.verify(&request.statement.reader)?;
        let now = self.clock.now();
        if !self.config.feed_readers.contains(&r.reader)
            || r.expiry <= now
            || r.expiry.saturating_since(now) > DurationMs::from_millis(60_000)
        {
            return Err(denied());
        }
        // A live instance must apply reader revocations before serving replication. Restored
        // fail-closed instances retain cursor access using the newest root-signed config known.
        if !self.db.fail_closed {
            self.db.sync().await?;
        }
        if let Some(current) = self
            .db
            .read::<OrgConfiguration>(key("configuration", &())?)
            .await?
            && current.version >= self.config.version
            && current != self.config
        {
            return Err(Error::Refused(Outcome::PolicyInputStale));
        }
        self.db.notifications(r.from, r.max).await
    }
    pub(crate) async fn rate_limit(
        &self,
        table: RateTable,
        bucket: rtk_store::DedupKey,
        limit: u32,
    ) -> Result<()> {
        let now = self.clock.now();
        let mut rates = self.rates[table as usize].lock().await;
        rates.retain(|_, (since, _)| {
            *since <= now && now.saturating_since(*since) < DurationMs::from_millis(60_000)
        });
        if !rates.contains_key(&bucket.0) && rates.len() >= 4096 {
            let (oldest, since) = rates
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(key, (since, _))| (*key, *since))
                .ok_or_else(denied)?;
            #[cfg(feature = "opaque")]
            let evict = matches!(
                table,
                RateTable::OpaqueBackupRequester
                    | RateTable::OpaqueBridgeRequester
                    | RateTable::OpaqueGatewayRequester
            );
            #[cfg(not(feature = "opaque"))]
            let evict = false;
            if evict {
                rates.remove(&oldest);
            } else {
                return Err(overloaded(
                    since
                        .saturating_add(DurationMs::from_millis(60_000))
                        .saturating_since(now),
                ));
            }
        }
        let (since, count) = rates.entry(bucket.0).or_insert((now, 0));
        if *count >= limit {
            return Err(overloaded(
                since
                    .saturating_add(DurationMs::from_millis(60_000))
                    .saturating_since(now),
            ));
        }
        *count += 1;
        Ok(())
    }
    pub(crate) async fn charge_device_write(&self, device: DeviceId) -> Result<()> {
        self.rate_limit(RateTable::DeviceKt, key("device-kt-writes", &device)?, 5)
            .await
    }
    #[cfg(feature = "opaque")]
    pub(crate) async fn charge_opaque_write(&self, device: DeviceId) -> Result<()> {
        self.rate_limit(RateTable::OpaqueWrite, key("opaque-writes", &device)?, 5)
            .await
    }
    /// Publish the device-certified custodian key and class into the same KT state clients
    /// use for sealing. The custodian secret never passes through this service.
    pub async fn publish_custodian(
        &self,
        certificate: Signed<rtk_proto::CustodianKeyCertificate>,
    ) -> Result<()> {
        self.publish_custodian_with(certificate, None).await
    }
    /// [`Self::publish_custodian`] with the digest of the conformance statement the custodian
    /// earns its class with, as its device states both (§25 F2).
    pub async fn publish_stated_custodian(
        &self,
        stated: Signed<rtk_identity::DeviceCustodian>,
    ) -> Result<()> {
        let custodian = &stated.statement;
        let device = custodian.certificate.statement.device;
        stated.verify(&self.active_device(device).await?)?;
        if self.db.read::<PrincipalId>(key("device", &device)?).await? != Some(custodian.principal)
        {
            return Err(denied());
        }
        let attribute = rtk_kt::KtAttribute::CustodianConformance {
            custodian_key: custodian.certificate.statement.custodian_key,
            statement_key: custodian.statement_key,
            earlier: custodian.earlier.clone(),
            digest: custodian.conformance,
        };
        self.publish_custodian_with(stated.statement.certificate, Some(attribute))
            .await
    }
    async fn publish_custodian_with(
        &self,
        certificate: Signed<rtk_proto::CustodianKeyCertificate>,
        attribute: Option<rtk_kt::KtAttribute>,
    ) -> Result<()> {
        let c = &certificate.statement;
        certificate.verify(&self.active_device(c.device).await?)?;
        if c.issued_at > self.clock.now() {
            return Err(denied());
        }
        if let Some(old) = self
            .db
            .read::<Signed<rtk_proto::CustodianKeyCertificate>>(key(
                "custodian-certificate",
                &c.device,
            )?)
            .await?
        {
            if old == certificate {
                let carried = match &attribute {
                    None => true,
                    Some(attribute) => {
                        let principal: PrincipalId = self
                            .db
                            .read(key("device", &c.device)?)
                            .await?
                            .ok_or_else(missing)?;
                        self.kt_entry(&self.principal(principal).await?)
                            .await?
                            .attributes
                            .contains(attribute)
                    }
                };
                if carried {
                    return Ok(());
                }
            } else if c.issued_at <= old.statement.issued_at {
                return Err(denied());
            }
        }
        self.charge_device_write(c.device).await?;
        let mut tx = self.begin_kt().await?;
        let c = &certificate.statement;
        // The key may have been replaced since the check above, which only guards the quota.
        certificate.verify(&self.active_device(c.device).await?)?;
        if c.issued_at > self.clock.now() {
            return Err(denied());
        }
        let principal: PrincipalId = self
            .db
            .read(key("device", &c.device)?)
            .await?
            .ok_or_else(missing)?;
        let record: PrincipalRecord = self
            .db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)?;
        let mut entry = self.kt_entry(&record).await?;
        if let Some(old) = entry
            .custodian_keys
            .iter()
            .find(|old| old.device == c.device)
        {
            if old == c
                && attribute
                    .as_ref()
                    .is_none_or(|attribute| entry.attributes.contains(attribute))
            {
                return Ok(());
            }
            if old != c && c.issued_at <= old.issued_at {
                return Err(denied());
            }
            // What was said of the replaced key goes with it.
            let replaced = old.custodian_key;
            entry.attributes.retain(|held| {
                !matches!(held, rtk_kt::KtAttribute::CustodianConformance { custodian_key, .. }
                    if *custodian_key == replaced)
            });
        }
        entry.custodian_keys.retain(|old| old.device != c.device);
        entry.custodian_keys.push(c.clone());
        entry.attributes.extend(attribute);
        tx.changes.push(
            self.db
                .change(key("custodian-certificate", &c.device)?, &certificate)
                .await?,
        );
        self.stage_kt(
            &mut tx,
            vec![(rtk_kt::LookupIdentifier::Principal(principal), entry)],
        )
        .await?;
        self.commit_kt(tx).await
    }
    /// Receives an authorized device-set admission. Native clients perform the off-broker
    /// linking ceremony; this boundary verifies both admitting signature and new-device PoP.
    pub async fn add_device(
        &self,
        certificate: Signed<DeviceCertificate>,
        proof: Signed<DeviceAdmissionProof>,
    ) -> Result<()> {
        let c = &certificate.statement;
        let signer = match c.admitted_by {
            Admitter::Device(device) => {
                if self.db.read::<PrincipalId>(key("device", &device)?).await? != Some(c.principal)
                {
                    return Err(denied());
                }
                self.active_device(device).await?
            }
            // A recovery signer admits one device and is replaced: `recover_device`.
            _ => return Err(denied()),
        };
        certificate.verify(&signer)?;
        proof.verify(&c.device_key)?;
        if c.issued_at > self.clock.now()
            || proof.statement != DeviceAdmissionProof::of(&certificate)?
        {
            return Err(denied());
        }
        if self.db.raw(key("device", &c.device)?).await?.is_some()
            || self
                .db
                .raw(key("device-public-key", &c.device_key)?)
                .await?
                .is_some()
        {
            return Err(Error::Refused(Outcome::DeviceDuplicate));
        }
        self.rate_limit(
            RateTable::DeviceKt,
            key("device-admissions", &(c.principal, false))?,
            5,
        )
        .await?;
        let mut tx = self.begin_kt().await?;
        let c = &certificate.statement;
        let pk = key("principal", &c.principal)?;
        let mut record: PrincipalRecord = self.db.read(pk).await?.ok_or_else(missing)?;
        if record.revoked
            || self.clock.now() >= record.enrollment.credential.statement.expiry
            || c.issued_at > self.clock.now()
        {
            return Err(missing());
        }
        record.require_room(c.admitted_by)?;
        let signer = match c.admitted_by {
            Admitter::Device(d) if record.devices.iter().any(|c| c.statement.device == d) => {
                self.active_device(d).await?
            }
            _ => return Err(denied()),
        };
        let evidence = rtk_identity::DeviceProof::Direct(proof.signature);
        if let Some(mut set) = self.device_set(&record).await? {
            set.admit_certificate(certificate.clone(), &signer, &evidence, self.clock.now())?;
        } else {
            certificate.verify(&signer)?;
        }
        proof.verify(&c.device_key)?;
        if proof.statement != DeviceAdmissionProof::of(&certificate)? {
            return Err(denied());
        }
        let dk = key("device", &c.device)?;
        let kk = key("device-public-key", &c.device_key)?;
        if self.db.raw(dk).await?.is_some() || self.db.raw(kk).await?.is_some() {
            return Err(Error::Refused(Outcome::DeviceDuplicate));
        }
        let mut entry = self.kt_entry(&record).await?;
        entry.devices.push(c.clone());
        record.proofs.insert(c.device, evidence);
        record.devices.push(certificate.clone());
        tx.changes.push(self.db.change(pk, &record).await?);
        tx.changes.push(self.db.change(dk, &c.principal).await?);
        tx.changes.push(self.db.change(kk, &c.principal).await?);
        tx.notifications
            .push(AuthorityNotification::DeviceAdded(Box::new(certificate)));
        self.stage_kt(
            &mut tx,
            vec![(
                rtk_kt::LookupIdentifier::Principal(
                    record.enrollment.credential.statement.principal_id,
                ),
                entry,
            )],
        )
        .await?;
        self.commit_kt(tx).await
    }

    /// Record the recovery signer a principal's first device made (§4.6), so that a recovery can
    /// be told from a claim later. One already recorded is never replaced this way.
    pub async fn bind_recovery_signer(
        &self,
        binding: Signed<rtk_identity::RecoveryBinding>,
    ) -> Result<()> {
        let mut tx = self.begin_write().await?;
        let bound = &binding.statement;
        let pk = key("principal", &bound.principal)?;
        let mut record: PrincipalRecord = self.db.read(pk).await?.ok_or_else(missing)?;
        let first = &record.enrollment.certificate.statement;
        binding.verify(&first.device_key)?;
        if bound.key == first.device_key
            || bound.bound_at < first.issued_at
            || bound.bound_at > record.latest_change(self.clock.now())
        {
            return Err(denied());
        }
        if let Some(held) = &record.recovery_binding {
            return if held.statement.key == bound.key {
                Ok(())
            } else {
                Err(denied())
            };
        }
        let history = self.device_history(bound.principal).await?;
        if record.revoked
            || record.revoked_devices.contains(&first.device)
            || history
                .first_code
                .or(record.first_recovery_key())
                .is_some_and(|key| key != bound.key)
        {
            return Err(denied());
        }
        // The person may have changed the code since, which the journal says.
        record.recovery_key.get_or_insert(bound.key);
        record.recovery_binding = Some(binding);
        tx.changes.push(self.db.change(pk, &record).await?);
        self.db.commit(tx).await
    }

    /// A principal that lost every device comes back with its recovery signer (§4.6): admit the
    /// new device and replace the signer in one commit, so a code admits one device once. The same
    /// admission sent again, after its answer was lost, gives the same record.
    pub async fn recover_device(
        &self,
        admission: rtk_identity::RecoveryAdmission,
    ) -> Result<PrincipalRecord> {
        self.recover(admission, false).await
    }

    /// Separate authority (§4.6). Its driver has read the whole journal and
    /// must have seen the same first signer as the owner registered.
    pub async fn recover_journaled(
        &self,
        admission: rtk_identity::RecoveryAdmission,
    ) -> Result<PrincipalRecord> {
        self.recover(admission, true).await
    }

    async fn recover(
        &self,
        admission: rtk_identity::RecoveryAdmission,
        require_journal: bool,
    ) -> Result<PrincipalRecord> {
        let c = &admission.certificate.statement;
        let pk = key("principal", &c.principal)?;
        let mut tx = self.begin_kt().await?;
        let mut record: PrincipalRecord = self.db.read(pk).await?.ok_or_else(missing)?;
        let now = self.clock.now();
        if record.revoked || now >= record.enrollment.credential.statement.expiry {
            return Err(missing());
        }
        let history = self.device_history(c.principal).await?;
        let registered = history.first_code.or(record.first_recovery_key());
        match &history.journal_binding {
            Some(binding) if Some(binding.statement.key) != registered => return Err(missing()),
            None if require_journal => return Err(missing()),
            _ => {}
        }
        admission.check(now)?;
        if record.recoveries.iter().any(|recovery| {
            recovery.certificate == admission.certificate && recovery.rotation == admission.rotation
        }) {
            if record.revoked_devices.contains(&c.device) {
                return Err(missing());
            }
            return Ok(record);
        }
        record.require_room(c.admitted_by)?;
        let signer = if let Some(role) = &admission.rotation.statement.role {
            let credential = &record.enrollment.credential.statement;
            let set = credential.controller_set.as_ref().ok_or_else(denied)?;
            let grant = role.required_role(
                c.principal,
                &rtk_identity::RecoveryAction::Admit(Box::new(c.clone())),
                now,
                set,
                Some(&self.root),
            )?;
            if !self.kt_entry(&record).await?.holds_role(&grant) {
                return Err(denied());
            }
            role.mandate.delegate
        } else {
            record.recovery_key.ok_or_else(missing)?
        };
        // A spent code signs for nobody any more. Also bind a detached mandate
        // to the same admission and replacement as the journal will accept.
        admission.announced(signer, now).map_err(|_| missing())?;
        if let Some(controllers) = &admission.controllers {
            controllers.named_by(&signer)?;
            // The org manages these controllers, and a code never takes them over (§25 F1).
            let managed: Option<rtk_proto::ControllerSet> = self
                .db
                .read(key("org-controller-set", &c.principal)?)
                .await?;
            if managed.is_some() {
                return Err(denied());
            }
        }
        let rotation = &admission.rotation.statement;
        if c.admitted_by != Admitter::RecoverySigner(c.principal)
            || c.client_class != ClientClass::Native
            || c.key_custody != KeyCustody::PrincipalHeld
            || c.issued_at.is_ahead_of(now)
            || rotation.principal != c.principal
            || rotation.rotated_at.is_ahead_of(now)
            || rotation.new_key == c.device_key
        {
            return Err(denied());
        }
        let dk = key("device", &c.device)?;
        let kk = key("device-public-key", &c.device_key)?;
        if self.db.raw(dk).await?.is_some() || self.db.raw(kk).await?.is_some() {
            return Err(Error::Refused(Outcome::DeviceDuplicate));
        }
        // Counted once it is known to come from the principal, so nobody else can use it up.
        self.rate_limit(
            RateTable::DeviceKt,
            key("device-admissions", &(c.principal, true))?,
            5,
        )
        .await?;
        let mut entry = self.kt_entry(&record).await?;
        entry.devices.push(c.clone());
        record.proofs.insert(
            c.device,
            rtk_identity::DeviceProof::recovery(
                &admission.announcement,
                &admission.rotation.statement,
            ),
        );
        record.devices.push(admission.certificate.clone());
        record.recovery_key = Some(rotation.new_key);
        record.recoveries.push(Recovery {
            signer,
            certificate: admission.certificate.clone(),
            rotation: admission.rotation.clone(),
            device_signature: admission.device_signature,
            announcement: Some(admission.announcement.clone()),
            controllers: admission.controllers.clone(),
        });
        // The chain checks both signatures of the rotation, and that no earlier code comes back.
        if self.rebuild_device_set(&record, &history).await?.is_none() {
            return Err(denied());
        }
        tx.changes.push(self.db.change(pk, &record).await?);
        tx.changes.push(self.db.change(dk, &c.principal).await?);
        tx.changes.push(self.db.change(kk, &c.principal).await?);
        tx.notifications
            .push(AuthorityNotification::DeviceAdded(Box::new(
                admission.certificate.clone(),
            )));
        self.stage_kt(
            &mut tx,
            vec![(rtk_kt::LookupIdentifier::Principal(c.principal), entry)],
        )
        .await?;
        self.commit_kt(tx).await?;
        Ok(record)
    }
}
pub const DEVICE_AUTHENTICATION: StatementClass = StatementClass::new(
    "ratatoskr.authority.device-authentication",
    KeyClass::Device,
);

pub(crate) fn initial_devices(
    record: &PrincipalRecord,
    code: Option<VerifyingKey>,
    root: &OrgRoot,
    sponsor: Option<&Signed<rtk_proto::SponsoredAdmission>>,
) -> Result<Option<rtk_identity::DeviceSet>> {
    let first = &record.enrollment.certificate;
    Ok(Some(match first.statement.admitted_by {
        Admitter::Device(d) if d == first.statement.device => {
            rtk_identity::DeviceSet::from_initial(first.clone(), &first.statement.device_key, code)?
        }
        Admitter::OrgEnrollment(_) => rtk_identity::DeviceSet::from_initial_org(
            first.clone(),
            root.certified(&record.authority_certificate),
            root,
            first.statement.issued_at,
            record.enrollment.credential.statement.kind,
            code,
        )?,
        Admitter::Device(_) => {
            let Some(proof) = sponsor else {
                // Earlier records predate approval publication. They retain the existing
                // signed removal and addition checks, but cannot establish a new set.
                return Ok(None);
            };
            rtk_identity::DeviceSet::from_sponsored(
                first.clone(),
                proof,
                root.certified(&record.authority_certificate),
                root,
                record.enrollment.credential.statement.kind,
                code,
            )?
        }
        Admitter::RecoverySigner(_) => return Err(denied()),
    }))
}
