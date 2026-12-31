//! Attach/remove are journal-first. The assembler supplies evaluated policy and a sequenced
//! declaration publisher; neither author consent nor delivery authority is cached here.
use crate::error::{malformed, mapped};
use crate::notice::OptIns;
use crate::platform::{Milestones, Stage};
use crate::store::{BridgeStore, check_id, key};
use crate::{Error, Platform, Result};
use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
use rtk_proto::{AuthorityEvent, BridgeMode, ControlPayload, RegistrationKind};
use rtk_types::{
    DeviceId, Generation, Outcome, PrincipalId, RegistrationId, SecretHandleId, SpaceId, Timestamp,
};
use rtk_webhooks::registration::RegistrationJournal;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::{OwnedRwLockReadGuard, RwLock};

/// Where the store counts possible duplicates of a registration's deliveries, with the last requests
/// counted.
pub(crate) const DUPLICATES: &str = "possible-duplicates";
const COUNTED: usize = 16;

/// The control name a notify registration's sequenced declaration carries.
pub use rtk_sdk::NOTIFY_CONTROL as DECLARATION;
/// The control name a mirror or relay-sealed attachment's sequenced declaration carries.
// Every member's endpoint renders an attachment's approval and reads its announcement, so both are
// the SDK's.
pub use rtk_sdk::{
    BRIDGE_ATTACHMENT_CONTROL as ATTACHMENT, BridgeAnnouncement as Attachment,
    BridgeApproved as Approved, BridgeDeclaration as Declaration, MIRROR_APPROVAL, RELAY_LABEL,
    UNPROTECTED_FIELDS,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cadence {
    Immediate,
    Hourly,
    Daily,
}
impl Cadence {
    pub fn interval(self) -> rtk_types::DurationMs {
        match self {
            Self::Immediate => rtk_types::DurationMs::ZERO,
            Self::Hourly => rtk_types::DurationMs::from_hours(1),
            Self::Daily => rtk_types::DurationMs::from_days(1),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestChoice {
    EveryMessage,
    MentionsAndReplies,
    Summary,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    Notify {
        opt_ins: OptIns,
        cadence: Cadence,
        choice: DigestChoice,
    },
    Mirror,
    RelaySealed,
}
impl Mode {
    pub(crate) fn summary_interval(&self) -> Option<rtk_types::DurationMs> {
        match self {
            Self::Notify {
                choice: DigestChoice::Summary,
                cadence,
                ..
            } if *cadence != Cadence::Immediate => Some(cadence.interval()),
            _ => None,
        }
    }

    pub fn wire(&self) -> BridgeMode {
        match self {
            Self::Notify { .. } => BridgeMode::Notify,
            Self::Mirror => BridgeMode::Mirror,
            Self::RelaySealed => BridgeMode::RelaySealed,
        }
    }
}
/// The bridge operator's local provisioning for one platform channel: the credential handle in
/// the bridge's custody, the provider workspace and the conversation it mirrors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Local {
    pub credential: SecretHandleId,
    pub namespace: String,
    pub target: String,
}
/// Credential handles and local recipient IDs only; no token or password fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub id: RegistrationId,
    pub generation: Generation,
    pub space: SpaceId,
    pub registrant: PrincipalId,
    pub device: DeviceId,
    pub platform: Platform,
    pub mode: Mode,
    pub credential: Option<SecretHandleId>,
    /// Human-readable workspace/repository name for the plaintext-destination declaration.
    #[serde(default)]
    pub destination_name: String,
    /// Stable provider workspace/repository ID used to scope authenticated events.
    pub namespace: String,
    pub target: String,
    pub placement: Placement,
    pub expires: Timestamp,
}
/// The typed arguments the space's approvers sign for `declaration`, as every endpoint derives them.
pub fn attachment_of(
    declaration: &Declaration,
    bridge: PrincipalId,
    reach_bound: u64,
) -> Result<rtk_sdk::BridgeAttachment> {
    rtk_sdk::attachment_of(declaration, bridge, reach_bound).map_err(mapped)
}
impl Config {
    /// The conversations it mirrors, the one of the space's main thread first. A Discord server is
    /// divided into channels, so an operator may name several there, separated by commas; each of
    /// the others is a thread of the space (PRD §17.6).
    pub(crate) fn channels(&self) -> impl Iterator<Item = &str> {
        let several = self.platform == Platform::Discord;
        self.target.split(move |c| several && c == ',')
    }
    /// Where what is said in the main thread is posted.
    pub(crate) fn place(&self) -> &str {
        self.channels().next().unwrap_or(&self.target)
    }
    fn check_target(&self) -> Result<()> {
        check_id(&self.target)?;
        let mut named = std::collections::BTreeSet::new();
        if self
            .channels()
            .any(|channel| channel.is_empty() || !named.insert(channel))
        {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }
    pub fn matrix_relay(&self) -> bool {
        self.platform == Platform::Matrix && matches!(self.mode, Mode::RelaySealed)
    }
    pub fn approval_text(&self) -> String {
        match self.mode {
            Mode::Notify { .. } => format!(
                "Activity of this space is reported to {} for 1 member (notify).",
                self.platform.display_name()
            ),
            Mode::Mirror => format!("{}: {MIRROR_APPROVAL}", self.platform.display_name()),
            Mode::RelaySealed if self.matrix_relay() => {
                rtk_labels::guarantees::MATRIX_RELAY_LABEL.into()
            }
            Mode::RelaySealed => format!(
                "{} Visible to mail providers: {}.",
                RELAY_LABEL, UNPROTECTED_FIELDS
            ),
        }
    }
}
/// Whether relay-sealed mode can run for `platform` in this build: OpenPGP or S/MIME mail to
/// the key the recipient's live mail-encryption binding names (PRD §17.6, §4.11), which needs the
/// email bridge and one of the two features. An encrypted Matrix room needs a separate independent
/// review of its composition besides. Elsewhere the exact refusal is `capability-absent` (§22.3,
/// §22.8), at the ceremony and again at the attachment, so no destination grows for a bridge that
/// cannot send.
pub fn relay_sealed_built(platform: Platform) -> bool {
    #[cfg(feature = "matrix")]
    if platform == Platform::Matrix {
        return rtk_custodian::adapter::platform::matrix_reviewed();
    }
    cfg!(any(feature = "openpgp", feature = "smime")) && platform == Platform::Email
}
/// Domain decisions from the SDK/policy projection, freshly evaluated at attachment time.
pub struct RegistrationChecks {
    pub caller: PrincipalId,
    pub authority: core::result::Result<(), Outcome>,
    pub space_policy: core::result::Result<(), Outcome>,
    pub approval: core::result::Result<(), Outcome>,
    /// Exact wording bound by the evaluated standing-scope approval (mirror/relay only).
    pub approved_text: Option<String>,
    pub locked: bool,
    pub private_repository: bool,
}
#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    config: Config,
    removed: bool,
}
#[derive(Clone)]
pub struct Registration {
    trace: Option<Arc<dyn rtk_env::TraceSink>>,
    pub(crate) config: Config,
    pub(crate) store: BridgeStore,
    lock: Arc<RwLock<bool>>,
    ingest: Arc<tokio::sync::Mutex<()>>,
}
/// Whether a stored registration still authorizes this worker (§17.6).
pub fn live(
    removed: bool,
    persisted_removal: bool,
    same_config: bool,
    expires: Timestamp,
    now: Timestamp,
) -> bool {
    !removed && !persisted_removal && same_config && now < expires
}

impl Registration {
    /// Attach the ordinary decision stream when opened on behalf of a running endpoint.
    pub fn for_endpoint(self, endpoint: &rtk_sdk::Endpoint) -> Self {
        match endpoint.decision_trace() {
            Some(sink) => self.with_trace(sink.clone()),
            None => self,
        }
    }

    pub async fn create(
        config: Config,
        checks: RegistrationChecks,
        milestones: &Milestones,
        store: BridgeStore,
        journal: &impl RegistrationJournal,
        now: Timestamp,
    ) -> Result<Self> {
        config.platform.require(config.credential)?;
        Self::declare(config, None, checks, milestones, store, journal, now).await
    }
    /// The attaching principal's half of a mirror or relay-sealed attachment (PRD §17.6): the
    /// same checks and journal-first declaration as [`Self::create`], naming the bridge
    /// endpoint that will join the space. The platform credential belongs to the bridge
    /// process's custody, so the attacher's record holds none.
    pub async fn attach(
        config: Config,
        bridge: PrincipalId,
        checks: RegistrationChecks,
        milestones: &Milestones,
        store: BridgeStore,
        journal: &impl RegistrationJournal,
        now: Timestamp,
    ) -> Result<Self> {
        if matches!(config.mode, Mode::Notify { .. })
            || !config.platform.compiled()
            || config.credential.is_some()
            || bridge == config.registrant
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Self::declare(
            config,
            Some(bridge),
            checks,
            milestones,
            store,
            journal,
            now,
        )
        .await
    }
    async fn declare(
        config: Config,
        bridge: Option<PrincipalId>,
        checks: RegistrationChecks,
        milestones: &Milestones,
        store: BridgeStore,
        journal: &impl RegistrationJournal,
        now: Timestamp,
    ) -> Result<Self> {
        checks.authority.map_err(Error)?;
        checks.space_policy.map_err(Error)?;
        check_id(&config.namespace)?;
        config.check_target()?;
        check_id(&config.destination_name)?;
        if config.expires <= now {
            return Err(Outcome::PolicyInputStale.into());
        }
        let notify = matches!(config.mode, Mode::Notify { .. });
        if checks.caller != config.registrant {
            return Err(Outcome::PolicyDenied.into());
        }
        if !notify {
            checks.approval.map_err(Error)?;
            if checks.approved_text.as_deref() != Some(config.approval_text().as_str()) {
                return Err(Outcome::CeremonyRequired.into());
            }
            if checks.locked || (config.platform == Platform::Github && !checks.private_repository)
            {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        if !milestones.has(
            config.platform,
            if notify {
                Stage::NotifyEgress
            } else {
                Stage::IngestMirror
            },
        ) {
            return Err(Outcome::CapabilityAbsent.into());
        }
        if matches!(config.mode, Mode::RelaySealed) && !relay_sealed_built(config.platform) {
            return Err(Outcome::CapabilityAbsent.into());
        }
        let lock = store.gate(config.id, false)?;
        let ingest = store.ingest_gate(config.id)?;
        let reg = Self {
            trace: None,
            config,
            store,
            lock,
            ingest,
        };
        if reg.store.get::<Stored>(reg.key()?).await?.is_some() {
            return Err(Outcome::CasConflict.into());
        }
        // Publishing is the assembler's journal-first authority + sealed egress declaration
        // operation. A failure never makes the local registration usable.
        journal
            .declare(&match bridge {
                None => ControlPayload::Domain {
                    name: DECLARATION.into(),
                    body: rtk_codec::to_vec(&reg.declaration()?).map_err(malformed)?,
                },
                Some(bridge) => reg.attachment(bridge, None)?,
            })
            .await
            .map_err(mapped)?;
        if let Some(bridge) = bridge {
            reg.store
                .put(key("attachment-bridge", &reg.config.id)?, bridge)
                .await?;
        }
        reg.store
            .put(
                reg.key()?,
                Stored {
                    config: reg.config.clone(),
                    removed: false,
                },
            )
            .await?;
        Ok(reg)
    }
    /// The bridge endpoint's record of an attachment, built from a declaration whose sender,
    /// rights, approval and authority-journal state the caller has already verified. The
    /// platform credential, workspace and target are the bridge operator's local provisioning
    /// and never travel in the sequenced declaration.
    pub async fn adopt(
        declaration: &Declaration,
        platform: Platform,
        local: Local,
        milestones: &Milestones,
        store: BridgeStore,
        now: Timestamp,
    ) -> Result<Self> {
        let DestinationKind::Bridge {
            platform: declared,
            mode,
        } = &declaration.destination.kind
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        let mode = match mode {
            BridgeMode::Mirror => Mode::Mirror,
            BridgeMode::RelaySealed => Mode::RelaySealed,
            BridgeMode::Notify => return Err(Outcome::PolicyDenied.into()),
        };
        if declared != platform.name() || declaration.expires <= now {
            return Err(Outcome::PolicyDenied.into());
        }
        let config = Config {
            id: declaration.registration,
            generation: declaration.generation,
            space: declaration.space,
            registrant: declaration.registrant,
            device: declaration.device,
            platform,
            mode,
            credential: Some(local.credential),
            destination_name: declaration.destination.name.clone(),
            namespace: local.namespace,
            target: local.target,
            placement: declaration.destination.placement.clone(),
            expires: declaration.expires,
        };
        platform.require(config.credential)?;
        check_id(&config.namespace)?;
        config.check_target()?;
        if declaration.approval_text != config.approval_text()
            || declaration.destination != Self::destination_of(&config)?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if !milestones.has(platform, Stage::IngestMirror) {
            return Err(Outcome::CapabilityAbsent.into());
        }
        if matches!(config.mode, Mode::RelaySealed) && !relay_sealed_built(platform) {
            return Err(Outcome::CapabilityAbsent.into());
        }
        Self::persisted(config, store).await
    }
    /// A bridged pair's registration (PRD §6.11): made by the bridge itself when the pair space
    /// is live. There is no attacher and no declaration to adopt; the pair's lock and the
    /// bridge's own plaintext-recipient declaration are what name it.
    pub async fn pair(config: Config, store: BridgeStore) -> Result<Self> {
        if !matches!(config.mode, Mode::Mirror)
            || !matches!(config.placement, Placement::Service { .. })
            || matches!(config.platform, Platform::Voice)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        config.platform.require(config.credential)?;
        check_id(&config.namespace)?;
        config.check_target()?;
        store
            .put(key("pair-registration", &config.id)?, true)
            .await?;
        Self::persisted(config, store).await
    }
    /// Serve the pair `id` until `expires`, which is later than before.
    pub(crate) async fn extend_pair(
        store: BridgeStore,
        id: RegistrationId,
        expires: Timestamp,
    ) -> Result<Self> {
        let held = Self::open(store, id).await?;
        if !held.is_pair().await? {
            return Err(Outcome::PolicyDenied.into());
        }
        let key = held.key()?;
        held.store
            .transaction(move |tx| {
                let mut stored: Stored =
                    crate::store::get(tx, &key)?.ok_or(Error(Outcome::NotFound))?;
                stored.config.expires = stored.config.expires.max(expires);
                crate::store::put(tx, &key, &stored)
            })
            .await?;
        Self::open(held.store, id).await
    }
    /// Whether this registration is a bridged pair's: the pair's lock, not an authority
    /// registration, says whether it still stands.
    pub async fn is_pair(&self) -> Result<bool> {
        Ok(self
            .store
            .get::<bool>(key("pair-registration", &self.config.id)?)
            .await?
            .unwrap_or(false))
    }
    /// The registration `config` that a space may have been told of before it was kept here, so that
    /// it can be removed.
    pub async fn resume(config: Config, store: BridgeStore) -> Result<Self> {
        if !matches!(config.mode, Mode::Notify { .. }) {
            return Err(Outcome::PolicyDenied.into());
        }
        Self::persisted(config, store).await
    }
    async fn persisted(config: Config, store: BridgeStore) -> Result<Self> {
        let reg = Self {
            trace: None,
            lock: store.gate(config.id, false)?,
            ingest: store.ingest_gate(config.id)?,
            config,
            store,
        };
        match reg.store.get::<Stored>(reg.key()?).await? {
            Some(stored) if stored.config == reg.config => return Ok(reg),
            Some(_) => return Err(Outcome::CasConflict.into()),
            None => {}
        }
        reg.store
            .put(
                reg.key()?,
                Stored {
                    config: reg.config.clone(),
                    removed: false,
                },
            )
            .await?;
        Ok(reg)
    }
    fn key(&self) -> Result<Vec<u8>> {
        key("registration", &self.config.id)
    }
    /// Reconstruct only from this private store after replaying the independent authority feed.
    pub async fn open(store: BridgeStore, id: RegistrationId) -> Result<Self> {
        let s: Stored = store
            .get(key("registration", &id)?)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        let lock = store.gate(s.config.id, s.removed)?;
        let ingest = store.ingest_gate(s.config.id)?;
        Ok(Self {
            trace: None,
            config: s.config,
            store,
            lock,
            ingest,
        })
    }
    /// Record admission facts without platform credentials or destination names.
    pub fn with_trace(mut self, sink: Arc<dyn rtk_env::TraceSink>) -> Self {
        self.trace = Some(sink);
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }
    /// Storage errors never authorize destruction of a device.
    pub(crate) async fn ended(&self, now: Timestamp) -> Result<bool> {
        let stored: Stored = self
            .store
            .get(self.key()?)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        Ok(stored.removed || now >= stored.config.expires)
    }
    /// Whether the registration may act now: not removed, not revoked, not expired.
    pub async fn is_live(&self, now: Timestamp) -> bool {
        self.admit(now).await.is_ok()
    }
    /// The sequenced announcement of a mirror or relay-sealed attachment that admitted `bridge`.
    pub fn attachment(
        &self,
        bridge: PrincipalId,
        approved: Option<Approved>,
    ) -> Result<ControlPayload> {
        Ok(ControlPayload::Domain {
            name: ATTACHMENT.into(),
            body: rtk_codec::to_vec(&Attachment {
                declaration: self.declaration()?,
                bridge,
                approved,
            })
            .map_err(malformed)?,
        })
    }
    /// What the attacher relied on for this attachment, kept until it is announced.
    pub async fn approved(&self) -> Result<Option<Approved>> {
        self.store
            .get(key("attach-approved", &self.config.id)?)
            .await
    }
    /// The grant a bridge holds for an attachment it verified, and how much of it is spent: the
    /// standing scope's reach bound (PRD §6.9).
    pub async fn grant(&self) -> Result<Option<u64>> {
        self.store
            .get(key("standing-grant", &self.config.id)?)
            .await
    }
    /// Whether `message` may be admitted under the standing-scope approval the bridge verified:
    /// either it was already counted against the approval's reach or reach is left. The
    /// approval's expiry is the registration's, which every pass checks before it reads a
    /// message.
    pub async fn standing(
        &self,
        message: rtk_types::MessageRef,
    ) -> core::result::Result<(), Outcome> {
        // A bridged pair has no attachment to approve; its lock is what names it.
        if self.is_pair().await.map_err(|error| error.0)? {
            return Ok(());
        }
        let counted: Option<bool> = self
            .store
            .get(key("standing-counted", &(self.config.id, message.seq)).map_err(|e| e.0)?)
            .await
            .map_err(|error| error.0)?;
        if counted.is_some() {
            return Ok(());
        }
        let bound = self
            .grant()
            .await
            .map_err(|error| error.0)?
            .ok_or(Outcome::CeremonyRequired)?;
        let spent: u64 = self
            .store
            .get(key("standing-spent", &self.config.id).map_err(|error| error.0)?)
            .await
            .map_err(|error| error.0)?
            .unwrap_or(0);
        if spent >= bound {
            return Err(Outcome::PolicyDenied);
        }
        Ok(())
    }
    /// Spend one message of the standing scope's reach, once per message however often it is tried.
    pub async fn spend(&self, message: rtk_types::MessageRef) -> Result<()> {
        if self.is_pair().await? {
            return Ok(());
        }
        let id = self.config.id;
        let marker = key("standing-counted", &(id, message.seq))?;
        let spent_key = key("standing-spent", &id)?;
        let grant_key = key("standing-grant", &id)?;
        self.store
            .transaction(move |tx| {
                if crate::store::get::<bool>(tx, &marker)?.is_some() {
                    return Ok(());
                }
                let bound: u64 =
                    crate::store::get(tx, &grant_key)?.ok_or(Error(Outcome::CeremonyRequired))?;
                let spent: u64 = crate::store::get(tx, &spent_key)?.unwrap_or(0);
                if spent >= bound {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::store::put(tx, &spent_key, &(spent + 1))?;
                crate::store::put(tx, &marker, &true)
            })
            .await
    }
    /// What its attacher keeps about this registration under `name`.
    pub(crate) async fn get<T: Serialize + serde::de::DeserializeOwned + Send + 'static>(
        &self,
        name: &'static str,
    ) -> Result<Option<T>> {
        self.store.get(key(name, &self.config.id)?).await
    }
    pub(crate) async fn put<T: Serialize + Send + 'static>(
        &self,
        name: &'static str,
        value: T,
    ) -> Result<()> {
        self.store.put(key(name, &self.config.id)?, value).await
    }
    /// Count how often the delivery `request` carried may have reached the platform more than once
    /// (PRD §10.2, §10.6), before anything else says that it is over. Counted once for each request.
    pub(crate) async fn count_duplicates(
        &self,
        runner: &rtk_sdk::EffectRunner,
        carrier: SpaceId,
        request: rtk_types::RequestId,
    ) -> Result<()> {
        let more = runner
            .duplicates(carrier, request)
            .await
            .map_err(crate::error::mapped)?;
        if more == 0 {
            return Ok(());
        }
        let row = key(DUPLICATES, &self.config.id)?;
        self.store
            .transaction(move |tx| {
                let (total, mut counted): (u64, Vec<rtk_types::RequestId>) =
                    crate::store::get(tx, &row)?.unwrap_or_default();
                if counted.contains(&request) {
                    return Ok(());
                }
                // One flight of each part is open at a time, so only the last ones can come back.
                counted.push(request);
                counted.drain(..counted.len().saturating_sub(COUNTED));
                crate::store::put(tx, &row, &(total.saturating_add(more), counted))
            })
            .await
    }
    /// Whether the bridge of this attachment has been admitted to the space.
    pub async fn admitted(&self) -> Result<bool> {
        Ok(self
            .store
            .get::<bool>(key("attachment-admitted", &self.config.id)?)
            .await?
            .unwrap_or(false))
    }
    pub(crate) async fn mark_admitted(&self) -> Result<()> {
        self.store
            .put(key("attachment-admitted", &self.config.id)?, true)
            .await
    }
    /// The bridge endpoint an attacher admitted for this registration.
    pub async fn bridge(&self) -> Result<Option<PrincipalId>> {
        self.store
            .get(key("attachment-bridge", &self.config.id)?)
            .await
    }
    pub fn declaration(&self) -> Result<Declaration> {
        Self::declaration_of(&self.config)
    }
    /// The declaration `config` makes, before any registration exists to make it.
    pub fn declaration_of(config: &Config) -> Result<Declaration> {
        Ok(Declaration {
            registration: config.id,
            generation: config.generation,
            space: config.space,
            registrant: config.registrant,
            device: config.device,
            destination: Self::destination_of(config)?,
            expires: config.expires,
            approval_text: config.approval_text(),
        })
    }
    pub fn destination(&self) -> Result<Destination> {
        Self::destination_of(&self.config)
    }
    fn destination_of(config: &Config) -> Result<Destination> {
        let kind = match config.mode {
            Mode::Notify { opt_ins, .. } => {
                let mut events = [
                    "new-message",
                    "new-member",
                    "request",
                    "decision-pending",
                    "secret",
                    "digest",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect::<std::collections::BTreeSet<_>>();
                if opt_ins.mention {
                    events.insert("mention".into());
                }
                if opt_ins.reply {
                    events.insert("reply".into());
                }
                DestinationKind::Notify {
                    platform: config.platform.name().into(),
                    event_types: events,
                }
            }
            _ => DestinationKind::Bridge {
                platform: config.platform.name().into(),
                mode: config.mode.wire(),
            },
        };
        let mut d = Destination {
            id: DestinationId([0; 16]),
            name: if config.destination_name.is_empty() {
                config.namespace.clone()
            } else {
                config.destination_name.clone()
            },
            kind,
            placement: config.placement.clone(),
        };
        d.id = d.expected_id().map_err(mapped)?;
        Ok(d)
    }
    /// A read permit covers the last authorization check through the end of network I/O.
    /// Detach waits for already admitted calls and prevents queued callers from starting.
    pub(crate) async fn admit(&self, now: Timestamp) -> Result<OwnedRwLockReadGuard<bool>> {
        let lock = self.lock.clone().read_owned().await;
        self.require_live(*lock, now).await?;
        Ok(lock)
    }
    /// Serialize receipt creation without excluding outbound calls. Attachment metadata is
    /// randomized, so a retry must observe the first SDK receipt before preparing it again.
    pub(crate) async fn admit_ingest(
        &self,
        now: Timestamp,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>> {
        let ingest = self.ingest.clone().lock_owned().await;
        // Validate liveness while holding the read lock, then release it before any
        // attachment/network work. A concurrent authority removal must not be blocked;
        // callers re-check immediately before committing the SDK handoff.
        self.admit(now).await?;
        Ok(ingest)
    }
    async fn require_live(&self, removed: bool, now: Timestamp) -> Result<()> {
        let stored: Stored = self
            .store
            .get(self.key()?)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        let same = stored.config == self.config;
        let live = live(removed, stored.removed, same, self.config.expires, now);
        if let Some(sink) = &self.trace {
            sink.record(rtk_env::TraceRecord::new(
                "runtime.bridge.live",
                rtk_codec::to_vec(&(removed, stored.removed, same, self.config.expires))
                    .unwrap_or_default(),
                rtk_codec::to_vec(&live).unwrap_or_default(),
                now,
            ));
        }
        if !live {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(())
    }
    pub async fn remove(&self, journal: &impl RegistrationJournal) -> Result<()> {
        let mut removed = self.lock.write().await;
        let kind = if matches!(self.config.mode, Mode::Notify { .. }) {
            RegistrationKind::Notify
        } else {
            RegistrationKind::Bridge
        };
        journal
            .remove(&AuthorityEvent::RegistrationRemoved {
                space: self.config.space,
                registration: self.config.id,
                kind,
            })
            .await
            .map_err(mapped)?;
        *removed = true;
        self.store
            .put(
                self.key()?,
                Stored {
                    config: self.config.clone(),
                    removed: true,
                },
            )
            .await
    }
    /// Feed removals/revocations are applied before the daemon releases queued work.
    pub async fn apply_authority(&self, event: &AuthorityEvent) -> Result<()> {
        let removes = match event {
            AuthorityEvent::RegistrationRemoved {
                registration,
                space,
                kind,
            } => {
                *registration == self.config.id
                    && *space == self.config.space
                    && *kind
                        == if matches!(self.config.mode, Mode::Notify { .. }) {
                            RegistrationKind::Notify
                        } else {
                            RegistrationKind::Bridge
                        }
            }
            AuthorityEvent::DeviceRemoval { principal, device } => {
                *principal == self.config.registrant && *device == self.config.device
            }
            AuthorityEvent::Revocation { target, .. } => match target {
                rtk_proto::RevocationTarget::Principal(p) => *p == self.config.registrant,
                rtk_proto::RevocationTarget::Device { principal, device } => {
                    *principal == self.config.registrant && *device == self.config.device
                }
                _ => false,
            },
            _ => false,
        };
        if removes {
            let mut removed = self.lock.write().await;
            *removed = true;
            self.store
                .put(
                    self.key()?,
                    Stored {
                        config: self.config.clone(),
                        removed: true,
                    },
                )
                .await?;
        }
        Ok(())
    }
}

/// Concrete endpoint half of the broker's registration-journal assembly. The declaration
/// travels inside MLS and is acknowledged only after the endpoint observes sequencing.
pub struct EndpointPublisher<'a> {
    pub endpoint: &'a rtk_sdk::Endpoint,
    pub client: &'a rtk_sdk::BrokerClient,
}
impl rtk_broker::registration::DeclarationPublisher for EndpointPublisher<'_> {
    async fn publish(
        &self,
        space: SpaceId,
        declaration: &ControlPayload,
    ) -> rtk_broker::BrokerResult<rtk_types::MessageRef> {
        use rtk_types::HasOutcome;
        let convert = |e: rtk_sdk::SdkError| rtk_broker::BrokerError::refused(e.outcome());
        let info = self.endpoint.space_info(space).await.map_err(convert)?;
        let id = self
            .endpoint
            .send(rtk_sdk::Compose::new(
                space,
                info.main_thread,
                rtk_proto::Payload::Control(declaration.clone()),
            ))
            .await
            .map_err(convert)?;
        self.client
            .wait_accepted(id, std::time::Duration::from_secs(30))
            .await
            .map_err(convert)?;
        self.endpoint.sent_ref(id).await.map_err(convert)
    }
}

/// The authority-journal and inventory half of a notify registration (PRD §17.6, §19, §7.5).
/// Declaring is journal-first: the broker records the registration for its owner, the
/// declaration is sealed into the space, and only then does the plaintext inventory name the
/// notify destination. Removal is an authority event the broker commits before this returns.
pub struct NotifyJournal<'a> {
    endpoint: &'a rtk_sdk::Endpoint,
    client: &'a rtk_sdk::BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
    removal: std::sync::OnceLock<rtk_broker::wire::NotifyRemoved>,
}
impl<'a> NotifyJournal<'a> {
    pub fn new(
        endpoint: &'a rtk_sdk::Endpoint,
        client: &'a rtk_sdk::BrokerClient,
        space: SpaceId,
        registration: RegistrationId,
    ) -> Self {
        Self {
            endpoint,
            client,
            space,
            registration,
            removal: Default::default(),
        }
    }
    /// The broker's acknowledgement of the removal this journal committed, once it has.
    pub fn into_removal(self) -> Option<rtk_broker::wire::NotifyRemoved> {
        self.removal.into_inner()
    }
}
impl RegistrationJournal for NotifyJournal<'_> {
    async fn declare(&self, declaration: &ControlPayload) -> rtk_webhooks::Result<()> {
        use rtk_broker::registration::DeclarationPublisher;
        use rtk_types::HasOutcome;
        let convert = |error: rtk_sdk::SdkError| {
            rtk_webhooks::Error::new(error.outcome(), "notify publication")
        };
        let wait = std::time::Duration::from_secs(30);
        let _: rtk_broker::wire::AuthorityAck = self
            .client
            .request(
                &rtk_broker::wire::NotifyDeclare {
                    space: self.space,
                    registration: self.registration,
                },
                wait,
            )
            .await
            .map_err(convert)?;
        EndpointPublisher {
            endpoint: self.endpoint,
            client: self.client,
        }
        .publish(self.space, declaration)
        .await
        .map_err(|error| rtk_webhooks::Error::new(error.outcome(), "notify declaration"))?;
        let ControlPayload::Domain { body, .. } = declaration else {
            return Err(rtk_webhooks::Error::new(
                Outcome::Malformed,
                "notify declaration",
            ));
        };
        let declaration: Declaration = rtk_codec::from_slice(body)
            .map_err(|_| rtk_webhooks::Error::new(Outcome::Malformed, "notify declaration"))?;
        let id = self
            .endpoint
            .publish_notify_destination(self.space, declaration.destination, false)
            .await
            .map_err(convert)?;
        self.client.wait_accepted(id, wait).await.map_err(convert)?;
        Ok(())
    }
    async fn remove(&self, event: &AuthorityEvent) -> rtk_webhooks::Result<()> {
        use rtk_types::HasOutcome;
        if event
            != &(AuthorityEvent::RegistrationRemoved {
                space: self.space,
                registration: self.registration,
                kind: RegistrationKind::Notify,
            })
        {
            return Err(rtk_webhooks::Error::new(
                Outcome::PolicyDenied,
                "notify removal binding",
            ));
        }
        let committed: rtk_broker::wire::NotifyRemoved = self
            .client
            .request(
                &rtk_broker::wire::NotifyRemove {
                    space: self.space,
                    registration: self.registration,
                },
                std::time::Duration::from_secs(30),
            )
            .await
            .map_err(|error| rtk_webhooks::Error::new(error.outcome(), "notify removal journal"))?;
        self.removal.set(committed).map_err(|_| {
            rtk_webhooks::Error::new(Outcome::CasConflict, "duplicate notify acknowledgement")
        })
    }
}
