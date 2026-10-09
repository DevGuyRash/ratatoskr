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

pub const MIRROR_APPROVAL: &str = "this platform keeps what it receives.";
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
    pub fn wire(&self) -> BridgeMode {
        match self {
            Self::Notify { .. } => BridgeMode::Notify,
            Self::Mirror => BridgeMode::Mirror,
            Self::RelaySealed => BridgeMode::RelaySealed,
        }
    }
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
    pub namespace: String,
    pub target: String,
    pub placement: Placement,
    pub expires: Timestamp,
}
impl Config {
    pub fn approval_text(&self) -> String {
        match self.mode {
            Mode::Notify { .. } => format!(
                "Activity of this space is reported to {} for 1 member (notify).",
                self.platform.name()
            ),
            Mode::Mirror => format!("{}: {MIRROR_APPROVAL}", self.platform.name()),
            Mode::RelaySealed => format!(
                "{} Visible to mail providers: {}.",
                RELAY_LABEL, UNPROTECTED_FIELDS
            ),
        }
    }
}
pub const RELAY_LABEL: &str =
    "encrypted from the bridge to your key; the bridge operator can read it,";
pub const UNPROTECTED_FIELDS: &str = "envelope and header sender and recipient addresses; Date; message size; outer MIME structure (one encrypted part); Message-ID; In-Reply-To; References; transport path; timing";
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
    pub(crate) config: Config,
    pub(crate) store: BridgeStore,
    lock: Arc<RwLock<bool>>,
}
impl Registration {
    pub async fn create(
        config: Config,
        checks: RegistrationChecks,
        milestones: &Milestones,
        store: BridgeStore,
        journal: &impl RegistrationJournal,
        now: Timestamp,
    ) -> Result<Self> {
        config.platform.require(config.credential)?;
        checks.authority.map_err(Error)?;
        checks.space_policy.map_err(Error)?;
        check_id(&config.namespace)?;
        check_id(&config.target)?;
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
        if matches!(config.mode, Mode::RelaySealed)
            && (config.platform != Platform::Email || !cfg!(feature = "openpgp"))
        {
            return Err(Outcome::CapabilityAbsent.into());
        }
        let lock = store.gate(config.id, false)?;
        let reg = Self {
            config,
            store,
            lock,
        };
        if reg.store.get::<Stored>(reg.key()?).await?.is_some() {
            return Err(Outcome::CasConflict.into());
        }
        // Publishing is the assembler's journal-first authority + sealed egress declaration
        // operation. A failure never makes the local registration usable.
        journal
            .declare(&ControlPayload::Domain {
                name: "rtk-bridges.registration".into(),
                body: rtk_codec::to_vec(&(&reg.config, reg.destination()?)).map_err(malformed)?,
            })
            .await
            .map_err(mapped)?;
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
        Ok(Self {
            config: s.config,
            store,
            lock,
        })
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn destination(&self) -> Result<Destination> {
        let kind = match self.config.mode {
            Mode::Notify { opt_ins, .. } => {
                let mut events = [
                    "new-message",
                    "new-member",
                    "request",
                    "decision-pending",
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
                    platform: self.config.platform.name().into(),
                    event_types: events,
                }
            }
            _ => DestinationKind::Bridge {
                platform: self.config.platform.name().into(),
                mode: self.config.mode.wire(),
            },
        };
        let mut d = Destination {
            id: DestinationId([0; 16]),
            name: self.config.namespace.clone(),
            kind,
            placement: self.config.placement.clone(),
        };
        d.id = d.expected_id().map_err(mapped)?;
        Ok(d)
    }
    /// A read permit covers the last authorization check through the end of network I/O.
    /// Detach waits for already admitted calls and prevents queued callers from starting.
    pub(crate) async fn admit(&self, now: Timestamp) -> Result<OwnedRwLockReadGuard<bool>> {
        let lock = self.lock.clone().read_owned().await;
        let stored: Stored = self
            .store
            .get(self.key()?)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        if *lock || stored.removed || stored.config != self.config || now >= self.config.expires {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(lock)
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
