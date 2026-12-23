//! Authority-journal events (§19 and the §14.4 operator escape hatch), committed journal-first
//! (an event is committed exactly when its append to the independent authority journal is
//! durable) and applied to the primary store from the journal.
//!
//! Each event carries what restore needs to rebuild the state it changes: a high-water mark
//! alone would only record that something happened. Where the state is a document another crate
//! defines (a role, a broker-enforced policy, a consent filter), the event carries that crate's
//! encoding.

use rtk_crypto::X25519Public;
use rtk_types::{
    DeviceId, Discoverability, Generation, LinkId, OrgId, PrincipalId, RegistrationId,
    SecretHandleId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::burn::BurnNotice;
use crate::consent::SignedControllerStatement;
use crate::ids::{BrokerId, ControllerKeyId, RevocationId};
use crate::journal::{DedupKey, Scope};
use crate::sign::tagged_digest;

/// The authority-journal categories of §19 and the request force-close of §14.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AuthorityCategory {
    /// 1. Revocations, including secret and external-key binding revocations.
    Revocation,
    /// 2. Role downgrades.
    RoleDowngrade,
    /// 3. Controller-set changes and their vetoes.
    ControllerSet,
    /// 4. Burns and the burn feed.
    Burn,
    /// 5. Device removals and custodian-key revocations.
    DeviceRemoval,
    /// 6. Policy generations and consent generations.
    Generation,
    /// 7. Visibility changes (listing and unlisting).
    Visibility,
    /// 8. Sequencer generations.
    SequencerGeneration,
    /// 9. KT heads.
    KtHead,
    /// 10. Link revocations and expiries.
    LinkEnd,
    /// 11. Webhook registration removals, bridge detachments, notify registration removals.
    RegistrationRemoval,
    /// 12. Broker-enforced consent filter changes.
    ConsentFilter,
    /// Operator force-close restrictions and their unfinished work (§14.4).
    RequestForceClose,
}

/// What a revocation revokes (§4.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevocationTarget {
    /// A device.
    Device {
        /// Its principal.
        principal: PrincipalId,
        /// The device.
        device: DeviceId,
    },
    /// A principal.
    Principal(PrincipalId),
    /// A secret.
    Secret {
        /// The space it was created in.
        space: SpaceId,
        /// The secret.
        handle: SecretHandleId,
    },
    /// An external-key role binding.
    ExternalBinding {
        /// The principal.
        principal: PrincipalId,
        /// The bound key.
        key: ControllerKeyId,
    },
}

/// How a link ended (§13.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkEnd {
    /// Revoked.
    Revoked,
    /// Expired.
    Expired,
    /// Serving stopped after a source burn, author restriction or creator authority loss.
    ServingRevoked,
}

/// Which registration was removed (§17.3, §17.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationKind {
    /// A webhook registration.
    Webhook,
    /// A bridge attachment.
    Bridge,
    /// A notify registration.
    Notify,
}

/// Whose visibility changed (§13.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VisibilityTarget {
    /// A space.
    Space(SpaceId),
    /// A principal.
    Principal(PrincipalId),
}

/// When a principal does not want to be woken (§11.2): one stretch of every day on its own clock,
/// and the highest wake that still gets through in it. The broker computes grants from it, so it
/// is disclosed to the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuietHours {
    /// The first quiet minute of the day.
    pub from_minute: u16,
    /// The first minute after it; before `from_minute` when the stretch passes midnight.
    pub until_minute: u16,
    /// The principal's clock, in minutes east of UTC.
    pub utc_offset_minutes: i16,
    /// The highest wake level granted meanwhile.
    pub ceiling: rtk_types::WakeLevel,
}
impl QuietHours {
    /// Minutes in a day.
    pub const DAY: u16 = 24 * 60;

    /// Whether the times are times of day, the stretch is not empty, the offset is one a clock
    /// has, and the ceiling withholds something.
    pub fn is_valid(&self) -> bool {
        self.from_minute < Self::DAY
            && self.until_minute < Self::DAY
            && self.from_minute != self.until_minute
            && self.utc_offset_minutes.unsigned_abs() <= 14 * 60
            && self.ceiling < rtk_types::WakeLevel::Interrupt
    }
}

/// An authority event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorityEvent {
    /// Operator force-close, including the content-free delivery-owned unfinished-work record (§14.4).
    RequestForceClose {
        space: SpaceId,
        request: rtk_types::RequestId,
        operator: PrincipalId,
        device: DeviceId,
        #[serde(with = "serde_bytes")]
        report: Vec<u8>,
    },
    /// A revocation.
    Revocation {
        /// The revocation's ID.
        id: RevocationId,
        /// What it revokes.
        target: RevocationTarget,
        /// The declared compromise time, when one is stated.
        compromised_since: Option<Timestamp>,
        /// When it was requested.
        at: Timestamp,
    },
    /// A role downgrade: the new role version.
    RoleDowngrade {
        /// The space.
        space: SpaceId,
        /// The role.
        role: String,
        /// The new version.
        version: u64,
        /// The signed role document, as `rtk-policy` encodes it.
        #[serde(with = "serde_bytes")]
        document: Vec<u8>,
    },
    /// A controller-set change for a principal.
    ControllerSetChange(SignedControllerStatement),
    /// A veto of a pending controller-set change.
    ControllerVeto(SignedControllerStatement),
    /// A principal identity record that controller keys do not sign: a veto by one of the
    /// principal's devices, its recovery signer or its identity authority, or a recovery or
    /// re-issuance event that opens an objection window (§4.6, §12.9), as `rtk-identity`
    /// encodes it.
    IdentityRecord {
        /// The principal.
        principal: PrincipalId,
        /// The record, in `rtk-identity`'s encoding.
        #[serde(with = "serde_bytes")]
        record: Vec<u8>,
    },
    /// A burn: the burn-feed entry.
    Burn(BurnNotice),
    /// A device removal.
    DeviceRemoval {
        /// The principal.
        principal: PrincipalId,
        /// The device.
        device: DeviceId,
    },
    /// A custodian-key revocation.
    CustodianKeyRevocation {
        /// The principal.
        principal: PrincipalId,
        /// The device the key belonged to.
        device: DeviceId,
        /// The revoked key.
        custodian_key: X25519Public,
    },
    /// A new policy generation for a space, with the broker-enforced policy.
    PolicyGeneration {
        /// The space.
        space: SpaceId,
        /// The generation.
        generation: Generation,
        /// The broker-enforced policy, as `rtk-policy` encodes it.
        #[serde(with = "serde_bytes")]
        policy: Vec<u8>,
    },
    /// A new consent generation `cg` of a principal's projection in a space.
    ConsentGeneration {
        /// The space.
        space: SpaceId,
        /// The principal.
        principal: PrincipalId,
        /// The consent generation.
        generation: u64,
    },
    /// A listing or unlisting.
    VisibilityChange {
        /// Whose visibility.
        target: VisibilityTarget,
        /// The new visibility.
        visibility: Discoverability,
    },
    /// A new sequencer generation for a space.
    SequencerGeneration {
        /// The space.
        space: SpaceId,
        /// The generation.
        generation: Generation,
        /// The broker holding it.
        broker: BrokerId,
        /// The digest of the succession statement, for a federation succession.
        succession: Option<[u8; 32]>,
    },
    /// A KT head.
    KtHead {
        /// The org whose log it is.
        org: OrgId,
        /// The tree size.
        tree_size: u64,
        /// The root hash.
        root_hash: [u8; 32],
    },
    /// A link revocation or expiry.
    LinkEnded {
        /// The space the link reaches.
        space: SpaceId,
        /// The link.
        link: LinkId,
        /// How it ended.
        end: LinkEnd,
    },
    /// The durable owner binding of a registration; replay must retain it before removal.
    RegistrationDeclared {
        space: SpaceId,
        registration: RegistrationId,
        kind: RegistrationKind,
        registrant: PrincipalId,
    },
    /// A webhook, bridge, or notify registration removal.
    RegistrationRemoved {
        /// The space.
        space: SpaceId,
        /// The registration.
        registration: RegistrationId,
        /// Its kind.
        kind: RegistrationKind,
    },
    /// A broker-enforced consent filter change.
    ConsentFilterChange {
        /// The principal.
        principal: PrincipalId,
        /// The filter's version.
        version: u64,
        /// The attenuated filter token, as `rtk-policy` encodes it.
        #[serde(with = "serde_bytes")]
        filter: Vec<u8>,
    },
    /// A change of the quiet hours the broker applies to a principal's wakes (§11.2).
    QuietHoursChange {
        /// The principal.
        principal: PrincipalId,
        /// When the principal chose them. The latest choice is in force.
        at: Timestamp,
        /// The hours, or none.
        hours: Option<QuietHours>,
    },
}

impl AuthorityEvent {
    /// The §19 category.
    pub fn category(&self) -> AuthorityCategory {
        match self {
            AuthorityEvent::RequestForceClose { .. } => AuthorityCategory::RequestForceClose,
            AuthorityEvent::Revocation { .. } => AuthorityCategory::Revocation,
            AuthorityEvent::RoleDowngrade { .. } => AuthorityCategory::RoleDowngrade,
            AuthorityEvent::ControllerSetChange(_)
            | AuthorityEvent::ControllerVeto(_)
            | AuthorityEvent::IdentityRecord { .. } => AuthorityCategory::ControllerSet,
            AuthorityEvent::Burn(_) => AuthorityCategory::Burn,
            AuthorityEvent::DeviceRemoval { .. }
            | AuthorityEvent::CustodianKeyRevocation { .. } => AuthorityCategory::DeviceRemoval,
            AuthorityEvent::PolicyGeneration { .. } | AuthorityEvent::ConsentGeneration { .. } => {
                AuthorityCategory::Generation
            }
            AuthorityEvent::VisibilityChange { .. } => AuthorityCategory::Visibility,
            AuthorityEvent::SequencerGeneration { .. } => AuthorityCategory::SequencerGeneration,
            AuthorityEvent::KtHead { .. } => AuthorityCategory::KtHead,
            AuthorityEvent::LinkEnded { .. } => AuthorityCategory::LinkEnd,
            AuthorityEvent::RegistrationDeclared { .. }
            | AuthorityEvent::RegistrationRemoved { .. } => AuthorityCategory::RegistrationRemoval,
            // Both are what a recipient chose to have the broker enforce.
            AuthorityEvent::ConsentFilterChange { .. }
            | AuthorityEvent::QuietHoursChange { .. } => AuthorityCategory::ConsentFilter,
        }
    }

    /// The journal scope whose sequencer owns the event.
    pub fn scope(&self) -> Scope {
        match self {
            AuthorityEvent::RequestForceClose { space, .. } => Scope::Space(*space),
            AuthorityEvent::Revocation { target, .. } => match target {
                RevocationTarget::Device { principal, .. }
                | RevocationTarget::ExternalBinding { principal, .. } => {
                    Scope::Principal(*principal)
                }
                RevocationTarget::Principal(principal) => Scope::Principal(*principal),
                RevocationTarget::Secret { space, .. } => Scope::Space(*space),
            },
            AuthorityEvent::ControllerSetChange(statement)
            | AuthorityEvent::ControllerVeto(statement) => {
                Scope::Principal(statement.statement.principal)
            }
            AuthorityEvent::DeviceRemoval { principal, .. }
            | AuthorityEvent::CustodianKeyRevocation { principal, .. }
            | AuthorityEvent::ConsentFilterChange { principal, .. }
            | AuthorityEvent::QuietHoursChange { principal, .. }
            | AuthorityEvent::IdentityRecord { principal, .. } => Scope::Principal(*principal),
            AuthorityEvent::RoleDowngrade { space, .. }
            | AuthorityEvent::PolicyGeneration { space, .. }
            | AuthorityEvent::ConsentGeneration { space, .. }
            | AuthorityEvent::SequencerGeneration { space, .. }
            | AuthorityEvent::LinkEnded { space, .. }
            | AuthorityEvent::RegistrationDeclared { space, .. }
            | AuthorityEvent::RegistrationRemoved { space, .. } => Scope::Space(*space),
            AuthorityEvent::Burn(notice) => Scope::Space(notice.space),
            AuthorityEvent::VisibilityChange { target, .. } => match target {
                VisibilityTarget::Space(space) => Scope::Space(*space),
                VisibilityTarget::Principal(principal) => Scope::Principal(*principal),
            },
            AuthorityEvent::KtHead { org, .. } => Scope::Org(*org),
        }
    }

    /// The journal deduplication key: a retried event yields the same key (§19).
    pub fn dedup_key(&self) -> Result<DedupKey, ProtoError> {
        Ok(DedupKey(tagged_digest(
            "ratatoskr.journal.authority",
            self,
        )?))
    }

    /// The journal entry body: the event's RCE encoding.
    pub fn to_body(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(rtk_codec::to_vec(self)?)
    }

    /// Decode a journal entry body.
    pub fn from_body(body: &[u8]) -> Result<Self, ProtoError> {
        Ok(rtk_codec::from_slice(body)?)
    }
}
