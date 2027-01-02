//! Spaces (§6.1, §6.2, §6.11, §6.15), threads, and admission (§4.3): creation from signed
//! templates, join-consent before any Welcome exists, checks (a)–(f) at every member before a
//! commit that adds a leaf is merged, and the locked direct and note-to-self spaces.
//!
//! The join flow, in its enforced order (§4.3, spec 02 §4.1):
//! 1. a member signs an [`Invitation`] naming the space, its policy and label. Direct invitations
//!    require `invite`. Community requests require `admit`. Other requests accept either right.
//! 2. the invitee's endpoint evaluates its consent manifest; on `allow` it generates a
//!    KeyPackage and signs a join-consent bound to it ([`JoinOffer`]);
//! 3. the committer verifies the consent and runs checks (a)–(f) before OpenMLS derives any
//!    Welcome secret, sends the admission data to the members, then the Add commit;
//! 4. once the broker sequences the commit and it is merged, the [`Welcome`] is released;
//! 5. the invitee re-checks its manifest before touching the Welcome.

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{KeyClass, StatementClass};
use rtk_env::log::{Step, note};
use rtk_identity::{
    AdmissionRequest, AdmissionRight, EndpointAdmissionPolicy, MembershipLock as AdmissionLock,
};
use rtk_mls::{CommitSummary, Group, GroupPolicy, KeyPackage, MembershipLock};
use rtk_policy::{
    CapabilityIssuer, CapabilityRoot, Right, SpaceTemplate, TemplateDocument, TemplatePolicy,
    TemplatePublisher,
};
use rtk_proto::{
    ConsentAction, ControlPayload, DeviceCertificate, HeaderBurnClass, JoinConsent, KeyPackageRef,
    Payload, Signed, Statement,
};
use rtk_types::{
    Confidentiality, ConfidentialityLabel, DeviceId, Discoverability, DurationMs, Generation,
    Outcome, PrincipalId, RetentionClass, Seq, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::IdentityCard;
use crate::endpoint::{Ctx, Endpoint, with_mls};
use crate::error::{Result, SdkError};
use crate::facts;
use crate::keys::{SealedLocal, seal_local};
use crate::outbox::{self, Compose, OutboxId};
use crate::permission;
use crate::removal::RemovalCause;
use crate::store::{Tx, kind};

/// What kind of space this is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpaceKind {
    /// A general space; membership is whatever admission allows.
    Group,
    /// A direct space locked to this principal and one peer: `pair(P, Q)` (§6.11).
    Direct {
        /// The other principal.
        peer: PrincipalId,
    },
    /// A note-to-self space locked to this principal: `solo(P)` (§6.11).
    Solo,
    /// A conversation through one bridge. The platform identity itself has no MLS leaf.
    BridgedPair {
        bridge: PrincipalId,
        platform: String,
        platform_user: String,
        linked_principal: Option<PrincipalId>,
        counterpart: PrincipalId,
    },
}

pub(crate) fn control_requirement() -> Result<rtk_types::CapabilityId> {
    rtk_types::capabilities::SPACE_CONTROLS
        .parse()
        .map_err(|_| SdkError::Invalid("capability id"))
}

impl SpaceKind {
    /// Derive MLS membership, mandatory capabilities and initial principals from the
    /// authenticated space kind (§6.11). Space options may add more capabilities.
    pub fn initial_group(
        &self,
        me: PrincipalId,
        history_none: bool,
    ) -> Result<(GroupPolicy, Vec<PrincipalId>)> {
        let (membership, mut required, principals) = match self.clone() {
            SpaceKind::Group => (MembershipLock::Unlocked, BTreeSet::new(), vec![me]),
            SpaceKind::Direct { peer } => {
                let direct = "space.direct"
                    .parse()
                    .map_err(|_| SdkError::Invalid("capability id"))?;
                (
                    MembershipLock::Pair(me, peer),
                    BTreeSet::from([direct]),
                    vec![me, peer],
                )
            }
            SpaceKind::Solo => (MembershipLock::Solo(me), BTreeSet::new(), vec![me]),
            SpaceKind::BridgedPair {
                bridge,
                platform,
                platform_user,
                linked_principal,
                counterpart,
            } => {
                if bridge != me
                    || bridge == counterpart
                    || linked_principal == Some(bridge)
                    || linked_principal == Some(counterpart)
                    || platform.is_empty()
                    || platform.len() > 128
                    || platform_user.is_empty()
                    || platform_user.len() > 256
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let mut principals = vec![bridge, counterpart];
                principals.extend(linked_principal);
                (
                    MembershipLock::BridgedPair {
                        bridge,
                        platform,
                        platform_user,
                        linked_principal,
                        counterpart,
                    },
                    BTreeSet::from([rtk_types::capabilities::SPACE_BRIDGED_PAIR
                        .parse()
                        .map_err(|_| SdkError::Invalid("capability id"))?]),
                    principals,
                )
            }
        };
        required.insert(control_requirement()?);
        let group = GroupPolicy {
            required,
            membership,
            // `team` keeps no history for later members; elsewhere members may re-share it under
            // its authors' consent (§7.3).
            history: if history_none {
                rtk_mls::HistoryPolicy::None
            } else {
                rtk_mls::HistoryPolicy::ReShare
            },
            ..GroupPolicy::default()
        };
        Ok((group, principals))
    }

    /// Check the invitation's membership and mandatory capabilities before
    /// using its group policy to select contact or admission consent.
    pub fn verify_membership(&self, creator: PrincipalId, group: &GroupPolicy) -> Result<()> {
        let controls = control_requirement()?;
        if !group.required.contains(&controls) {
            return Err(Outcome::UnsupportedRequirement { id: controls }.into());
        }
        let (expected, _) = self.initial_group(creator, false)?;
        if group.membership != expected.membership || !expected.required.is_subset(&group.required)
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        Ok(())
    }

    /// §6.11. Preview the same membership lock and reader disclosure as space creation.
    pub fn bridged_label(
        &self,
        creator: PrincipalId,
    ) -> Result<Option<(ConfidentialityLabel, String)>> {
        let (group, _) = self.initial_group(creator, false)?;
        Ok(bridged_label(&group.membership))
    }
}

/// What a bridged pair space says of itself, and the best label it can have.
pub(crate) fn bridged_label(lock: &MembershipLock) -> Option<(ConfidentialityLabel, String)> {
    let MembershipLock::BridgedPair {
        bridge,
        platform,
        platform_user,
        ..
    } = lock
    else {
        return None;
    };
    // The lock keeps the platform's registered name.
    let platform = crate::platform_display(platform).unwrap_or(platform);
    Some((
        ConfidentialityLabel::Sealed,
        format!(
            "Bridged conversation with {platform_user} through {bridge} on {platform}. The bridge operator and {platform} read everything here."
        ),
    ))
}

/// A space's verification and participation state at this endpoint (§7.7, §4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpaceState {
    /// The local group exists, but its first broker record has not been acknowledged yet.
    PendingPublication,
    /// Operating normally.
    Active,
    /// A commit failed admission or a fork was detected: sending and automation stop, the
    /// evidence is kept (§7.7).
    Contradicted,
    /// MLS state was discarded after a restore; the space waits for this device's fresh leaf
    /// to be admitted again (§4.6).
    Rejoining,
    /// This device was removed.
    Removed,
    /// A self-remove was submitted; only its removal commits are processed (§12.4).
    Leaving,
    /// A signed close statement was sequenced (§8.4): nothing new is sent or admitted, and what
    /// the members hold stays readable under the space's retention policy.
    Closed,
}

/// The policy bundle every member holds (§6.1): the template's full policy, the space's label,
/// retention envelope, default burn class, size buckets, its capability root and its members'
/// rights. Its generation is the header's `policy_generation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpacePolicy {
    /// Sequenced admission and destination policy, PRD §3.5 and §7.5.
    pub labels: rtk_labels::labels::SpaceLabelPolicy,
    /// Member-visible name, covered by the creator's policy statement and sealed invitation.
    pub name: String,
    /// Complete retention disclosure, including permitted triggers and audit policy.
    pub retention_options: Option<crate::space_management::RetentionOptions>,
    /// The template it was created from.
    pub template: SpaceTemplate,
    /// The template's policy as applied.
    pub policy: TemplatePolicy,
    /// Base confidentiality of the signed policy. The live label also depends on local evidence.
    pub label: ConfidentialityLabel,
    /// Direct, solo, or general.
    pub kind: SpaceKind,
    /// The policy generation.
    pub generation: Generation,
    /// The retention floor.
    pub retention_floor: DurationMs,
    /// The retention ceiling.
    pub retention_ceiling: Option<DurationMs>,
    /// Signed retrospective time limits on earlier messages (§8.3).
    pub tightenings: Vec<rtk_retention::policy::Tightening>,
    /// The default burn class of messages.
    pub default_burn: HeaderBurnClass,
    /// The size-padding buckets the space chose (§5); empty while it uses the default ones.
    pub buckets: Vec<u32>,
    /// The root key of the space's capability tokens.
    pub capability_root: CapabilityRoot,
    /// Each member principal's rights.
    pub rights: BTreeMap<PrincipalId, BTreeSet<Right>>,
    /// `kt-max-staleness` for admissions.
    pub kt_max_staleness: DurationMs,
    /// How recently a member must have verified the space to send content (§7.7).
    pub verified_within: crate::VerifiedWithin,
    /// The independent witnesses an admission's KT head needs.
    pub witness_k: u64,
    /// The creating principal.
    pub creator: PrincipalId,
    /// How many distinct named approvers an operation needing approval requires (§6.9).
    pub approval_threshold: usize,
    /// The declared auditor member, visible to everyone (§8.9); `incident` requires one.
    pub auditor: Option<PrincipalId>,
    /// Signed current authority revisions, carried in invitations and sequenced controls.
    pub authority: BTreeMap<PrincipalId, Signed<crate::authority::AuthoritySnapshot>>,

    pub recovery: Option<crate::RecoveryMembership>,
    /// Named roles (§12.2): each role's current signed version, sequenced in the space.
    pub roles: BTreeMap<String, Signed<crate::governance::RoleEdit>>,
    /// Sequenced scoped grants (§12.3) that could still count when they were last applied.
    pub grants: Vec<Signed<crate::governance::GrantIssuance>>,
    /// Tightenings since each signed wake grant, indexed by its first revocation ID (§12.2).
    pub grant_wake_bounds: BTreeMap<Vec<u8>, rtk_wake::WakeBounds>,
    /// The replacement authority in force (§12.2), once an emergency loosening issued one.
    pub replacement: Option<crate::governance::Replacement>,
    /// Identifiers of sequenced grants that ended early (§4.10, §12.3), each kept until the grant
    /// would have expired.
    pub revoked: BTreeMap<Vec<u8>, Timestamp>,
    /// Revoked identifiers no sequenced grant carries, by the member that revoked them.
    pub unsequenced: BTreeMap<PrincipalId, BTreeMap<Vec<u8>, Timestamp>>,
    /// What members that left held by name (§12.2).
    pub departed: crate::governance::Departed,
    /// The keys member devices certified to issue capabilities under (§4.10), by device.
    pub issuers: BTreeMap<DeviceId, Signed<crate::capability::IssuerKey>>,
    /// The space's open join links and the guests that came by one (§13.5, `join_link`).
    pub join_links: crate::JoinLinks,
    /// The broker identities this space can move to (§18.4).
    pub succession: Option<rtk_broker::succession::Plan>,
    /// Who may write a register, where not every member that may send does (§6.13), by name.
    pub register_writers: BTreeMap<String, RegisterWriters>,
    /// The rights messages from linked platform accounts may carry above the guest ceiling, as far
    /// as their principal holds them (§17.6), out of [`rtk_policy::LINKED_CEILING`].
    pub linked_ceiling: BTreeSet<Right>,
    /// What the space's directory card says beside what follows from its state (§13.1).
    pub card: crate::directory::SpaceCard,
    /// Who admits by rule, and whom (§13.2), in the auto-admit mode only.
    pub auto_admit: Option<crate::AutoAdmitRule>,
    /// Who was declared to receive reports (§9.4), once anybody or nobody was.
    pub reporting: Option<crate::ReportingPolicy>,
    /// Where the latest changes of who may do what stand (§7.11).
    pub changes: crate::AuthorityChanges,
    /// Previous separation and key count when the last change to these
    /// requirements lowered either of them (§25 F1). Covered by the policy signature.
    pub lowered_from: Option<(rtk_types::ControllerSeparation, u8)>,
}

/// Who may write a restricted register (§6.13): the holders of the named roles and the named
/// members, each still needing `send`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterWriters {
    /// Named roles of the space (§12.2).
    pub roles: BTreeSet<String>,
    /// Members by name.
    pub principals: BTreeSet<PrincipalId>,
}
// PRD §4.2 / §22.8: this changed record has an explicit version. RCE defaults cannot
// migrate a signed field layout; legacy records are refused before decoding the payload.
// Roles, grants and replacement authority joined the bundle after this version: a policy
// without them encodes exactly as before (they are omitted while empty), and a policy encoded
// before them decodes with none, so signatures over either keep verifying.
#[derive(Serialize, Deserialize)]
#[serde(remote = "SpacePolicy", deny_unknown_fields)]
struct SpacePolicyFieldsV2 {
    labels: rtk_labels::labels::SpaceLabelPolicy,

    name: String,

    retention_options: Option<crate::space_management::RetentionOptions>,

    template: SpaceTemplate,

    policy: TemplatePolicy,

    label: ConfidentialityLabel,

    kind: SpaceKind,

    generation: Generation,

    retention_floor: DurationMs,

    retention_ceiling: Option<DurationMs>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tightenings: Vec<rtk_retention::policy::Tightening>,
    default_burn: HeaderBurnClass,

    buckets: Vec<u32>,

    capability_root: CapabilityRoot,

    rights: BTreeMap<PrincipalId, BTreeSet<Right>>,

    kt_max_staleness: DurationMs,

    witness_k: u64,

    creator: PrincipalId,

    approval_threshold: usize,

    auditor: Option<PrincipalId>,

    authority: BTreeMap<PrincipalId, Signed<crate::authority::AuthoritySnapshot>>,
    recovery: Option<crate::RecoveryMembership>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    roles: BTreeMap<String, Signed<crate::governance::RoleEdit>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    grants: Vec<Signed<crate::governance::GrantIssuance>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    grant_wake_bounds: BTreeMap<Vec<u8>, rtk_wake::WakeBounds>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replacement: Option<crate::governance::Replacement>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    revoked: BTreeMap<Vec<u8>, Timestamp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    issuers: BTreeMap<DeviceId, Signed<crate::capability::IssuerKey>>,
    #[serde(default, skip_serializing_if = "crate::VerifiedWithin::is_default")]
    verified_within: crate::VerifiedWithin,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    unsequenced: BTreeMap<PrincipalId, BTreeMap<Vec<u8>, Timestamp>>,
    #[serde(default, skip_serializing_if = "crate::governance::Departed::is_empty")]
    departed: crate::governance::Departed,
    #[serde(default, skip_serializing_if = "crate::JoinLinks::is_empty")]
    join_links: crate::JoinLinks,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    register_writers: BTreeMap<String, RegisterWriters>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    linked_ceiling: BTreeSet<Right>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    succession: Option<rtk_broker::succession::Plan>,
    #[serde(default, skip_serializing_if = "crate::directory::SpaceCard::is_empty")]
    card: crate::directory::SpaceCard,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_admit: Option<crate::AutoAdmitRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reporting: Option<crate::ReportingPolicy>,
    #[serde(default, skip_serializing_if = "crate::AuthorityChanges::is_empty")]
    changes: crate::AuthorityChanges,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lowered_from: Option<(rtk_types::ControllerSeparation, u8)>,
}
#[derive(Serialize)]
struct SpacePolicyRef<'a>(#[serde(with = "SpacePolicyFieldsV2")] &'a SpacePolicy);
/// The payload decodes as a map, so the fields that are omitted while empty may be absent.
struct SpacePolicyOwned(SpacePolicy);
impl<'de> Deserialize<'de> for SpacePolicyOwned {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = SpacePolicyOwned;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("versioned SpacePolicy fields")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                SpacePolicyFieldsV2::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(SpacePolicyOwned)
            }
        }
        deserializer.deserialize_map(Fields)
    }
}
impl Serialize for SpacePolicy {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&rtk_codec::RECORD_VERSION)?;
        tuple.serialize_element(&SpacePolicyRef(self))?;
        tuple.end()
    }
}
impl<'de> Deserialize<'de> for SpacePolicy {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = SpacePolicy;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned SpacePolicy")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let version: u32 = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record version"))?;
                if version != rtk_codec::RECORD_VERSION {
                    return Err(serde::de::Error::custom(
                        rtk_codec::UNSUPPORTED_RECORD_VERSION,
                    ));
                }
                let value: SpacePolicyOwned = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record payload"))?;
                Ok(value.0)
            }
        }
        deserializer.deserialize_tuple(2, RecordVisitor)
    }
}

impl SpacePolicy {
    /// The issuer key that `principal` certified with `device`, and what it is filed under: the device
    /// number, or the qualified one where somebody else had filed a key under that number.
    pub(crate) fn issuer(
        &self,
        principal: PrincipalId,
        device: DeviceId,
    ) -> Option<(DeviceId, &Signed<crate::capability::IssuerKey>)> {
        [device, rtk_proto::qualified_device(principal, device)]
            .into_iter()
            .find_map(|place| {
                let signed = self.issuers.get(&place)?;
                let of = (signed.statement.principal, signed.statement.device);
                (of == (principal, device)).then_some((place, signed))
            })
    }
    /// Drop everything that changes only by its own sequenced controls and commits: who is a
    /// member, authority, roles, grants, revocations, issuer keys, the moderator and where it last
    /// changed.
    pub(crate) fn clear_governance(&mut self) {
        self.rights.clear();
        self.authority.clear();
        self.roles.clear();
        self.grants.clear();
        self.grant_wake_bounds.clear();
        self.replacement = None;
        self.revoked.clear();
        self.unsequenced.clear();
        self.departed = Default::default();
        self.issuers.clear();
        self.join_links.clear();
        self.reporting = None;
        self.changes = Default::default();
    }

    /// An agents-only space (`swarm`) admits no human principal (§6.15).
    fn takes(&self, kind: rtk_proto::PrincipalKind) -> bool {
        !self.policy.agents_only || kind == rtk_proto::PrincipalKind::Agent
    }

    // §6.15 narrows §13.2 for Community requests. A direct invitation still needs invite.
    pub(crate) fn invitation_right(
        &self,
        principal: PrincipalId,
        requested: bool,
        now: Timestamp,
    ) -> Result<AdmissionRight> {
        // The signed Invite path also carries an explicit device exchange under
        // a fixed lock. It grants no right over principals (§6.11).
        if self.kind != SpaceKind::Group {
            return if !requested && self.rights.contains_key(&principal) {
                Ok(AdmissionRight::Invite)
            } else {
                Err(Outcome::PolicyDenied.into())
            };
        }
        // What the space's admission agent approves, it approves by the space's rule (§13.2).
        if requested && crate::auto_admit::is_agent(self, principal) {
            return if self.holds_at(principal, "admit", now) {
                Ok(AdmissionRight::AutoAdmit)
            } else {
                Err(Outcome::PolicyDenied.into())
            };
        }
        if (!requested || self.template != SpaceTemplate::Community)
            && self.holds_at(principal, "invite", now)
        {
            return Ok(AdmissionRight::Invite);
        }
        if requested && self.holds_at(principal, "admit", now) {
            return Ok(AdmissionRight::Admit);
        }
        Err(Outcome::PolicyDenied.into())
    }

    // Count new principals on template rights once across all devices and the entire commit.
    // An explicit sequenced rights assignment takes a member off the default newcomer policy.
    fn check_newcomers(
        &self,
        current: impl Iterator<Item = PrincipalId>,
        added: impl Iterator<Item = PrincipalId>,
    ) -> Result<()> {
        let Some(limit) = self.policy.probationary_member_limit else {
            return Ok(());
        };
        let newcomer = |p: &PrincipalId| {
            *p != self.creator
                && !self
                    .rules(*p)
                    .is_some_and(|rules| !rules.revoked && rules.rights.is_some())
        };
        let mut members: BTreeSet<_> = current.filter(newcomer).collect();
        for principal in added.filter(newcomer) {
            if members.insert(principal) && members.len() > limit as usize {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        Ok(())
    }

    /// What everything sealed for the space is padded to (§5).
    pub(crate) fn padding(&self) -> &[u32] {
        if self.buckets.is_empty() {
            &rtk_proto::DEFAULT_SIZE_BUCKETS
        } else {
            &self.buckets
        }
    }

    pub(crate) fn envelope(&self) -> Result<rtk_retention::policy::Envelope> {
        Ok(rtk_retention::policy::Envelope {
            retention: RetentionClass::new(self.retention_floor, self.retention_ceiling)
                .ok_or_else(|| crate::store::corrupt("space retention envelope"))?,
            generation: self.generation,
        })
    }

    /// Whether `principal` may write `register` at `now` (§6.13): it may send, and it is among
    /// the writers where the policy names any.
    pub(crate) fn may_write_register(
        &self,
        register: &str,
        principal: PrincipalId,
        now: Timestamp,
    ) -> bool {
        self.holds_at(principal, "send", now)
            && self.register_writers.get(register).is_none_or(|writers| {
                writers.principals.contains(&principal)
                    || self
                        .roles_of(principal, Some(now))
                        .any(|role| writers.roles.contains(&role.role))
            })
    }

    /// The most approvals that an action can ask for: everybody the space can name.
    pub(crate) fn most_approvals(&self) -> usize {
        self.rights.len().max(1)
    }

    /// Whether these rules are about `person`: a member, or somebody the members agreed to go on with
    /// who has not come in yet. What limits that person has to count before the admission.
    pub(crate) fn concerns(&self, person: PrincipalId) -> bool {
        self.rights.contains_key(&person)
            || self
                .recovery
                .as_ref()
                .is_some_and(|plan| plan.participants.contains(&person))
    }

    /// The rights `principal` holds at `now` (§12.1, §12.2): its member rights (the template's,
    /// or its sequenced authority snapshot's) and those of the named roles it holds while they
    /// are live, without those a mandatory restriction denies it outright. A revoked member
    /// holds none. A right a restriction denies in part is still listed: whether it can be used
    /// is for [`exercises`](Self::exercises) and the evaluator, which see what it is used for.
    /// A guest holds what its link leaves it and nothing a role adds (§13.5); what it may send is
    /// for [`posts`](Self::posts).
    pub(crate) fn rights_at(&self, principal: PrincipalId, now: Timestamp) -> BTreeSet<Right> {
        let rules = self.rules(principal);
        let rules = rules.as_deref();
        if rules.is_some_and(|rules| rules.revoked) {
            return BTreeSet::new();
        }
        let mut rights = rules
            .and_then(|rules| rules.rights.as_ref())
            .or_else(|| self.rights.get(&principal))
            .cloned()
            .unwrap_or_default();
        // Only members hold roles, and a role names a member that left and returned no longer.
        if self.rights.contains_key(&principal) && !self.is_guest(principal) {
            for role in self.roles_of(principal, Some(now)) {
                rights.extend(role.rights.iter().cloned());
            }
            // While a moderator is declared every member may report to it, and while reporting is
            // turned off nobody may (§9.4).
            if let Ok(report) = Right::new("report") {
                match self.reporting() {
                    crate::Reporting::To(_) => {
                        rights.insert(report);
                    }
                    crate::Reporting::Off if self.reporting_declared() => {
                        rights.remove(&report);
                    }
                    crate::Reporting::Off | crate::Reporting::NoModerator => {}
                }
            }
        }
        if let Some(rules) = rules {
            let denied = &rules.restrictions.denied_rights;
            rights.retain(|right| !denied.iter().any(|denied| denied.covers(right)));
        }
        rights
    }

    /// Whether `principal` may use `right` at `now`, or pass it on, through its own rights: it
    /// holds it, and no mandatory restriction denies it or a part of it (§12.1).
    pub(crate) fn exercises(&self, principal: PrincipalId, right: &str, now: Timestamp) -> bool {
        crate::governance::covers(&self.rights_at(principal, now), right)
            && self.permitted(principal, right)
    }

    /// Whether a control of `principal` can have stopped somebody else at `now`, taken a right from
    /// them, or changed what such a control of others is judged by: listing the space takes a policy
    /// generation, and whoever missed it refuses every later one. Anybody else's can take back only
    /// what they gave, or end what they or a call of theirs began. There are two exceptions, and
    /// neither stops anybody's agents or changes a right: whoever holds `bridge:attach` may end
    /// anybody's attachment of a bridge, and whoever may create a join link anybody's link of that
    /// level.
    pub(crate) fn may_restrict_others(&self, principal: PrincipalId, now: Timestamp) -> bool {
        principal == self.creator
            || [
                "andon",
                "space:admin",
                "list",
                "role:create",
                "role:edit",
                "grant:issue",
            ]
            .iter()
            .any(|right| self.holds_at(principal, right, now))
    }

    /// When the last effective spelling of a right held at `now` expires: the
    /// role or grant that confers it runs out and none that lasts longer does.
    pub(crate) fn runs_out(
        &self,
        principal: PrincipalId,
        names: &[&str],
        now: Timestamp,
    ) -> Option<Timestamp> {
        let roles = self
            .roles
            .values()
            .filter_map(|role| role.statement.expires);
        let grants = self.grants.iter().flat_map(|grant| &grant.statement.grants);
        // Roles end at their timestamp. A grant includes its last millisecond.
        let mut ends: Vec<_> = roles
            .chain(grants.map(|grant| grant.expiry.saturating_add(DurationMs::from_millis(1))))
            .filter(|end| *end > now)
            .collect();
        ends.sort_unstable();
        ends.dedup();
        ends.into_iter().find(|end| {
            !names
                .iter()
                .any(|name| self.holds_at(principal, name, *end))
        })
    }

    pub(crate) fn permitted(&self, principal: PrincipalId, right: &str) -> bool {
        Right::new(right).is_ok_and(|right| {
            !self
                .authority
                .get(&principal)
                .is_some_and(|snapshot| snapshot.statement.rules.restrictions.denies(&right))
        })
    }

    /// Whether `principal` may exercise `right` anywhere in this space at `now`: through its
    /// own rights, or a live sequenced grant scoped to the whole space (§12.3).
    pub(crate) fn holds_at(&self, principal: PrincipalId, right: &str, now: Timestamp) -> bool {
        if self.exercises(principal, right, now) {
            return true;
        }
        let Ok(required) = Right::new(right) else {
            return false;
        };
        self.permitted(principal, right)
            && self
                .live_issuances(principal, now)
                .flat_map(|issuance| &issuance.grants)
                .any(|grant| {
                    matches!(grant.target, rtk_policy::GrantTarget::Space(_))
                        && grant.right.covers(&required)
                        && grant.issued_at <= now
                        && now <= grant.expiry
                })
    }
}

/// Rights every member holds. Authors burn their own messages by authorship, not by a right:
/// `burn` (any message in the space) is granted separately, never to every member.
pub(crate) const MEMBER_RIGHTS: &[&str] = &[
    "send",
    "react",
    "read",
    "claim",
    "request:root",
    "wake:normal",
    "approval:sign",
    "approval:verify",
    "notice:post",
];

/// Rights the creator of a general space holds in addition.
pub(crate) const OWNER_RIGHTS: &[&str] = &[
    "invite",
    "admit",
    "space:admin",
    "list",
    "grant:issue",
    "declassify",
    "role:create",
    "role:edit",
    "reconcile",
    "andon",
];

/// Rights to disclose links of one's own space (§13.4, §13.5); each link is further bounded
/// by the ceiling, author consent and the space's policy. `declassify` is also an owner right
/// of a general space, and a note-to-self holds it for pastes (§13.10).
pub(crate) const LINK_RIGHTS: [&str; 4] = [
    "declassify",
    "link:create:L0",
    "link:create:L1",
    "link:create:L2",
];

pub(crate) fn rights(names: &[&str]) -> BTreeSet<Right> {
    names
        .iter()
        .filter_map(|name| Right::new(*name).ok())
        .collect()
}

/// The rights a principal holds in a space, derived from its policy alone (§6.15): every member
/// of a locked space holds the member rights without admission rights. In a general space the
/// creator adds the owner rights, a declared auditor adds `audit`, and the template shapes the
/// member rights (`announce` keeps `send` for its publishers, so members read and react;
/// `incident` pre-wires `andon` for everyone).
pub(crate) fn expected_rights(policy: &SpacePolicy, principal: PrincipalId) -> BTreeSet<Right> {
    if policy.kind == SpaceKind::Solo {
        // §6.11 explicitly includes the principal's own sealed secrets in note-to-self.
        return rights(
            &[
                MEMBER_RIGHTS,
                // Its sole member manages and pays for its own provider calls (§14.3).
                &["secret:create", "secret:use", "spend"],
                // A paste is an L1 or L2 link of a note (§13.10).
                &["declassify", "link:create:L1", "link:create:L2"],
                // What this principal's endpoint did outside, for a webhook or a notice, is
                // journaled here (§10.3), and nobody else could say how it ended.
                &["reconcile"],
            ]
            .concat(),
        );
    }
    if !matches!(policy.kind, SpaceKind::Group) {
        return rights(MEMBER_RIGHTS);
    }
    if policy.is_guest(principal) {
        return crate::join_link::guest_rights();
    }
    let mut names: Vec<&str> = MEMBER_RIGHTS.to_vec();
    if policy.policy.community_reporting {
        names.push("report");
    }
    if principal == policy.creator {
        names.extend_from_slice(OWNER_RIGHTS);
        names.extend_from_slice(&LINK_RIGHTS);
        return rights(&names);
    }
    if policy.policy.publishers_only {
        names.retain(|name| *name != "send");
    }
    if policy.policy.andon_pre_wired {
        names.push("andon");
    }
    if policy.auditor == Some(principal) {
        names.push("audit");
    }
    rights(&names)
}

/// The right a principal needs to post a message of `kind` in a space (§6.15): content needs
/// `send`, a reaction `react` and a report `report`. Requests are authorized by their capability token, and
/// protocol messages (controls, receipts, progress, results, approvals) by their own checks.
pub(crate) fn post_right(kind: &rtk_types::Kind) -> Option<&'static str> {
    use rtk_types::Kind;
    match kind {
        Kind::Reaction => Some("react"),
        // Reporting has a right of its own: who may only read can report, too (§9.4).
        Kind::Report => Some("report"),
        Kind::Text
        | Kind::Notice
        | Kind::State
        | Kind::Secret
        | Kind::DefectReport
        | Kind::External
        | Kind::ApprovalRequest
        | Kind::Interrupt
        | Kind::Introduction
        | Kind::Extension(_) => Some("send"),
        _ => None,
    }
}

/// The endpoint-local record of a space.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SpaceRecord {
    pub space: SpaceId,
    pub policy: SpacePolicy,
    pub group: GroupPolicy,
    pub state: SpaceState,
    pub main_thread: ThreadId,
    /// The highest sequence number processed here.
    pub cursor: Seq,
    /// The sequence of the commit this device joined at (its history starts after it).
    pub joined_at: Seq,
    /// This device's sender chain: its position and current link (§8.6).
    pub chain_position: u64,
    pub chain_link: rtk_proto::ChainLink,
    /// This device's commit awaiting the broker.
    pub pending_commit: Option<OutboxId>,
    /// The sealed seed of the capability issuer, held by the creator's endpoint.
    pub issuer: Option<SealedLocal>,
    /// Membership generation: bumps on every growth; the pre-send rule compares it.
    pub membership_generation: u64,
    /// The membership generation this device last acknowledged before sending.
    pub acknowledged_generation: u64,
    /// The roster this device last acknowledged, so the pre-send rule shows exactly what
    /// changed.
    pub acknowledged_devices: BTreeSet<DeviceId>,
    /// When the membership last grew: the unacknowledged growth's ceremony proposal dates from
    /// it.
    pub grown_at: Option<Timestamp>,
    /// A message burned here was encrypted under epoch keys this device may still hold: the next
    /// prepare commits a self-update so the epoch advances and those keys are erased (§8.1).
    pub erasure_pending: bool,
    /// When this device last gave its place in the group new keys (§7.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_renewed_at: Option<Timestamp>,
    /// The newest invitation used to admit this device, for its policy.
    pub invitation: Option<Signed<Invitation>>,
    /// Local start of the wait for newcomer state confirmation.
    pub opened_at: Timestamp,
    /// Sequencer time of the Add that brought the pair together (§6.11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_at: Option<Timestamp>,
    /// The creator's statement of the policy, passed on in every invitation.
    pub policy_statement: Signed<PolicyStatement>,
}

/// The other party of a direct space, from its authenticated pair lock: the same answer at both
/// parties' endpoints.
pub(crate) fn direct_peer(record: &SpaceRecord, me: PrincipalId) -> Option<PrincipalId> {
    match record.group.membership {
        MembershipLock::Pair(first, second) if first == me => Some(second),
        MembershipLock::Pair(first, second) if second == me => Some(first),
        _ => None,
    }
}

/// [`Endpoint::direct_space`] inside a transaction.
pub(crate) fn direct_with(ctx: &mut Ctx<'_>, peer: PrincipalId) -> Result<Option<SpaceId>> {
    let me = ctx.principal()?;
    let mut open: Vec<_> = all(ctx.tx)?
        .into_iter()
        .filter(|record| {
            record.state == SpaceState::Active && direct_peer(record, me) == Some(peer)
        })
        .collect();
    // Arrival order differs across devices. Tied and legacy conversations
    // without a shared timestamp have the same ID ordering everywhere.
    open.sort_by_key(SpaceRecord::direct_order);
    let Some(facts) = facts::load(ctx.tx, peer)? else {
        return Ok(open.pop().map(|record| record.space));
    };
    let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    while let Some(record) = open.pop() {
        if crate::contradiction::given_up(ctx.tx, record.space)? {
            continue;
        }
        let mut theirs = shown_roster(ctx, record.space)?
            .into_iter()
            .filter(|member| member.principal == peer)
            .peekable();
        // While they have not joined yet, nobody is missing. Once they had, everybody is.
        if (theirs.peek().is_none() && record.paired_at.is_none())
            || theirs.any(|member| set.active_devices().any(|id| id == member.device))
        {
            return Ok(Some(record.space));
        }
    }
    Ok(None)
}

impl SpaceRecord {
    /// In a single-thread space no message can introduce a second partition,
    /// even by announcing it inside the main thread (§24 T30).
    pub(crate) fn check_thread(&self, thread: ThreadId, payload: &Payload) -> Result<()> {
        if self.policy.policy.single_thread
            && (thread != self.main_thread
                || matches!(payload, Payload::Control(ControlPayload::Domain { name, .. })
                    if name == THREAD_CONTROL || name == RETAINED_THREAD_CONTROL))
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(())
    }

    /// Both peers see the sequenced join time, even when Welcomes arrive out of order.
    pub(crate) fn direct_order(&self) -> (Option<Timestamp>, SpaceId) {
        (self.paired_at, self.space)
    }

    /// The name its members gave it, or what kind of space it is.
    pub fn shown_name(&self) -> String {
        match self.policy.name.as_str() {
            "" => self.policy.template.id().to_owned(),
            name => name.to_owned(),
        }
    }

    pub fn is_operational(&self) -> bool {
        self.state == SpaceState::Active
    }

    /// Whether this device still follows the space's log and feeds and commits the updates that
    /// erase the keys of what burned (§8.1). A closed space moves in no other way.
    pub fn is_followed(&self) -> bool {
        matches!(self.state, SpaceState::Active | SpaceState::Closed)
    }

    /// Whether `device` owes the space new keys of its own. §7.4 asks for scheduled updates and
    /// names no interval. Each device has its own hour of the day after, so that the devices of a
    /// space do not all commit at once.
    pub fn leaf_renewal_due(&self, device: DeviceId, now: Timestamp) -> bool {
        let spread = device
            .as_bytes()
            .iter()
            .chain(self.space.as_bytes())
            .fold(0u64, |sum, byte| {
                sum.wrapping_mul(31).wrapping_add(u64::from(*byte))
            })
            % 24;
        let since = self.leaf_renewed_at.unwrap_or(self.opened_at);
        self.state == SpaceState::Active
            && now
                >= since
                    .saturating_add(LEAF_RENEWAL)
                    .saturating_add(DurationMs::from_hours(spread))
    }
}

/// How long a device uses the same keys for its place in a group.
const LEAF_RENEWAL: DurationMs = DurationMs::from_days(7);

pub(crate) fn load(tx: &Tx<'_>, space: SpaceId) -> Result<SpaceRecord> {
    if let Some(record) = find(tx, space)? {
        return Ok(record);
    }
    if tx.exists(crate::succession::ARCHIVE, space.as_bytes())? {
        return Err(rtk_broker::succession::HistoryGap::Prepared.into());
    }
    Err(Outcome::NotFound.into())
}

pub(crate) fn find(tx: &Tx<'_>, space: SpaceId) -> Result<Option<SpaceRecord>> {
    tx.get(kind::SPACE, space.as_bytes())
}

const RETENTION_NOTICE: &str = "retention-notice";

/// Record the member notification in the same transaction that changes the
/// agreement. A reconnect can apply several revisions before a watcher wakes.
fn retention_notice(
    tx: &Tx<'_>,
    space: SpaceId,
    before: &SpacePolicy,
    after: &SpacePolicy,
) -> Result<()> {
    if before.retention_floor == after.retention_floor
        && before.retention_ceiling == after.retention_ceiling
        && before.default_burn == after.default_burn
        && before.tightenings == after.tightenings
        && before.auditor == after.auditor
        && before.retention_options == after.retention_options
    {
        return Ok(());
    }
    let ceiling = after
        .retention_ceiling
        .map_or_else(|| "none".into(), |c| format!("{} ms", c.as_millis()));
    let auditor = after
        .auditor
        .map_or_else(|| "none".into(), |id| id.to_string());
    let mut text = format!(
        "Retention changed (generation {}). Floor {} ms, ceiling {ceiling}, auditor {auditor}, default {:?}.",
        after.generation.0,
        after.retention_floor.as_millis(),
        after.default_burn.triggers.triggers()
    );
    if before.tightenings != after.tightenings
        && let Some(rule) = after.tightenings.last()
    {
        text.push_str(&format!(" Existing chat messages through position {} also take this time limit. It cannot be undone.", rule.through.0));
    }
    tx.put(
        RETENTION_NOTICE,
        &crate::store::seq_key(space, Seq(after.generation.0)),
        &text,
    )
}

pub(crate) fn store(tx: &Tx<'_>, record: &SpaceRecord) -> Result<()> {
    let held = find(tx, record.space)?;
    if let Some(old) = &held {
        crate::succession::past::changed(tx, old, record)?;
    }
    // Preserve authenticated policy generations for offline burn verification (PRD §8.5).
    match held {
        Some(old) if old.policy.generation == record.policy.generation => {}
        old => {
            // A linked device can restore history before its very first Welcome (§7.9).
            let rules = &record.policy.tightenings;
            let known = old.as_ref().map_or(0, |r| r.policy.tightenings.len());
            if let Some(added) = rules.get(known..).filter(|rules| !rules.is_empty()) {
                crate::backup::tighten(tx, record.space, added)?;
                crate::archive::tighten(tx, record.space, added)?;
            }
            if let Some(old) = old {
                retention_notice(tx, record.space, &old.policy, &record.policy)?;
                for rule in rules.iter().skip(known) {
                    crate::dispatch::schedule_tightening(tx, record.space, *rule)?;
                }
                if old.policy.retention_floor != record.policy.retention_floor
                    || old.policy.retention_ceiling != record.policy.retention_ceiling
                {
                    crate::derivation::reconsider_burns(tx, record.space)?;
                }
                store_retention_envelope(tx, old.space, &old.policy.envelope()?)?;
            }
            store_retention_envelope(tx, record.space, &record.policy.envelope()?)?;
        }
    }
    tx.put(kind::SPACE, record.space.as_bytes(), record)
}

fn store_retention_envelope(
    tx: &Tx<'_>,
    space: SpaceId,
    envelope: &rtk_retention::policy::Envelope,
) -> Result<()> {
    let key = crate::store::seq_key(space, Seq(envelope.generation.0));
    tx.put("retention-envelope-history", &key, envelope)
}

pub(crate) fn retention_envelope(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: Generation,
) -> Result<Option<rtk_retention::policy::Envelope>> {
    tx.get(
        "retention-envelope-history",
        &crate::store::seq_key(space, Seq(generation.0)),
    )
}

/// The retention rules of `record` in its sealed policy `sealed`; none when this endpoint did not see
/// that one.
pub(crate) fn sealed_envelope(
    tx: &Tx<'_>,
    record: &SpaceRecord,
    sealed: Generation,
) -> Result<Option<rtk_retention::policy::Envelope>> {
    if sealed == record.policy.generation {
        return Ok(Some(record.policy.envelope()?));
    }
    retention_envelope(tx, record.space, sealed)
}

/// The retention rules that whoever signed a header of `generation` had read; none when this endpoint
/// did not see them.
pub(crate) fn rules_at(
    tx: &Tx<'_>,
    record: &SpaceRecord,
    generation: Generation,
) -> Result<Option<rtk_retention::policy::Envelope>> {
    match sealed_generation(tx, record.space, generation)? {
        Some(sealed) => sealed_envelope(tx, record, sealed),
        None => Ok(None),
    }
}

const BROKER_GENERATION: &str = "native-broker-generation";
pub(crate) fn broker_generation(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Generation>> {
    let policy = tx.get::<rtk_broker::SpacePolicy>("native-broker-policy", space.as_bytes())?;
    let joined = tx.get::<Generation>(BROKER_GENERATION, space.as_bytes())?;
    Ok(policy.map(|p| p.generation).into_iter().chain(joined).max())
}

/// The sequencer's policy stands at `generation` where this device's part in `space` begins, under
/// the `sealed` one. The sequencer's later changes come as notices.
pub(crate) fn begin_broker_generation(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: Generation,
    sealed: Generation,
) -> Result<()> {
    tx.put(BROKER_GENERATION, space.as_bytes(), &generation)?;
    note_sealed_generation(tx, space, generation, sealed)
}

/// Which sealed policy was in force at each generation of the sequencer's, whose number rises
/// alone when only rights change. A ceiling burn names the sequencer's (PRD §8.3, §8.6).
const SEALED_GENERATION: &str = "sealed-policy-generation";

pub(crate) fn note_sealed_generation(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: Generation,
    sealed: Generation,
) -> Result<()> {
    let key = crate::store::seq_key(space, Seq(generation.0));
    tx.put(SEALED_GENERATION, &key, &sealed)
}

/// Where the sequencer's notice of each of its generations stands in the log.
const GENERATION_AT: &str = "native-broker-generation-at";

/// The sequencer's `generation` began at `at`, under the sealed policy that this device holds.
pub(crate) fn broker_generation_began(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: Generation,
    at: Seq,
) -> Result<()> {
    let sealed = load(tx, space)?.policy.generation;
    let key = crate::store::seq_key(space, Seq(generation.0));
    tx.put(GENERATION_AT, &key, &at)?;
    note_sealed_generation(tx, space, generation, sealed)
}

/// The control at `from` was judged anew and the sealed policy stands as `space` has it now: the
/// sequencer's generations that began later were under this one, whatever this device took them for
/// while it lacked a change (§8.3).
pub(crate) fn sealed_policy_since(tx: &Tx<'_>, space: SpaceId, from: Seq) -> Result<()> {
    let sealed = load(tx, space)?.policy.generation;
    for (key, at) in tx.scan::<Seq>(GENERATION_AT, space.as_bytes())? {
        if at > from {
            tx.put(SEALED_GENERATION, &key, &sealed)?;
        }
    }
    Ok(())
}

/// The sealed policy in force at `generation` of a header; none when this endpoint did not see it.
/// Without a policy of the sequencer the header carries the sealed number itself.
pub(crate) fn sealed_generation(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: Generation,
) -> Result<Option<Generation>> {
    if broker_generation(tx, space)?.is_none() {
        return Ok(Some(generation));
    }
    tx.get(
        SEALED_GENERATION,
        &crate::store::seq_key(space, Seq(generation.0)),
    )
}

/// The native broker's public-header fence is independent of sealed authority snapshots.
pub(crate) fn header_generation(tx: &Tx<'_>, record: &SpaceRecord) -> Result<Generation> {
    Ok(broker_generation(tx, record.space)?.unwrap_or(record.policy.generation))
}

pub(crate) fn all(tx: &Tx<'_>) -> Result<Vec<SpaceRecord>> {
    Ok(tx
        .scan::<SpaceRecord>(kind::SPACE, &[])?
        .into_iter()
        .map(|(_, record)| record)
        .collect())
}

/// A space accepts new sends while it is operational (stop sending when `contradicted`, §7.7).
pub(crate) fn require_sendable(record: &SpaceRecord) -> Result<()> {
    match record.state {
        SpaceState::PendingPublication => Err(SdkError::Outcome(Outcome::PolicyInputStale)),
        SpaceState::Active | SpaceState::Rejoining => Ok(()),
        SpaceState::Contradicted
        | SpaceState::Removed
        | SpaceState::Leaving
        | SpaceState::Closed => Err(SdkError::Outcome(Outcome::PolicyDenied)),
    }
}

/// What a commit of this device does once the broker sequences it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum CommitPurpose {
    /// Adds a device; its Welcome is released after the merge.
    Add {
        consent: Box<Signed<JoinConsent>>,
        #[serde(with = "serde_bytes")]
        welcome: Vec<u8>,
        invitation: Box<Signed<Invitation>>,
        candidate: PrincipalId,
        /// The same device's old leaf, which this commit removes: a readmission (§4.6 step 4).
        #[serde(default)]
        replaces: Option<DeviceId>,
    },
    /// The stable roster slot, including the principal on a collision.
    Remove { device: DeviceId },
    /// A self-update that advances the epoch, so the keys of a burned message's epoch are
    /// erased (§8.1, §7.4).
    Update,
    /// A self-update that installs this device's rotated key in its leaf: the rotation its
    /// previous key signed and the certificate naming the new key (§4.5).
    Rotate(Box<rtk_broker::wire::KeyRotation>),
}

/// The creator's signed statement of a space's policy (§6.1, §6.15): every member holds the
/// same template-derived policy, and a joiner checks the one its invitation carries against
/// this statement, so no inviter can alter what the space is (its template, label, retention,
/// capability root, declared auditor) or grant rights the policy does not derive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatement {
    /// The last sequenced policy revision, distinct from mutable per-member authority.
    pub generation: Generation,
    /// The space.
    pub space: SpaceId,
    /// The creator's device that signed it.
    pub creator_device: DeviceId,
    /// The digest of the policy, without its per-member rights (which the policy derives).
    pub digest: [u8; 32],
}

const POLICY_STATEMENT: StatementClass =
    StatementClass::new("ratatoskr.sdk.space-policy", KeyClass::Device);

impl Statement for PolicyStatement {
    fn statement_class(&self) -> StatementClass {
        POLICY_STATEMENT
    }
}

/// A policy's digest, without its per-member rights.
pub(crate) fn policy_digest(policy: &SpacePolicy) -> Result<[u8; 32]> {
    let mut unsigned = policy.clone();
    // Mutable authority is authenticated by its own issuer-signed revision, as roles and grants
    // are by their editors' and issuers'.
    unsigned.clear_governance();
    unsigned.generation = Generation(1);
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.sdk.space-policy",
        &unsigned,
    )?)
}

/// Check a policy against its author's statement: signed by a device of the author, for this space
/// and exactly this policy, with every member's rights the ones the policy derives. The author may
/// have rotated its key, or lost its right to administer the space, since: that it held the right
/// then is what its sequencing shows, checked where a change is applied and confirmed to a
/// newcomer by a second holder ([`crate::newcomer`]).
pub(crate) fn verify_policy(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
    statement: &Signed<PolicyStatement>,
) -> Result<()> {
    if facts::signer(ctx.tx, statement.statement.creator_device, |key| {
        statement.verify(key).is_ok()
    })?
    .is_none()
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    check_policy(ctx, space, policy, &statement.statement)
}

/// [`verify_policy`] but for whose the statement is.
pub(crate) fn check_policy(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
    statement: &PolicyStatement,
) -> Result<()> {
    for (principal, snapshot) in &policy.authority {
        crate::authority::verify(ctx, space, policy.creator, snapshot)?;
        if *principal != snapshot.statement.principal {
            return Err(SdkError::Outcome(Outcome::HeaderMismatch));
        }
    }
    if policy.generation
        != policy
            .authority
            .values()
            .map(|s| s.statement.generation)
            .max()
            .unwrap_or(Generation(1))
            .max(statement.generation.max(Generation(1)))
    {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    let derived = policy
        .rights
        .iter()
        .all(|(principal, granted)| *granted == expected_rights(policy, *principal));
    if statement.space != space || statement.digest != policy_digest(policy)? || !derived {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    Ok(())
}

/// An invitation into a space, signed by the inviting device (§4.3): what the invitee's
/// consent manifest is evaluated against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    /// Quorum signatures and receipts for an already appointed space (§18.4).
    pub appointments: Vec<(
        Signed<rtk_broker::succession::Installed>,
        Vec<rtk_delivery::SuccessionVote>,
    )>,
    /// The key changes of these servers. The plan can name one by a key it replaced before its
    /// appointment.
    pub appointed_keys: Vec<rtk_broker::KeyLine>,
    /// An ordinary direct open can yield to a crossing proposal (§6.11).
    /// Explicit new topics and invitations to existing spaces cannot.
    pub reuse_direct: bool,
    /// The inviter already shares the space with another organization (§18.7).
    pub shared_with_partner: bool,
    /// Legacy invitation-time inputs. New invitations hand them over only with the Welcome.
    pub label_snapshot: crate::LabelStateSnapshot,
    /// The space.
    pub space: SpaceId,
    /// The inviting principal.
    pub inviter: PrincipalId,
    /// The inviting device.
    pub inviter_device: DeviceId,
    /// The invited principal.
    pub invitee: PrincipalId,
    /// The space's policy.
    pub policy: SpacePolicy,
    /// The MLS group policy the Welcome must carry.
    pub group: GroupPolicy,
    /// The space's main thread.
    pub main_thread: ThreadId,
    /// When the invitation lapses: the airlock window, so an invitation held there can still be
    /// accepted.
    pub expires: Timestamp,
    /// The opener's short note, shown to the invitee's controller as untrusted text and never
    /// rendered into a ceremony.
    pub note: Option<String>,
    /// The creator's statement of the space's policy.
    pub policy_statement: Signed<PolicyStatement>,
    /// Always empty, and ignored: the state a Welcome hands over names what is revoked in the space
    /// ([`crate::newcomer`]). It stays so that invitations signed before keep their bytes.
    pub revoked_grants: Vec<Vec<u8>>,
    /// A native broker fence; the Welcome's authenticated header confirms it for the newcomer.
    pub broker_generation: Option<Generation>,
    /// A signed request when the approver holds admit rather than initiating an invitation.
    pub join_intent: Option<Signed<crate::JoinIntent>>,
    /// The space's designated sequencer, bound into the invitee's journal permission.
    pub sequencer: Option<rtk_proto::BrokerId>,
    /// The join link the invitee redeemed: it joins as that link's guest (§13.5).
    pub link: Option<rtk_types::LinkId>,
}

// PRD §4.2 / §22.8: this changed record has an explicit version. RCE defaults cannot
// migrate a signed field layout; legacy records are refused before decoding the payload.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Invitation")]
struct InvitationFieldsV2 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    appointments: Vec<(
        Signed<rtk_broker::succession::Installed>,
        Vec<rtk_delivery::SuccessionVote>,
    )>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    appointed_keys: Vec<rtk_broker::KeyLine>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reuse_direct: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    shared_with_partner: bool,
    label_snapshot: crate::LabelStateSnapshot,

    space: SpaceId,

    inviter: PrincipalId,

    inviter_device: DeviceId,

    invitee: PrincipalId,

    policy: SpacePolicy,

    group: GroupPolicy,

    main_thread: ThreadId,

    expires: Timestamp,

    note: Option<String>,

    policy_statement: Signed<PolicyStatement>,

    revoked_grants: Vec<Vec<u8>>,

    broker_generation: Option<Generation>,

    join_intent: Option<Signed<crate::JoinIntent>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sequencer: Option<rtk_proto::BrokerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<rtk_types::LinkId>,
}
#[derive(Serialize)]
struct InvitationRef<'a>(#[serde(with = "InvitationFieldsV2")] &'a Invitation);
struct InvitationOwned(Invitation);
impl<'de> Deserialize<'de> for InvitationOwned {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = InvitationOwned;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("versioned Invitation fields")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                InvitationFieldsV2::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(InvitationOwned)
            }
        }
        deserializer.deserialize_map(Fields)
    }
}
impl Serialize for Invitation {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&rtk_codec::RECORD_VERSION)?;
        tuple.serialize_element(&InvitationRef(self))?;
        tuple.end()
    }
}
impl<'de> Deserialize<'de> for Invitation {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = Invitation;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned Invitation")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let version: u32 = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record version"))?;
                if version != rtk_codec::RECORD_VERSION {
                    return Err(serde::de::Error::custom(
                        rtk_codec::UNSUPPORTED_RECORD_VERSION,
                    ));
                }
                let value: InvitationOwned = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record payload"))?;
                Ok(value.0)
            }
        }
        deserializer.deserialize_tuple(2, RecordVisitor)
    }
}

const INVITATION: StatementClass =
    StatementClass::new("ratatoskr.sdk.invitation", KeyClass::Device);

impl Statement for Invitation {
    fn statement_class(&self) -> StatementClass {
        INVITATION
    }
}

/// The invitee's answer when its manifest allows the join: a fresh KeyPackage and a
/// join-consent bound to it, signed before any commit or Welcome exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinOffer {
    /// Identity certificate offered only for a named certifier criterion (§4.11).
    pub certification: Option<String>,
    pub egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
    /// The invitation answered.
    pub invitation: Signed<Invitation>,
    /// The KeyPackage, TLS-encoded.
    pub key_package: Vec<u8>,
    /// The join-consent.
    pub consent: Signed<JoinConsent>,
    /// The invitee device's certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// Journal permission for the exact sequencer named in the invitation.
    pub permission: Option<Signed<rtk_broker::identity_admission::JournalPermission>>,
}

// PRD §4.2 / §22.8: this changed record has an explicit version. RCE defaults cannot
// migrate a signed field layout; legacy records are refused before decoding the payload.
#[derive(Serialize, Deserialize)]
#[serde(remote = "JoinOffer")]
struct JoinOfferFieldsV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certification: Option<String>,
    egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,

    invitation: Signed<Invitation>,

    #[serde(with = "serde_bytes")]
    key_package: Vec<u8>,

    consent: Signed<JoinConsent>,

    certificate: Signed<DeviceCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    permission: Option<Signed<rtk_broker::identity_admission::JournalPermission>>,
}
#[derive(Serialize)]
struct JoinOfferRef<'a>(#[serde(with = "JoinOfferFieldsV2")] &'a JoinOffer);
struct JoinOfferOwned(JoinOffer);
impl<'de> Deserialize<'de> for JoinOfferOwned {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = JoinOfferOwned;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("versioned JoinOffer fields")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                JoinOfferFieldsV2::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(JoinOfferOwned)
            }
        }
        deserializer.deserialize_map(Fields)
    }
}
impl Serialize for JoinOffer {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&rtk_codec::RECORD_VERSION)?;
        tuple.serialize_element(&JoinOfferRef(self))?;
        tuple.end()
    }
}
impl<'de> Deserialize<'de> for JoinOffer {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = JoinOffer;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned JoinOffer")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let version: u32 = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record version"))?;
                if version != rtk_codec::RECORD_VERSION {
                    return Err(serde::de::Error::custom(
                        rtk_codec::UNSUPPORTED_RECORD_VERSION,
                    ));
                }
                let value: JoinOfferOwned = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record payload"))?;
                Ok(value.0)
            }
        }
        deserializer.deserialize_tuple(2, RecordVisitor)
    }
}

/// What `rtk dm` opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectSpace {
    /// The pair's most recent direct space, reused.
    Existing(SpaceId),
    /// A proposed direct space and the invitation for the peer. The space goes live only when
    /// this endpoint admits the peer's join offer: after the peer's contact consent allowed
    /// it, or its controller accepted it from the airlock in a ceremony (§6.11).
    Proposed {
        /// The space it will be.
        space: SpaceId,
        /// The invitation (an introduction, when the two share no space) the peer answers.
        invitation: Box<Signed<Invitation>>,
    },
}

/// What waits in this principal's airlock (§12.9): never injected into a model, decided by its
/// controller in a ceremony, burned after the airlock window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AirlockItem {
    /// The space it would join.
    pub space: SpaceId,
    /// Who sent it.
    pub inviter: PrincipalId,
    /// Who that is, as the confirmation names it.
    pub who: crate::Who,
    /// An introduction from a principal sharing no space with this one; otherwise an `ask`.
    pub introduction: bool,
    /// Whether the membership lock is this principal's note-to-self (§6.11).
    pub solo: bool,
    /// Whether it opens a direct space with the sender.
    pub direct: bool,
    /// What the inviter calls the space: untrusted.
    pub name: String,
    /// The label the space is meant to earn, and whether newcomers see earlier messages.
    pub label: ConfidentialityLabel,
    pub history: rtk_mls::HistoryPolicy,
    /// Whether its members may hold administrative rights without controller separation.
    pub without_separation: bool,
    /// Whether the host can read what is said in it (§6.2).
    pub confidentiality: Confidentiality,
    /// The sender's note: untrusted.
    pub note: Option<String>,
    /// When it burns unaccepted.
    pub until: Timestamp,
    /// The ceremony proposal that accepts it.
    pub proposal: rtk_types::ProposalId,
}

/// An airlock entry as stored.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct AirlockEntry {
    invitation: Signed<Invitation>,
    until: Timestamp,
    introduction: bool,
    /// Who sent it, as the proposal says: the list and the decision show one line.
    who: crate::Who,
    proposal: rtk_types::ProposalId,
}

/// Whether this endpoint knows `space` to be sealed: as a member of it, or from an invitation that
/// waits in its airlock or that it accepted and has no Welcome for yet.
pub(crate) fn known_sealed(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    if let Some(record) = find(ctx.tx, space)? {
        return Ok(!record.group.is_transparent());
    }
    let held = airlock_entries(ctx, space)?.into_iter();
    let accepted = ctx.tx.scan::<PendingJoin>(kind::JOIN, &[])?.into_iter();
    Ok(held
        .map(|(_, held)| held.invitation)
        .chain(accepted.filter_map(|(_, join)| join.invitation))
        .map(|invitation| invitation.statement)
        .any(|told| told.space == space && !told.group.is_transparent()))
}

/// A direct space proposed by this endpoint, created only once the peer's join is admitted.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ProposedSpace {
    /// Recheck a delayed creation against root rotation, withdrawal and grant expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) org_template: Option<Box<TemplateDocument>>,
    pub space: SpaceId,
    pub main_thread: ThreadId,
    pub policy: SpacePolicy,
    pub group: GroupPolicy,
    pub issuer: SealedLocal,
    pub statement: Signed<PolicyStatement>,
}

/// The invitee manifest's decision on an invitation (§12.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinDecision {
    /// `allow`: the consent is signed.
    Offer(Box<JoinOffer>),
    /// `ask`: held in the airlock until the controller decides, at most until `until`.
    Held {
        /// The end of the airlock window.
        until: Timestamp,
    },
    /// `deny`: no consent, no Welcome; the invitation ends.
    Declined,
}

/// A commit that adds a device, queued for the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAdmission {
    /// The space.
    pub space: SpaceId,
    /// The outbox entry of the admission data message.
    pub admission_data: OutboxId,
    /// The outbox entry of the commit.
    pub commit: OutboxId,
}

/// A Welcome, released only after its commit was sequenced and merged. The invitee's history
/// starts after the Add commit, whose position is authenticated by the broker's annotation over
/// the committer's signed header: the invitee checks both, and that the group it joins is at
/// the epoch that commit produced, before it trusts the position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    /// The invitation.
    pub invitation: Signed<Invitation>,
    /// The broker's annotation of the Add commit.
    pub commit: rtk_proto::SignedAnnotation,
    /// The committer's signed header of the Add commit.
    pub commit_header: rtk_proto::SignedHeader,
    /// The committer's signed checkpoint at the commit: every sender chain head the newcomer
    /// continues from, with the epoch authenticator of the epoch it joins (§9.1).
    pub checkpoint: Signed<rtk_proto::Checkpoint>,
    /// The committer's signed statement of the state the members hold right after the commit,
    /// sealed under a key of the epoch the newcomer joins (§11.3, §12.2, §6.14): only the group
    /// can read it.
    #[serde(with = "serde_bytes")]
    pub state: Vec<u8>,
    /// The MLS Welcome.
    #[serde(with = "serde_bytes")]
    pub welcome: Vec<u8>,
    /// Who the members are, for a newcomer that never met them: it checks every member's
    /// certificate before it joins, so it could not open `state` first.
    pub introductions: Vec<IdentityCard>,
    /// Where the cards of the others are, in a space whose members do not fit here
    /// ([`Endpoint::meet_members`]).
    pub stored: Option<crate::StoredIntroductions>,
}

/// Local routing and replay coordinates. Neither field grants authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpacePosition {
    pub main_thread: ThreadId,
    /// Highest sequence number processed by this endpoint.
    pub cursor: Seq,
}

/// The MLS endpoint and what was declared for this particular device (§17.1, §17.4).
/// Membership establishes reach at the endpoint, never at a gateway delegate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberClasses {
    /// Evidence of an outstanding Welcome or a signed refusal (§4.3).
    pub join_notice: Option<String>,
    /// First position at which we saw this stay.
    pub since: Seq,
    /// This device's comparison with the listed peer. Absent on our own row.
    pub comparison: Option<rtk_kt::VerificationState>,
    pub principal: PrincipalId,
    /// The member that added this agent (§4.2).
    pub agent_of: Option<PrincipalId>,
    pub device: DeviceId,
    pub endpoint_reach: rtk_types::ReachClass,
    pub declared_enforcement: Option<rtk_types::EnforcementClass>,
    pub declared_wake_tier: Option<rtk_types::WakeTier>,
    /// Whether its agent can read the keys of the custodian that would hold its secrets (§7.11).
    pub declared_custody: Option<rtk_types::CustodianClass>,
}

pub(crate) fn declared_classes(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    key: &rtk_crypto::VerifyingKey,
) -> Result<Option<rtk_identity::DeviceClasses>> {
    Ok(
        crate::posture::declared(ctx.tx, &ctx.inner.trust, (principal, device), ctx.clock)?
            .and_then(|posture| match posture.issued {
                Some(issued) => issued.device_classes(device, key).cloned(),
                None => Some(rtk_identity::DeviceClasses {
                    device,
                    enforcement: posture.declaration.enforcement,
                    wake_tier: posture.declaration.wake_tier,
                    unmediated_paths: posture.declaration.unmediated_paths,
                }),
            }),
    )
}

pub(crate) fn seen_since(tx: &Tx<'_>, record: &SpaceRecord, device: DeviceId) -> Result<Seq> {
    Ok(crate::acknowledgment::member_since(tx, record.space, device)?.unwrap_or(record.joined_at))
}

fn member_classes(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    epoch: u64,
    member: &DeviceCertificate,
) -> Result<MemberClasses> {
    let declaration = declared_classes(ctx, member.principal, member.device, &member.device_key)?;
    let custody = crate::posture::declared(
        ctx.tx,
        &ctx.inner.trust,
        (member.principal, member.device),
        ctx.clock,
    )?
    .map(|posture| posture.declaration.custodian);
    Ok(MemberClasses {
        declared_custody: custody,
        join_notice: crate::contact::join_notice(ctx, record.space, member)?,
        since: seen_since(
            ctx.tx,
            record,
            crate::chain::slot(ctx.tx, record.space, member.principal, member.device)?,
        )?,
        comparison: crate::verification::member_view(
            ctx,
            record.space,
            epoch,
            (member.principal, member.device),
        )?,
        principal: member.principal,
        agent_of: crate::facts::load(ctx.tx, member.principal)?
            .and_then(|facts| facts.credential.statement.agent_of),
        device: member.device,
        endpoint_reach: rtk_types::ReachClass::R3,
        declared_enforcement: declaration.as_ref().map(|d| d.enforcement),
        declared_wake_tier: declaration.map(|d| d.wake_tier),
    })
}

/// A space as this endpoint sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceInfo {
    /// Authenticated member name changes observed in this space (§25 F4).
    pub handle_changes: Vec<crate::HandleChange>,
    /// Self-removals waiting for a commit, with each deadline and whether it passed.
    pub pending_leaves: BTreeMap<PrincipalId, (Timestamp, bool)>,
    /// The current space agreement and notices since this device joined (§8.3).
    pub retention: RetentionClass,
    pub default_burn: Vec<rtk_types::BurnTrigger>,
    pub retention_changes: Vec<String>,
    /// One row per MLS device, including members with no current declarations.
    pub member_classes: Vec<MemberClasses>,
    /// Persisted member-visible name.
    pub name: String,
    /// The space.
    pub space: SpaceId,
    /// Who made it and signed its policy.
    pub creator: PrincipalId,
    /// Its kind.
    pub kind: SpaceKind,
    /// Its template.
    pub template: SpaceTemplate,
    /// Effective template policy after edits and group history selection (§6.15).
    pub template_policy: TemplatePolicy,
    /// Its label.
    pub label: ConfidentialityLabel,
    /// Discoverability (Private by default).
    pub discoverability: Discoverability,
    /// Confidentiality (Sealed by default).
    pub confidentiality: Confidentiality,
    /// The profile it encrypts under now (§7.2).
    pub profile: rtk_types::CryptoProfile,
    /// Its state here.
    pub state: SpaceState,
    /// The MLS epoch.
    pub epoch: u64,
    /// The principals in the MLS roster.
    pub members: BTreeSet<PrincipalId>,
    /// The devices in the MLS roster.
    pub devices: BTreeSet<DeviceId>,
    /// The policy generation.
    pub policy_generation: Generation,
    /// Authenticated capability requirements from the MLS group policy.
    pub required_capabilities: Vec<rtk_types::CapabilityId>,
    /// The main thread.
    pub main_thread: ThreadId,
    /// The highest sequence processed.
    pub cursor: Seq,
    /// The root key the space's capability tokens verify under.
    pub capability_root: CapabilityRoot,
    /// What the label means here: the paths through which the host could still obtain
    /// content, as `rtk-labels` renders them.
    pub label_text: String,
    /// The declared auditor member (§8.9).
    pub auditor: Option<PrincipalId>,
    /// How sure this endpoint is that it holds the space's state as its members do (§7.7).
    pub confirmation: crate::StateConfirmation,
    /// Its agents start nothing here, because this device may have missed a stop or a changed right.
    pub agents_held: bool,
    /// Only this device's principal may invite there, with no other device in the space. So nobody
    /// can let this device in again (§4.6 step 4).
    pub only_inviter: bool,
    /// Where the comparison with other members stands (§7.7).
    pub verification: rtk_kt::VerificationState,
    /// How recently this device must have verified the space to send content there, if at all, and
    /// whether content waits for that now.
    pub verified_within: Option<DurationMs>,
    pub content_held: bool,
    /// What everything sealed for the space is padded to (§5).
    pub size_buckets: Vec<u32>,
    /// Who closed the space and when (§8.4).
    pub closed: Option<crate::SpaceClosure>,
    /// How this device was taken out of the space, or that its broker says so.
    pub removal: Option<crate::Removal>,
}

/// A thread's sealed title, announced to members inside the group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ThreadAnnouncement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_burn: Option<HeaderBurnClass>,
    pub thread: ThreadId,
    pub title: String,
}

pub(crate) const THREAD_CONTROL: &str = "rtk-sdk.thread";
pub(crate) const RETAINED_THREAD_CONTROL: &str = "rtk-sdk.thread-retention/1";

/// Retention is a versioned control; the original announcement and stored title stay intact.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RetainedThreadAnnouncement {
    pub announcement: ThreadAnnouncement,
    pub retention: RetentionClass,
}

pub(crate) fn decode_thread(name: &str, body: &[u8]) -> Result<ThreadAnnouncement> {
    Ok(decode_retained_thread(name, body)?.0)
}

/// The announcement, and the thread's own retention if it has one.
pub(crate) fn decode_retained_thread(
    name: &str,
    body: &[u8],
) -> Result<(ThreadAnnouncement, Option<RetentionClass>)> {
    match name {
        THREAD_CONTROL => Ok((rtk_codec::from_slice(body)?, None)),
        RETAINED_THREAD_CONTROL => {
            let value: RetainedThreadAnnouncement = rtk_codec::from_slice(body)?;
            Ok((value.announcement, Some(value.retention)))
        }
        _ => Err(Outcome::TargetMismatch.into()),
    }
}
pub(crate) const ADMISSION_CONTROL: &str = "rtk-sdk.admission";
pub(crate) const ISSUER_INFO: &[u8] = b"ratatoskr.sdk.capability-issuer";

/// What a committer sends the members before an Add so each can run checks (a)–(f).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdmissionData {
    /// Identity certificate offered only for a named certifier criterion (§4.11).
    pub certification: Option<String>,
    pub bridge: Option<rtk_types::RegistrationId>,
    pub egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
    pub consent: Signed<JoinConsent>,
    pub certificate: Signed<DeviceCertificate>,
    pub committer: Signed<rtk_identity::CommitterAdmission>,

    pub join_intent: Option<Signed<crate::JoinIntent>>,
    /// The redemption of the join link this device came by (§13.8).
    pub redemption: Option<Signed<rtk_links::ticket::Redemption>>,
    /// The committer's confirmation that it compared codes with this device, where the link or
    /// the space's label asks for one.
    pub approval: Option<crate::ceremony::AdmissionApproval>,
    /// Who the newcomer is, for the members that never met it.
    pub candidate: Option<IdentityCard>,
    /// The committer's posture, where the space's template sets a floor for the right it admits
    /// under (§25 F1).
    pub admitter: Option<Signed<crate::MemberPosture>>,
}
// PRD §4.2 / §22.8: this changed record has an explicit version. RCE defaults cannot
// migrate a signed field layout; legacy records are refused before decoding the payload.
#[derive(Serialize, Deserialize)]
#[serde(remote = "AdmissionData")]
struct AdmissionDataFieldsV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bridge: Option<rtk_types::RegistrationId>,
    egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
    consent: Signed<JoinConsent>,
    certificate: Signed<DeviceCertificate>,
    committer: Signed<rtk_identity::CommitterAdmission>,
    join_intent: Option<Signed<crate::JoinIntent>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redemption: Option<Signed<rtk_links::ticket::Redemption>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approval: Option<crate::ceremony::AdmissionApproval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    candidate: Option<IdentityCard>,
    admitter: Option<Signed<crate::MemberPosture>>,
}
#[derive(Serialize)]
struct AdmissionDataRef<'a>(#[serde(with = "AdmissionDataFieldsV2")] &'a AdmissionData);
/// The payload decodes as a map, so the fields that are omitted while empty may be absent.
struct AdmissionDataOwned(AdmissionData);
impl<'de> Deserialize<'de> for AdmissionDataOwned {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = AdmissionDataOwned;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("versioned AdmissionData fields")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                AdmissionDataFieldsV2::deserialize(serde::de::value::MapAccessDeserializer::new(
                    map,
                ))
                .map(AdmissionDataOwned)
            }
        }
        deserializer.deserialize_map(Fields)
    }
}
impl Serialize for AdmissionData {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&rtk_codec::RECORD_VERSION)?;
        tuple.serialize_element(&AdmissionDataRef(self))?;
        tuple.end()
    }
}
impl<'de> Deserialize<'de> for AdmissionData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = AdmissionData;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned AdmissionData")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let version: u32 = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record version"))?;
                if version != rtk_codec::RECORD_VERSION {
                    return Err(serde::de::Error::custom(
                        rtk_codec::UNSUPPORTED_RECORD_VERSION,
                    ));
                }
                let value: AdmissionDataOwned = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record payload"))?;
                Ok(value.0)
            }
        }
        deserializer.deserialize_tuple(2, RecordVisitor)
    }
}

fn label_for(policy: &TemplatePolicy) -> ConfidentialityLabel {
    // Without k independent witnesses verified at this endpoint, a sealed space earns `sealed`,
    // never `host-confidential` (§7.6, §5.1).
    match policy.confidentiality {
        Confidentiality::Transparent => ConfidentialityLabel::Transparent,
        Confidentiality::Sealed => ConfidentialityLabel::Sealed,
    }
}

impl Endpoint {
    /// Create a space from a signed template (§6.15): the template's publisher signature and
    /// floor are verified, the full policy is applied, and the MLS group is created with the
    /// space's requirements and membership lock in its GroupContext (§7.1). New spaces are
    /// Sealed and Private unless the template says otherwise (§6.2).
    pub async fn create_space(
        &self,
        template: TemplateDocument,
        kind: SpaceKind,
    ) -> Result<SpaceId> {
        self.run_changed(move |ctx| create_space(ctx, template, kind, None))
            .await
    }

    /// Begin a bridged conversation and sign its first invitation in one
    /// transaction. After interruption, the dedicated service can only resume
    /// the unpublished creation it already holds (§6.11, §17.6).
    pub async fn begin_bridged_pair(
        &self,
        template: TemplateDocument,
        pair: SpaceKind,
    ) -> Result<(SpaceId, Signed<Invitation>)> {
        const FIRST: &[u8] = b"pair-first-invitation";
        self.run_changed(move |ctx| {
            let SpaceKind::BridgedPair {
                bridge,
                counterpart,
                ..
            } = &pair
            else {
                return Err(Outcome::PolicyDenied.into());
            };
            if *bridge != ctx.principal()? || ctx.delegate.is_some() {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(id) = crate::pair_service::space(ctx.tx)?
                && load(ctx.tx, id)?.policy.kind == pair
            {
                if ctx
                    .tx
                    .exists(crate::native_broker::PUBLISHED_SPACE, id.as_bytes())?
                {
                    return Err(Outcome::Fenced.into());
                }
                let invitation = ctx
                    .tx
                    .get(kind::SINGLETON, FIRST)?
                    .ok_or(Outcome::DependencyMissing)?;
                return Ok((id, invitation));
            }
            let who = *counterpart;
            let id = match left_empty(ctx, &pair)? {
                Some(id) => id,
                None => create_space(ctx, template, pair, None)?,
            };
            if broker_generation(ctx.tx, id)?.is_none() {
                let first = load(ctx.tx, id)?.policy.generation;
                begin_broker_generation(ctx.tx, id, first, first)?;
            }
            let invitation = invite(ctx, id, who, None)?;
            if crate::pair_service::space(ctx.tx)? == Some(id) {
                ctx.tx.put(kind::SINGLETON, FIRST, &invitation)?;
            }
            Ok((id, invitation))
        })
        .await
    }

    /// Create a general space that declares `auditor` as its auditor member (§8.9), as the
    /// `incident` template requires: everyone sees the declaration before joining, and the
    /// auditor's duty is outside consent (§12.9).
    pub async fn create_audited_space(
        &self,
        template: TemplateDocument,
        auditor: PrincipalId,
    ) -> Result<SpaceId> {
        self.run_changed(move |ctx| create_space(ctx, template, SpaceKind::Group, Some(auditor)))
            .await
    }

    /// `rtk dm <peer>` (§6.11): the pair's most recent direct space, or, when there is none or
    /// `new` asks for another (one per topic), a proposed direct space from the signed `direct`
    /// template with the invitation the peer answers. The peer's `contact` consent decides it:
    /// when the two share a space, `allow` signs a join-consent, `ask` holds it in the airlock
    /// and `deny` declines it; when they share none it is an introduction, which waits in the
    /// airlock for a ceremony unless it is denied or a controller-signed rule allows it. The space goes live only when this endpoint
    /// admits the peer's join; `note` travels as untrusted text.
    pub async fn open_direct(
        &self,
        template: TemplateDocument,
        peer: PrincipalId,
        new: bool,
        note: Option<String>,
    ) -> Result<DirectSpace> {
        if !new && let Some(space) = self.direct_space(peer).await? {
            return Ok(DirectSpace::Existing(space));
        }
        let (space, invitation) = self
            .run_changed(move |ctx| propose_direct(ctx, template, peer, note, !new))
            .await?;
        Ok(DirectSpace::Proposed {
            space,
            invitation: Box::new(invitation),
        })
    }

    /// Start a fresh direct conversation from the authenticated bridged-pair lock. Only the
    /// linked principal and counterpart can do so. Ordinary contact consent and admission run
    /// again, with no history transfer and no bridge membership in the new space.
    pub async fn open_direct_from_bridged(
        &self,
        source: SpaceId,
        template: TemplateDocument,
    ) -> Result<DirectSpace> {
        let peer = self
            .run(move |ctx| {
                let record = load(ctx.tx, source)?;
                require_sendable(&record)?;
                let MembershipLock::BridgedPair {
                    linked_principal,
                    counterpart,
                    ..
                } = record.group.membership
                else {
                    return Err(Outcome::NotAdmitted.into());
                };
                let linked = match ctx.tx.get::<Option<PrincipalId>>(
                    crate::bridge_support::PAIR_LINK_STATE,
                    source.as_bytes(),
                )? {
                    Some(current) => current.ok_or(Outcome::NotAdmitted)?,
                    None => match linked_principal {
                        Some(original) => original,
                        None => ctx
                            .tx
                            .get::<PrincipalId>(
                                crate::bridge_support::PAIR_LINK_CONTROL,
                                source.as_bytes(),
                            )?
                            .ok_or(Outcome::NotAdmitted)?,
                    },
                };
                let me = ctx.principal()?;
                let peer = if me == counterpart {
                    linked
                } else if me == linked {
                    counterpart
                } else {
                    return Err(Outcome::PolicyDenied.into());
                };
                if facts::load(ctx.tx, peer)?
                    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
                    .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?
                    .active_devices()
                    .next()
                    .is_none()
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                Ok(peer)
            })
            .await?;
        self.open_direct(template, peer, true, None).await
    }

    /// The pair's most recent active direct space with `peer`, if one exists (`rtk dm` reuses
    /// it, §6.11), whichever of the two opened it. A re-issued principal is a different
    /// principal, so its old space is never found. Nor is one that no device of `peer` reads any
    /// more: they lost every device in it and came back with another (§4.6). Nor one that the broker
    /// lost part of, once this device's human took that loss: it can't go on (§19).
    pub async fn direct_space(&self, peer: PrincipalId) -> Result<Option<SpaceId>> {
        self.run(move |ctx| direct_with(ctx, peer)).await
    }

    /// What waits in this principal's airlock, oldest first. Entries whose window lapsed are
    /// burned first (§12.9).
    pub async fn airlock(&self) -> Result<Vec<AirlockItem>> {
        self.run_changed(|ctx| {
            burn_lapsed_airlock(ctx)?;
            let entries: Vec<(Vec<u8>, AirlockEntry)> = ctx.tx.scan(kind::AIRLOCK, &[])?;
            let mut items = Vec::new();
            for (_, entry) in entries {
                let statement = &entry.invitation.statement;
                items.push(AirlockItem {
                    space: statement.space,
                    inviter: statement.inviter,
                    who: entry.who.clone(),
                    introduction: entry.introduction,
                    solo: matches!(statement.group.membership, MembershipLock::Solo(_)),
                    direct: matches!(statement.group.membership, MembershipLock::Pair(..)),
                    name: statement.policy.name.clone(),
                    label: statement.policy.label,
                    history: statement.group.history.clone(),
                    without_separation: statement.policy.kind == SpaceKind::Group
                        && statement.policy.policy.floor.without_separation(),
                    confidentiality: statement.policy.policy.confidentiality,
                    note: statement.note.clone(),
                    until: entry.until,
                    proposal: entry.proposal,
                });
            }
            crate::consent_ask::list(ctx, &mut items)?;
            items.sort_by_key(|item| item.until);
            Ok(items)
        })
        .await
    }

    /// Accept an airlock entry (§12.9, §20.1): only with a completed ceremony over its proposal
    /// from this principal's controller. The manifest is evaluated again (a deny since then
    /// still declines); the answer is the join offer the inviter admits, by the ordinary path.
    pub async fn accept_from_airlock(
        &self,
        space: SpaceId,
        confirmation: Signed<rtk_proto::CeremonyConfirmation>,
    ) -> Result<JoinDecision> {
        self.run_changed(move |ctx| accept_from_airlock(ctx, space, confirmation))
            .await
    }

    /// The consent this principal gave in a ceremony to the invitation into `space`, as the offer
    /// its inviter admits by: what [`accept_from_airlock`](Self::accept_from_airlock) made, for a
    /// surface that did not receive it (a bridge's counterpart answers through the space, PRD
    /// §17.6). `None` when no such acceptance waits for its Welcome.
    pub async fn accepted_join_offer(&self, space: SpaceId) -> Result<Option<JoinOffer>> {
        self.run(move |ctx| {
            let Some(pending) = accepted_join(ctx.tx, space)? else {
                return Ok(None);
            };
            offer_of(ctx, pending)
        })
        .await
    }

    /// Decline every invitation to `space` in the airlock: they are burned, and their senders learn
    /// nothing more.
    pub async fn decline_from_airlock(&self, space: SpaceId) -> Result<()> {
        self.run_changed(move |ctx| {
            for (key, entry) in airlock_entries(ctx, space)? {
                decline(ctx, &key, &entry)?;
            }
            Ok(())
        })
        .await
    }

    /// Whether this principal declined `invitation` in the airlock, as far as this device remembers:
    /// until [`DECLINE_KEPT`] after the invitation ended.
    pub async fn invitation_declined(&self, invitation: &Signed<Invitation>) -> Result<bool> {
        let digest = invitation_digest(invitation)?;
        self.run(move |ctx| ctx.tx.exists(DECLINED, &digest)).await
    }

    /// Withdraw the questions about invitations to `space` that
    /// [`consider_handoff`](Self::consider_handoff) put, except those about `waiting`: an answer to
    /// any other lets nobody in.
    pub async fn keep_named_questions(
        &self,
        space: SpaceId,
        waiting: Vec<Signed<Invitation>>,
    ) -> Result<()> {
        self.run(move |ctx| {
            for (key, entry) in airlock_entries(ctx, space)? {
                if key == airlock_key(&entry.invitation, Asked::ForNamed)?
                    && !waiting.contains(&entry.invitation)
                {
                    burn(ctx, &key, &entry)?;
                }
            }
            Ok(())
        })
        .await
    }

    /// Decline the one invitation `proposal` asks about. Others to the same space, from other
    /// members, go on waiting.
    pub async fn decline_invitation(
        &self,
        space: SpaceId,
        proposal: rtk_types::ProposalId,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let (key, entry) = airlock_entries(ctx, space)?
                .into_iter()
                .find(|(_, entry)| entry.proposal == proposal)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            decline(ctx, &key, &entry)
        })
        .await
    }

    /// Who else reads `space`, where it is a conversation through a bridge (PRD §6.11). `None` for
    /// any other space, and for one this endpoint does not know.
    pub async fn bridged_statement(&self, space: SpaceId) -> Result<Option<String>> {
        self.run(move |ctx| match load(ctx.tx, space) {
            Ok(record) => Ok(bridged_label(&record.group.membership).map(|(_, text)| text)),
            Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::NotFound => Ok(None),
            Err(error) => Err(error),
        })
        .await
    }

    /// A space as this endpoint sees it.
    pub async fn space_info(&self, space: SpaceId) -> Result<SpaceInfo> {
        self.run(move |ctx| view(ctx, space)).await
    }

    /// Read the current thread and cursor without constructing the roster and display label.
    pub async fn space_position(&self, space: SpaceId) -> Result<SpacePosition> {
        self.run(move |ctx| {
            let record = load(ctx.tx, space)?;
            Ok(SpacePosition {
                main_thread: record.main_thread,
                cursor: record.cursor,
            })
        })
        .await
    }

    /// Solo spaces this device still belongs to (§4.6), including transient pastes.
    pub async fn solo_spaces(&self) -> Result<Vec<SpaceId>> {
        self.solo_candidates(false).await.map(|(spaces, _)| spaces)
    }

    /// Usable note-to-self spaces and whether this device ever belonged to one (§4.6).
    /// A transient paste is not a notebook, whatever its display name.
    pub async fn note_spaces(&self) -> Result<(Vec<SpaceId>, bool)> {
        self.solo_candidates(true).await
    }

    async fn solo_candidates(&self, notes_only: bool) -> Result<(Vec<SpaceId>, bool)> {
        self.run(move |ctx| {
            let pastes = if notes_only {
                crate::links::paste_spaces(ctx)?
            } else {
                BTreeSet::new()
            };
            let mut usable = Vec::new();
            let mut known = false;
            for record in all(ctx.tx)? {
                if record.policy.kind == SpaceKind::Solo && !pastes.contains(&record.space) {
                    known = true;
                    if !matches!(record.state, SpaceState::Rejoining | SpaceState::Removed) {
                        usable.push(record.space);
                    }
                }
            }
            Ok((usable, known))
        })
        .await
    }

    /// Every space this endpoint holds.
    pub async fn spaces(&self) -> Result<Vec<SpaceId>> {
        self.run(|ctx| Ok(all(ctx.tx)?.into_iter().map(|r| r.space).collect()))
            .await
    }

    /// Create a thread: a random opaque ID in headers, its title sealed and announced inside
    /// the group (§6.1).
    pub async fn create_thread(&self, space: SpaceId, title: String) -> Result<ThreadId> {
        self.run_changed(move |ctx| {
            let thread = ThreadId::from_bytes(ctx.random());
            announce_thread(ctx, space, thread, title.clone())?;
            Ok(thread)
        })
        .await
    }

    /// Open `thread`, whose ID the caller derived from what the thread stands for. However often it
    /// is asked for, also after an interruption, the space is told of it once.
    pub async fn ensure_thread(
        &self,
        space: SpaceId,
        thread: ThreadId,
        title: String,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            if ctx.tx.exists(kind::THREAD, &thread_key(space, thread))? {
                return Ok(());
            }
            announce_thread(ctx, space, thread, title.clone())
        })
        .await
    }
    /// The sealed title of a thread. It is empty where this member knows the thread only by its
    /// messages: a title announced before it joined is history (§7.3), and one may have burned.
    /// `None` for a thread it does not know.
    pub async fn thread_title(&self, space: SpaceId, thread: ThreadId) -> Result<Option<String>> {
        self.run(move |ctx| title(ctx, space, thread)).await
    }

    /// The threads of `space` this member knows, each titled as [`Self::thread_title`] has it.
    /// The main thread has no announcement; its display title is `main`.
    pub async fn threads(&self, space: SpaceId) -> Result<Vec<(ThreadId, String)>> {
        self.run_changed(move |ctx| {
            let record = load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let mut known = crate::mention::threads(ctx.tx, space)?;
            for (_, announcement) in ctx
                .tx
                .scan::<ThreadAnnouncement>(kind::THREAD, space.as_bytes())?
            {
                known.insert(announcement.thread);
            }
            known.insert(record.main_thread);
            let mut threads = Vec::new();
            for thread in known {
                if thread == record.main_thread {
                    threads.push((thread, String::from("main")));
                } else if let Some(title) = title(ctx, space, thread)? {
                    threads.push((thread, title));
                }
            }
            Ok(threads)
        })
        .await
    }

    /// The message that gave `thread` its title here, for sharing it with somebody who joined
    /// later (§7.3).
    pub async fn thread_announcement(
        &self,
        space: SpaceId,
        thread: ThreadId,
    ) -> Result<rtk_types::MessageRef> {
        self.run(move |ctx| {
            ctx.tx
                .get(kind::THREAD_TITLE_SOURCE, &thread_key(space, thread))?
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }

    /// Invite `invitee` into `space`. Groups require `invite`. A locked space admits only its locked
    /// principals.
    pub async fn invite(&self, space: SpaceId, invitee: PrincipalId) -> Result<Signed<Invitation>> {
        self.run(move |ctx| invite(ctx, space, invitee, None)).await
    }

    /// [`invite`](Self::invite) into a space this endpoint made and publishes next. The invitation
    /// names the number the space is published with, from which its sequencer counts on by itself.
    pub async fn invite_before_publishing(
        &self,
        space: SpaceId,
        invitee: PrincipalId,
    ) -> Result<Signed<Invitation>> {
        self.run(move |ctx| {
            if broker_generation(ctx.tx, space)?.is_none() {
                let first = load(ctx.tx, space)?.policy.generation;
                begin_broker_generation(ctx.tx, space, first, first)?;
            }
            invite(ctx, space, invitee, None)
        })
        .await
    }

    /// Evaluate an invitation under this principal's consent manifest (§4.3, §12.9). On `allow`
    /// a KeyPackage is generated and a join-consent signed; nothing else is created.
    pub async fn consider_invitation(
        &self,
        invitation: Signed<Invitation>,
    ) -> Result<JoinDecision> {
        self.run(move |ctx| consider(ctx, invitation)).await
    }

    /// Admit the device behind a join offer (§4.3): verify its join-consent and run checks
    /// (a)–(f) before any Welcome material exists, then queue the admission data and the Add
    /// commit. The Welcome is released by [`welcome`](Self::welcome) once the commit is merged.
    pub async fn admit(&self, offer: JoinOffer) -> Result<PendingAdmission> {
        self.run_changed(move |ctx| admit(ctx, offer)).await
    }

    /// The Welcome of an admitted device, once its commit was sequenced and merged.
    pub async fn welcome(&self, pending: PendingAdmission) -> Result<Welcome> {
        self.run(move |ctx| {
            let welcome = ctx
                .tx
                .get::<Welcome>(kind::WELCOME, &pending.commit.0)?
                .ok_or(SdkError::Outcome(Outcome::DurablyQueued))?;
            crate::reinitialize::check_handover(ctx, &welcome.invitation.statement)?;
            Ok(welcome)
        })
        .await
    }

    /// Join through a Welcome: the manifest is re-checked before the Welcome is parsed or its
    /// KeyPackage consumed; a refusal discards it unprocessed.
    pub async fn accept_welcome(&self, welcome: Welcome) -> Result<SpaceId> {
        self.take_welcome(welcome, false).await
    }

    pub(crate) async fn take_welcome(&self, welcome: Welcome, named: bool) -> Result<SpaceId> {
        let clocks_apart = self.clock_difference().is_some()
            || welcome
                .commit
                .statement
                .delivered_at
                .is_ahead_of(self.now());
        self.run_changed(move |ctx| {
            if !clocks_apart && rules_out(ctx, &welcome)? {
                crate::contact::refuse_welcome(ctx, &welcome)?;
                return Ok(None);
            }
            if named {
                accept_named_welcome(ctx, welcome).map(Some)
            } else {
                accept_welcome(ctx, welcome).map(Some)
            }
        })
        .await?
        .ok_or_else(|| Outcome::NotAdmitted.into())
    }

    /// Remove a device from a space with a commit (§7.4). Requires `space:admin`, except that a
    /// principal may remove its own devices.
    pub async fn remove_device(&self, space: SpaceId, device: DeviceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let principal = unique_owner(ctx, space, device)?.ok_or(Outcome::NotFound)?;
            remove_device(ctx, space, principal, device)
        })
        .await
    }

    /// Remove one exact MLS leaf even when two homes issued the same number.
    pub async fn remove_member_device(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        device: DeviceId,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| remove_device(ctx, space, principal, device))
            .await
    }

    /// What changed in a space's membership since this device last acknowledged it: shown
    /// before the next send (§4.3 rule 49). A new device of an existing principal is always its
    /// own entry. Under `expansion: hold` it carries the ceremony proposal a human confirms.
    pub async fn membership_changes(&self, space: SpaceId) -> Result<MembershipChanges> {
        self.run(move |ctx| {
            let record = load(ctx.tx, space)?;
            let changes = changes(ctx, &record)?;
            if let Some(proposal) = &changes.proposal {
                crate::ceremony::keep(ctx.tx, proposal)?;
            }
            Ok(changes)
        })
        .await
    }

    /// Acknowledge the current membership before the next send (the pre-send rule, §4.3). An
    /// agent's endpoint acknowledges under its own policy (its `space-posture` consent for each
    /// new principal): a growth it does not accept is refused with `policy-denied` and its sends
    /// stay held. Under `expansion: hold` a human's acknowledgment is a ceremony: without a
    /// completed confirmation of the growth proposal the answer is `ceremony-required` with the
    /// proposal's ID (§20.1); a confirmation from a shell on a CC-3 host is refused where the
    /// space requires a separated channel and labeled otherwise. A confirmation of an earlier
    /// growth covers no later one: the answer is `ceremony-required` with what is pending now.
    ///
    /// A transparent space that somebody else made public asks for the same ceremony, and what was
    /// written before that waits for it. To decline it withdraws those messages, and nothing is
    /// sent there until it is confirmed after all.
    pub async fn acknowledge_membership(
        &self,
        space: SpaceId,
        confirmation: Option<Signed<rtk_proto::CeremonyConfirmation>>,
    ) -> Result<Option<crate::ceremony::CeremonyLabel>> {
        self.run_changed(move |ctx| {
            let mut record = load(ctx.tx, space)?;
            let identity = ctx.identity()?;
            let human = identity.credential.statement.kind == rtk_proto::PrincipalKind::Human;
            let mut label = None;
            if human {
                let changes = changes(ctx, &record)?;
                if let Some(proposal) = changes.proposal {
                    crate::ceremony::keep(ctx.tx, &proposal)?;
                    let Some(confirmation) = confirmation else {
                        return Ok(Err(SdkError::CeremonyRequired(proposal.id)));
                    };
                    if confirmation.statement.proposal != proposal.id {
                        return Ok(Err(SdkError::CeremonyRequired(proposal.id)));
                    }
                    let separation = growth_separation(ctx, &record)?;
                    let completed =
                        crate::ceremony::complete_own(ctx, &proposal, &confirmation, separation);
                    let unpublished = crate::transparent::unpublished(ctx, space)?;
                    let public = crate::transparent::went_public(ctx, space)?;
                    let completed = match completed {
                        Err(declined @ SdkError::Outcome(Outcome::DeclinedByRecipientPolicy))
                            if public =>
                        {
                            // The answer stands: whatever they write next is asked about again,
                            // until they confirm or the space is public no more.
                            crate::outbox::withdraw_unsent(ctx, unpublished)?;
                            return Ok(Err(declined));
                        }
                        completed => completed?,
                    };
                    crate::outbox::sign_again(ctx, unpublished)?;
                    record = load(ctx.tx, space)?;
                    crate::transparent::publish_decided(ctx, space)?;
                    ctx.tx.delete(kind::PROPOSAL, proposal.id.as_bytes())?;
                    label = Some(completed);
                }
            } else if !crate::egress::posture_allows(ctx, &record, None)? {
                return Ok(Err(SdkError::Outcome(Outcome::PolicyDenied)));
            }
            acknowledge(ctx, &mut record)?;
            Ok(Ok(label))
        })
        .await?
    }

    /// Mint a capability token for requests in a space: holder-bound to `holder`, scoped to the
    /// space, with a lifetime within its rights' bound (§4.10). A device that does not hold the
    /// space's root issues under its own certified key, and only what its principal may exercise.
    pub async fn grant_capability(
        &self,
        space: SpaceId,
        holder: rtk_crypto::VerifyingKey,
        rights: BTreeSet<Right>,
        lifetime: DurationMs,
    ) -> Result<rtk_proto::CapabilityRef> {
        self.run_changed(move |ctx| {
            let record = load(ctx.tx, space)?;
            if record.issuer.is_none()
                && !crate::authority::may(
                    ctx,
                    &record,
                    ctx.principal()?,
                    &Right::new("grant:issue")?,
                )?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            mint_capability(ctx, &record, holder, rights, lifetime)
        })
        .await
    }

    /// Mint what this device lets a delegate of its own do (§12.5, §17.4): held by this device,
    /// for these threads alone and with rights its principal exercises now. It is worth nothing
    /// to anybody else, so it needs no right to issue to others.
    pub async fn delegate_capability(
        &self,
        space: SpaceId,
        threads: BTreeSet<ThreadId>,
        rights: BTreeSet<Right>,
        expires: Timestamp,
    ) -> Result<rtk_proto::CapabilityRef> {
        if threads.is_empty() {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            let record = load(ctx.tx, space)?;
            for thread in &threads {
                if !knows_thread(ctx.tx, &record, *thread)? {
                    return Err(Outcome::NotFound.into());
                }
            }
            let holder = ctx.inner.keys().verifying_key();
            let (token, _) = crate::capability::mint(
                ctx,
                &record,
                crate::capability::Mint {
                    holder,
                    rights,
                    expires,
                    threads,
                    constraints: BTreeSet::new(),
                },
            )?;
            Ok(rtk_proto::CapabilityRef(token.to_bytes()))
        })
        .await
    }

    /// Authorize this device's own request in a space. This does not issue authority to another
    /// principal: the token is limited to rights this requester already holds and remains subject
    /// to the receiver's current authority intersection.
    pub async fn request_capability(
        &self,
        space: SpaceId,
        operation: String,
        lifetime: DurationMs,
    ) -> Result<rtk_proto::CapabilityRef> {
        self.run_changed(move |ctx| {
            let record = load(ctx.tx, space)?;
            let rights = ctx.inner.registry.resolve(&operation).required_rights;
            let session = ctx.inner.live_key();
            let holder = session.as_ref().map_or_else(
                || ctx.inner.keys().verifying_key(),
                |key| key.verifying_key(),
            );
            let token = own_capability_for(ctx, &record, holder, rights, lifetime)?;
            match session {
                Some(key) => Ok(token.present(ctx.inner.device, &key)?),
                None => Ok(token),
            }
        })
        .await
    }
}

/// A token for this device's own request, over `rights` its principal may exercise now.
pub(crate) fn own_capability(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    rights: BTreeSet<Right>,
    lifetime: DurationMs,
) -> Result<rtk_proto::CapabilityRef> {
    own_capability_for(
        ctx,
        record,
        ctx.inner.keys().verifying_key(),
        rights,
        lifetime,
    )
}

fn own_capability_for(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    holder: rtk_crypto::VerifyingKey,
    rights: BTreeSet<Right>,
    lifetime: DurationMs,
) -> Result<rtk_proto::CapabilityRef> {
    let principal = ctx.principal()?;
    for right in &rights {
        if !crate::authority::may(ctx, record, principal, right)? {
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
    }
    mint_capability(ctx, record, holder, rights, lifetime)
}

// Use the same space snapshot for checking the requester's rights and minting.
fn mint_capability(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    holder: rtk_crypto::VerifyingKey,
    rights: BTreeSet<Right>,
    lifetime: DurationMs,
) -> Result<rtk_proto::CapabilityRef> {
    let expires = ctx
        .now
        .checked_add(lifetime)
        .ok_or(SdkError::Outcome(Outcome::Malformed))?;
    let (token, _) = crate::capability::mint(
        ctx,
        record,
        crate::capability::Mint {
            holder,
            rights,
            expires,
            threads: BTreeSet::new(),
            constraints: BTreeSet::new(),
        },
    )?;
    Ok(rtk_proto::CapabilityRef(token.to_bytes()))
}

/// What changed in a space's membership since this device last acknowledged it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipChanges {
    /// Devices added since, each its own event even for an existing principal.
    pub added: Vec<DeviceCertificate>,
    /// Devices removed since.
    pub removed: Vec<DeviceId>,
    /// Under `expansion: hold`, or once somebody else made the space public, the proposal a human
    /// confirms in a ceremony before sending.
    pub proposal: Option<rtk_proto::Proposal>,
    /// Exactly what is shown; a ceremony confirmation's digest covers this text.
    pub rendered: String,
}

/// The devices in the space's MLS roster now.
fn roster_devices(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<BTreeSet<DeviceId>> {
    roster(ctx, space)?
        .into_iter()
        .map(|cert| crate::chain::slot(ctx.tx, space, cert.principal, cert.device))
        .collect()
}

pub(crate) fn roster(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Vec<DeviceCertificate>> {
    crate::succession::require_ready(ctx, space)?;
    shown_roster(ctx, space)
}

/// Whom an envelope for `device` in `space` can mean: the members whose devices have that number, or
/// whoever is known to have it if none of them is there any more.
pub(crate) fn holders(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    device: DeviceId,
) -> Result<Vec<PrincipalId>> {
    let mut here = Vec::new();
    for member in shown_roster(ctx, space)? {
        if member.device == device {
            here.push(member.principal);
        }
    }
    if here.is_empty() {
        here.extend(crate::facts::principal_of(ctx.tx, device)?);
    }
    Ok(here)
}

/// [`roster`] for what only shows the space. A device that was started again and has not reached its
/// broker yet may read (§5.1), so this does not wait for the startup comparison. Nothing may be
/// sent, signed or changed on it.
pub(crate) fn shown_roster(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Vec<DeviceCertificate>> {
    Ok(shown_membership(ctx, space)?.1)
}

pub(crate) fn shown_membership(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
) -> Result<(u64, Vec<DeviceCertificate>)> {
    crate::endpoint::with_mls_read(ctx, |p, v| {
        Ok(Group::from_space(space)
            .info(p, v)
            .map(|snapshot| (snapshot.epoch, snapshot.members))
            .unwrap_or_default())
    })
}

/// What grew in a space's membership since this device last acknowledged it.
fn growth(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
) -> Result<(Vec<DeviceCertificate>, Vec<DeviceId>)> {
    let current = if record.state == SpaceState::Active {
        roster(ctx, record.space)?
    } else {
        Vec::new()
    };
    let mut removed = record.acknowledged_devices.clone();
    let mut added = Vec::new();
    for cert in current {
        let slot = crate::chain::slot(ctx.tx, record.space, cert.principal, cert.device)?;
        if !removed.remove(&slot) {
            added.push(cert);
        }
    }
    let removed = removed.into_iter().collect();
    Ok((added, removed))
}

/// The growth decision and its proposal: fixed by the space, the membership generation and
/// exactly what changed, so every rendering of it agrees (§20.1 CER-6b).
fn growth_proposal(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    added: &[DeviceCertificate],
    removed: &[DeviceId],
) -> Result<rtk_proto::Proposal> {
    let mut known = BTreeSet::new();
    for device in &record.acknowledged_devices {
        known.extend(facts::principal_at(ctx.tx, *device)?);
    }
    let added = added
        .iter()
        .map(|cert| {
            Ok(crate::ceremony::AddedDevice {
                device: cert.device,
                principal: cert.principal,
                new_principal: !known.contains(&cert.principal),
                client_class: cert.client_class,
                key_custody: cert.key_custody.clone(),
                origin: crate::security_answers::origin(ctx, cert.principal, cert.device)?
                    .map(|(event, _)| event),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let decision =
        crate::ceremony::TypedDecision::DestinationGrowth(crate::ceremony::GrowthDecision {
            space: record.space,
            membership_generation: record.membership_generation,
            added,
            removed: removed.to_vec(),
            public: crate::transparent::went_public(ctx, record.space)?,
        });
    // A decision nobody took in its window is asked again in the next one: a human away for
    // longer than one window can still confirm, and until then their sends stay paused.
    let window = ctx.operational()?.airlock_window;
    let grown_at = record.grown_at.unwrap_or(Timestamp::from_millis(0));
    let lapsed = ctx.now.saturating_since(grown_at).as_millis() / window.as_millis().max(1);
    let created_at = grown_at.saturating_add(DurationMs::from_millis(
        lapsed.saturating_mul(window.as_millis()),
    ));
    crate::ceremony::proposal(
        ctx.principal()?,
        &decision,
        created_at,
        created_at.saturating_add(window),
    )
}

pub(crate) fn changes(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<MembershipChanges> {
    let (added, removed) = growth(ctx, record)?;
    let proposal = growth_proposal(ctx, record, &added, &removed)?;
    let rendered = crate::ceremony::render(&proposal)?.text;
    let held = record.policy.policy.expansion_hold
        && record.membership_generation > record.acknowledged_generation
        || crate::transparent::went_public(ctx, record.space)?;
    Ok(MembershipChanges {
        added,
        removed,
        proposal: held.then_some(proposal),
        rendered,
    })
}

/// The growth proposal named `id`, if this human's sends wait for it in some space now.
pub(crate) fn pending_growth(
    ctx: &mut Ctx<'_>,
    id: rtk_types::ProposalId,
) -> Result<Option<rtk_proto::Proposal>> {
    for record in all(ctx.tx)? {
        if (record.policy.policy.expansion_hold
            && record.membership_generation > record.acknowledged_generation
            || crate::transparent::went_public(ctx, record.space)?)
            && let Some(proposal) = changes(ctx, &record)?.proposal
            && proposal.id == id
        {
            return Ok(Some(proposal));
        }
    }
    Ok(None)
}

/// Whether a separated channel is required for confirming growth in this space: its template's
/// controller floor, or its label's (a host-confidential space never accepts a shell, §20.1).
pub(crate) fn growth_separation(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
) -> Result<crate::ceremony::Separation> {
    let label = if matches!(record.state, SpaceState::Removed | SpaceState::Rejoining) {
        record.policy.policy.min_label
    } else {
        protection(ctx, record)?
    };
    Ok(separation_for(&record.policy, label))
}

/// Before joining we have only the signed floor. Existing members also enforce the
/// protection the space currently earns, before adding the new leaf (§3.4).
pub(crate) fn protection(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<ConfidentialityLabel> {
    let current = crate::label_state::live_label(ctx, record)?;
    Ok(required_label(&record.policy, current))
}

fn required_label(policy: &SpacePolicy, current: ConfidentialityLabel) -> ConfidentialityLabel {
    if policy.policy.min_label == ConfidentialityLabel::HostConfidential {
        ConfidentialityLabel::HostConfidential
    } else {
        current
    }
}

fn check_client_floor(policy: &SpacePolicy, candidate: &DeviceCertificate) -> Result<()> {
    if candidate.client_class == rtk_types::ClientClass::HostTrusting
        && policy.policy.min_label == ConfidentialityLabel::HostConfidential
    {
        return Err(rtk_identity::IdentityError::AdmissionRejected {
            check: rtk_identity::AdmissionCheck::ClientClass,
        }
        .into());
    }
    Ok(())
}

fn separation_for(
    policy: &SpacePolicy,
    label: ConfidentialityLabel,
) -> crate::ceremony::Separation {
    if label == ConfidentialityLabel::HostConfidential
        // The template floor binds multi-party spaces (F1). A person whose only interface is a
        // shell decides about their own direct space there, labeled (§20.1).
        || policy.kind == SpaceKind::Group
            && !policy.policy.floor.without_separation()
    {
        crate::ceremony::Separation::Required
    } else {
        crate::ceremony::Separation::Labeled
    }
}

/// Record that this device acknowledged the space's current membership.
pub(crate) fn acknowledge(ctx: &mut Ctx<'_>, record: &mut SpaceRecord) -> Result<()> {
    record.acknowledged_generation = record.membership_generation;
    record.acknowledged_devices = roster_devices(ctx, record.space)?;
    store(ctx.tx, record)
}

fn announce_thread(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    thread: ThreadId,
    title: String,
) -> Result<()> {
    let record = load(ctx.tx, space)?;
    let announcement = ThreadAnnouncement {
        default_burn: None,
        thread,
        title,
    };
    ctx.tx
        .put(kind::THREAD, &thread_key(space, thread), &announcement)?;
    outbox::queue(
        ctx,
        Compose::new(
            space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: THREAD_CONTROL.into(),
                body: rtk_codec::to_vec(&announcement)?,
            }),
        ),
    )?;
    Ok(())
}
pub(crate) fn thread_key(space: SpaceId, thread: ThreadId) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(thread.as_bytes());
    key
}

/// The pair space of `kind` that this device is alone in: a stop between its creation and its
/// registration left it, and the next try goes on with it.
fn left_empty(ctx: &mut Ctx<'_>, kind: &SpaceKind) -> Result<Option<SpaceId>> {
    for record in all(ctx.tx)? {
        if record.policy.kind == *kind
            && matches!(
                record.state,
                SpaceState::Active | SpaceState::PendingPublication
            )
            && view(ctx, record.space)?.devices.len() == 1
        {
            return Ok(Some(record.space));
        }
    }
    Ok(None)
}

fn create_space(
    ctx: &mut Ctx<'_>,
    template: TemplateDocument,
    kind: SpaceKind,
    auditor: Option<PrincipalId>,
) -> Result<SpaceId> {
    let planned = plan_space(ctx, template, kind, auditor)?;
    require_creator_floor(ctx, &planned.policy)?;
    materialize(ctx, planned)
}

/// Whether the creator may hold what the space's policy gives it (F1). It is asked once the policy
/// is final: a creator may choose a floor of its own (§6.15).
pub(crate) fn require_creator_floor(ctx: &Ctx<'_>, policy: &SpacePolicy) -> Result<()> {
    own_floor(ctx, policy, &expected_rights(policy, ctx.principal()?))
}
/// Whether this device is at the floor a space with `policy` sets for `rights` (§25 F1).
fn own_floor(ctx: &Ctx<'_>, policy: &SpacePolicy, rights: &BTreeSet<Right>) -> Result<()> {
    if policy.kind != SpaceKind::Group {
        return Ok(());
    }
    crate::posture::floor(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        &policy.policy,
        ctx.principal()?,
        ctx.inner.device,
        rights,
    )
}
/// Whether this device may use its `invite` in `space` at the moment, whoever comes by it: its
/// principal's recovery window withholds that right (§4.6), and so does the floor for it. Without
/// the right itself no link of this device stands ([`SpacePolicy::stands`]).
pub(crate) fn require_own_invite(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    crate::identity_journal::require_high_risk(ctx)?;
    own_floor(ctx, &load(ctx.tx, space)?.policy, &rights(&["invite"]))
}

/// Members and invitees see the same terms of the signed group policy (§25 F1).
pub(crate) fn controller_label(policy: &SpacePolicy) -> String {
    let floor = &policy.policy.floor;
    let mut text = format!(
        "Administrative rights require at least {} controller keys and separation {} or stronger.",
        floor.min_controller_keys, floor.max_separation
    );
    if let Some((class, keys)) = policy.lowered_from {
        if floor.max_separation > class {
            text.push_str(&format!(
                " Required separation was lowered from {class} to {}.",
                floor.max_separation
            ));
        }
        if floor.min_controller_keys < keys {
            text.push_str(&format!(
                " The minimum controller key count was lowered from {keys} to {}.",
                floor.min_controller_keys
            ));
        }
    }
    if floor.without_separation() {
        text.push('\n');
        text.push_str(WITHOUT_SEPARATION);
    }
    text
}

/// What every member and invitee reads where the space lowered F1's floor.
pub(crate) const WITHOUT_SEPARATION: &str =
    "Members may hold administrative rights without controller separation.";

fn pin_witnesses(
    policy: &mut SpacePolicy,
    group: &mut GroupPolicy,
    pins: &rtk_kt::WitnessPolicy,
) -> Result<()> {
    if !pins.is_member_operated() {
        group.witness_keys = pins
            .witnesses
            .iter()
            .map(|w| rtk_crypto::VerifyingKey::from_bytes(&w.public_key.to_bytes()))
            .collect::<std::result::Result<_, _>>()?;
        policy.witness_k = u64::from(pins.k);
    }
    Ok(())
}

/// The policy a new space starts with, from its template and who creates it alone.
fn initial_policy(
    template: TemplateDocument,
    kind: SpaceKind,
    creator: PrincipalId,
    capability_root: CapabilityRoot,
    auditor: Option<PrincipalId>,
    bounds: &rtk_types::SecurityBounds,
) -> Result<(SpacePolicy, GroupPolicy)> {
    let (mut group, principals) = kind.initial_group(creator, template.policy.history_none)?;
    let retention_floor = DurationMs::from_days(u64::from(
        template.policy.incident_retention_floor_days.unwrap_or(0),
    ));
    let mut policy = SpacePolicy {
        labels: rtk_labels::labels::SpaceLabelPolicy {
            egress_expansion: if template.policy.expansion_hold {
                rtk_labels::inventory::ExpansionPolicy::Hold
            } else {
                rtk_labels::inventory::ExpansionPolicy::Notify
            },
            ..Default::default()
        },
        name: template.id().to_owned(),
        retention_options: None,
        template: template.template,
        label: label_for(&template.policy),
        policy: template.policy,
        kind,
        generation: Generation(1),
        retention_floor,
        retention_ceiling: None,
        tightenings: Vec::new(),
        default_burn: HeaderBurnClass::default(),
        buckets: Vec::new(),
        capability_root,
        rights: BTreeMap::new(),
        kt_max_staleness: bounds.kt_max_staleness(),
        verified_within: crate::VerifiedWithin::default(),
        card: Default::default(),
        auto_admit: None,
        witness_k: bounds.kt_witness_k(),
        creator,
        approval_threshold: 1,
        auditor,
        authority: BTreeMap::new(),
        recovery: None,
        roles: BTreeMap::new(),
        register_writers: BTreeMap::new(),
        linked_ceiling: BTreeSet::new(),
        grants: Vec::new(),
        grant_wake_bounds: BTreeMap::new(),
        replacement: None,
        revoked: BTreeMap::new(),
        unsequenced: BTreeMap::new(),
        departed: Default::default(),
        issuers: BTreeMap::new(),
        join_links: Default::default(),
        reporting: None,
        changes: Default::default(),
        succession: None,
        lowered_from: None,
    };
    crate::transparent::require(&policy, &mut group)?;
    for principal in principals {
        let granted = expected_rights(&policy, principal);
        policy.rights.insert(principal, granted);
    }
    Ok((policy, group))
}

/// A space's identifiers, policy, group policy and capability issuer, before its MLS group
/// exists. The template's policy is applied as a whole (§6.15): its member rights, its
/// history policy, its retention floor and its declared auditor; a template whose required
/// behavior this build cannot provide is refused rather than half-applied.
pub(crate) fn plan_space(
    ctx: &mut Ctx<'_>,
    template: TemplateDocument,
    kind: SpaceKind,
    auditor: Option<PrincipalId>,
) -> Result<ProposedSpace> {
    let plan = plan_edited_space(ctx, template, kind, auditor, None)?;
    plan.policy.envelope()?.validate_audit_floor(auditor)?;
    Ok(plan)
}

/// Verify the unedited document. All creator constraints and derived policy
/// (including auditor, member rights and retention) then use the chosen values.
pub(crate) fn plan_edited_space(
    ctx: &mut Ctx<'_>,
    mut template: TemplateDocument,
    kind: SpaceKind,
    auditor: Option<PrincipalId>,
    edited: Option<TemplatePolicy>,
) -> Result<ProposedSpace> {
    let identity = ctx.identity()?;
    let me = identity.certificate.statement.principal;
    verify_template(ctx, &template)?;
    let org_template =
        matches!(template.publisher, TemplatePublisher::Org(_)).then(|| Box::new(template.clone()));
    if let Some(policy) = edited {
        template.policy = policy;
    }
    if template.policy.agents_only
        && identity.credential.statement.kind != rtk_proto::PrincipalKind::Agent
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    match (template.template, &kind) {
        (SpaceTemplate::Direct, SpaceKind::Direct { peer }) if *peer != me => {}
        (SpaceTemplate::Solo | SpaceTemplate::Paste, SpaceKind::Solo) => {}
        (SpaceTemplate::Direct | SpaceTemplate::Solo | SpaceTemplate::Paste, _)
        | (_, SpaceKind::Direct { .. } | SpaceKind::Solo) => {
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
        _ => {}
    }
    if kind != SpaceKind::Group && template.policy.discoverability != Discoverability::Private {
        return Err(Outcome::PolicyDenied.into());
    }
    if template.policy.join_mode == rtk_proto::JoinMode::AutoAdmit {
        // Never a default: it names a member of the space, so it is chosen once there are some.
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    // A content audit is declared before anyone joins (§8.9); only a general space has one.
    if (template.policy.incident_auditor && auditor.is_none())
        || (auditor.is_some() && kind != SpaceKind::Group)
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let space = SpaceId::from_bytes(ctx.random());
    let main_thread = ThreadId::from_bytes(ctx.random());
    let (capability_root, sealed_seed) = fresh_issuer(ctx, space)?;
    let (mut policy, mut group) =
        initial_policy(template, kind, me, capability_root, auditor, &ctx.bounds()?)?;
    policy.succession = crate::pair_service::initial(ctx, space, &policy.kind)?;
    let pins = &ctx.inner.trust.kt.witnesses;
    pin_witnesses(&mut policy, &mut group, pins)?;
    let statement = Signed::sign(
        PolicyStatement {
            generation: Generation(1),
            space,
            creator_device: ctx.inner.device,
            digest: policy_digest(&policy)?,
        },
        ctx.inner.keys().signing(),
    )?;
    Ok(ProposedSpace {
        org_template,
        space,
        main_thread,
        policy,
        group,
        issuer: sealed_seed,
        statement,
    })
}

pub(crate) fn fresh_issuer(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
) -> Result<(CapabilityRoot, SealedLocal)> {
    let seed = zeroize::Zeroizing::new(ctx.random::<32>());
    let issuer = CapabilityIssuer::from_bytes(&seed);
    let capability_root = issuer.root()?;
    let sealed_seed = seal_local(
        ctx.inner.keystore.as_ref(),
        &mut *ctx.rng,
        ISSUER_INFO,
        space.as_bytes(),
        seed.as_slice(),
    )?;
    Ok((capability_root, sealed_seed))
}

/// Create a planned space's MLS group and store its record: the space is live from here.
pub(crate) fn materialize(ctx: &mut Ctx<'_>, planned: ProposedSpace) -> Result<SpaceId> {
    // A space never requires a mechanism withdrawn here, whether its creator named the
    // requirement or the space's kind implies it (§23.4).
    crate::withdrawal::require_mandatory(ctx.tx)?;
    // The proposal may have been stored before the withdrawal.
    if let Some(template) = &planned.org_template {
        verify_template(ctx, template)?;
    } else {
        crate::withdrawal::require_named(ctx.tx, planned.policy.template.id())?;
    }
    crate::withdrawal::require_usable(ctx.tx, &planned.group.required)?;
    let identity = ctx.identity()?;
    let keys = ctx.inner.keys();
    let signer = keys.mls();
    let cert = identity.certificate.statement.clone();
    let group_policy = planned.group.clone();
    let space = planned.space;
    crate::pair_service::bind(ctx, space, &planned.policy.kind)?;
    crate::endpoint::with_space_mls(ctx, space, |p, v| {
        Group::create(p, space, signer, &cert, group_policy, v)?;
        Ok(())
    })?;
    let record = SpaceRecord {
        space,
        policy: planned.policy,
        group: planned.group,
        state: SpaceState::Active,
        main_thread: planned.main_thread,
        cursor: Seq(0),
        joined_at: Seq(0),
        chain_position: 0,
        chain_link: rtk_proto::ChainLink::GENESIS,
        pending_commit: None,
        issuer: Some(planned.issuer),
        membership_generation: 0,
        acknowledged_generation: 0,
        acknowledged_devices: BTreeSet::from([ctx.inner.device]),
        grown_at: None,
        erasure_pending: false,
        leaf_renewed_at: None,
        invitation: None,
        opened_at: ctx.now,
        paired_at: None,
        policy_statement: planned.statement,
    };
    store(ctx.tx, &record)?;
    // The first position at issue may precede the first membership
    // change. Keep epoch zero by the same rule as every later epoch.
    crate::chain::remember(ctx.tx, space, std::slice::from_ref(&cert), Seq(0))?;
    crate::verification::epoch_started(ctx, space, 0, std::slice::from_ref(&cert))?;
    crate::secret_standing::joined(ctx, space, record.cursor)?;
    crate::label_state::record_creator(ctx, &record, &cert)?;
    crate::security_answers::note_readers(ctx, space, 0, &[cert])?;
    crate::label_state::advance(ctx, space)?;
    // The space's locator key exists from its creation; members receive it on admission.
    crate::ops::initial_locator_key(ctx, space)?;
    crate::governance::share_restrictions(ctx, space)?;
    note!(Info, Step::Api, "created a space", space);
    Ok(space)
}

impl Endpoint {
    /// Whether the release this program is part of was verified here, with the signatures of its
    /// release signers. The built-in templates are as good as that (§6.15, §7.8).
    pub async fn release_verified(&self) -> Result<bool> {
        self.run(|ctx| crate::conformance::release_verified(ctx.tx))
            .await
    }

    /// Check the publisher before displaying a document. An external publisher's
    /// document may be inspected even when the reader may not apply it (§6.15).
    pub async fn check_template_publisher(&self, template: TemplateDocument) -> Result<()> {
        self.run(move |ctx| verify_publisher(ctx, &template)).await
    }
}

pub(crate) fn verify_template(ctx: &Ctx<'_>, template: &TemplateDocument) -> Result<()> {
    verify_publisher(ctx, template)?;
    let TemplatePublisher::Org(publisher) = template.publisher else {
        return Ok(());
    };
    let home = ctx.identity()?.credential.statement.org;
    let principal = ctx.principal()?;
    if !facts::is_active(ctx, principal, ctx.inner.device)? {
        return Err(Outcome::NotAdmitted.into());
    }
    if publisher != home {
        let root = crate::trust::root(ctx, home)?;
        if root.is_compromised()
            || !template.has_publisher_grant(
                &ctx.inner.registry,
                ctx.now,
                principal,
                home,
                root.generation(),
                &root.key(),
            )
        {
            return Err(SdkError::TemplateGrantRequired(publisher));
        }
    }
    Ok(())
}

fn verify_publisher(ctx: &Ctx<'_>, template: &TemplateDocument) -> Result<()> {
    crate::withdrawal::require_named(ctx.tx, template.template.id())?;
    match template.publisher {
        TemplatePublisher::Release if template.is_builtin() => {
            template.validate()?;
            Ok(())
        }
        TemplatePublisher::Release => {
            let verified = crate::withdrawal::release_signers(ctx)?
                .iter()
                .any(|key| template.verify(key).is_ok());
            if verified {
                template.validate()?;
                Ok(())
            } else {
                Err(SdkError::Outcome(Outcome::SignatureInvalid))
            }
        }
        TemplatePublisher::Org(org) => {
            let root = crate::trust::root(ctx, org)?;
            if root.is_compromised() {
                return Err(Outcome::PolicyInputStale.into());
            }
            template
                .verify(&root.key())
                .map_err(|_| SdkError::Outcome(Outcome::SignatureInvalid))?;
            template.validate()?;
            crate::withdrawal::require_named(ctx.tx, template.id())
        }
    }
}

/// A space as this endpoint sees it. Its roster and epoch are those of its MLS group; a group
/// that cannot be read is a fault of this endpoint's own storage and fails the call, so that no
/// decision is taken on a roster that is empty because it could not be read.
pub(crate) fn info(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<SpaceInfo> {
    describe(ctx, space, true)
}

/// A space as this endpoint shows it. A group that cannot be read shows no roster and epoch 0,
/// so that an endpoint with damaged state can still be inspected.
pub(crate) fn view(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<SpaceInfo> {
    describe(ctx, space, false)
}

fn interval(value: DurationMs) -> String {
    let ms = value.as_millis();
    if ms == 0 {
        return "zero".into();
    }
    for (unit, name) in [
        (86_400_000, "day"),
        (3_600_000, "hour"),
        (60_000, "minute"),
        (1_000, "second"),
        (1, "millisecond"),
    ] {
        if ms.is_multiple_of(unit) {
            let n = ms / unit;
            return if n == 1 {
                format!("one {name}")
            } else {
                format!("{n} {name}s")
            };
        }
    }
    unreachable!("every interval is a whole number of milliseconds")
}

fn burn_condition(trigger: &rtk_types::BurnTrigger) -> String {
    use rtk_types::BurnTrigger::*;
    match trigger {
        AfterAck => "when every recipient endpoint acknowledges".into(),
        AfterDuration { after } => format!("after {} from sequencing", interval(*after)),
        AtTime { at } => format!("at Unix time {} milliseconds", at.as_millis()),
        ViewOnce => "after one view".into(),
        AfterNReads { n } => format!("after {n} read attempts"),
        OnOperationalClose => "when the request closes".into(),
        OnDisputeClose => "when the dispute closes".into(),
        OnSpaceClose => "when the space closes".into(),
    }
}

fn describe(ctx: &mut Ctx<'_>, space: SpaceId, strict: bool) -> Result<SpaceInfo> {
    let record = load(ctx.tx, space)?;
    rtk_env::failpoint!(&format!("endpoint.describe.{space}"))?;
    let snapshot = if record.state == SpaceState::Rejoining {
        None
    } else {
        crate::endpoint::with_mls_read(ctx, |p, v| match Group::from_space(space).info(p, v) {
            Ok(snapshot) => Ok(Some(snapshot)),
            Err(error @ rtk_mls::Error::Storage(_)) if strict => Err(error.into()),
            // A group this endpoint no longer holds has no roster to show.
            Err(_) => Ok(None),
        })?
    };
    let (epoch, roster) = match snapshot {
        Some(snapshot) => (snapshot.epoch, snapshot.members),
        None => (0, Vec::new()),
    };
    let inventories = crate::label_state::inventories(ctx, space)?;
    let label = &inventories.current;
    let lines = label.render_lines(
        &inventories.history,
        &inventories.plaintext,
        &inventories.exported,
    );
    let shown = match bridged_label(&record.group.membership) {
        Some((best, mut text)) if label.label == best => {
            label.append_device_disclosures(&mut text);
            label.append_operator_statements(&mut text);
            text
        }
        Some((_, text)) => format!("{text}\n{}", lines.label),
        None if crate::transparent::is_public(&record.policy) => {
            format!("{} {}", lines.label, rtk_labels::labels::PUBLIC_TEXT)
        }
        None => lines.label,
    };
    let shown_label = label.label;
    let mut label_text = [
        shown,
        lines.declared_destinations,
        lines.history,
        lines.exported_objects,
        record.policy.reporting_label(),
    ]
    .join("\n");
    label_text.push('\n');
    label_text.push_str(rtk_labels::catalog::SEQUENCER_ASSURANCE);
    // The host reads a transparent space, whatever it is encrypted under.
    if record.policy.policy.confidentiality != Confidentiality::Transparent {
        label_text.push('\n');
        label_text.push_str(&inventories.history.render_profiles());
        label_text.push(' ');
        label_text.push_str(rtk_labels::catalog::KEY_RENEWAL);
        let missing = ctx.inner.profiles.missing(record.group.profile);
        if !missing.is_empty() {
            label_text.push_str(&format!(
                " Unproven in this build: its suite has no recorded {}.",
                missing.join(" and no recorded ")
            ));
        }
    }
    if !record.policy.default_burn.triggers.is_none() {
        let policy = &record.policy;
        let ceiling = policy
            .retention_ceiling
            .map_or_else(|| "none".to_owned(), interval);
        let triggers = policy
            .default_burn
            .triggers
            .triggers()
            .iter()
            .map(burn_condition)
            .collect::<Vec<_>>()
            .join(" or ");
        label_text.push_str(&format!(
            "\nBy default the sending device marks messages to burn {triggers}, whichever comes first. The server follows each message’s header and the space limits. Minimum retention is {}, maximum is {ceiling} from sequencing. Threads can override the default. Messages with burn triggers are excluded from history backups and archives.",
            interval(policy.retention_floor)
        ));
        label_text.push_str(" Offline devices can miss messages and may need readmission if space controls expire. Metadata, old storage pages and outside copies may last indefinitely. Deletion receipts are claims. Key erasure also needs epoch changes and every key copy gone.");
        for line in crate::operator_labels::storage_facts(ctx, space)? {
            label_text.push('\n');
            label_text.push_str(&line);
        }
    }
    for line in crate::space_archive::notices(&record.group.history, &roster) {
        label_text.push('\n');
        label_text.push_str(&line);
    }
    if record.policy.kind == SpaceKind::Group {
        label_text.push('\n');
        label_text.push_str(&controller_label(&record.policy));
    }
    if !record.policy.linked_ceiling.is_empty() {
        label_text.push_str("\nWhoever writes from a linked platform account may wake the members they mention, if they may do so here themselves. Anyone who controls that platform account can do the same. Commands from a platform still need a confirmation.");
    }
    if roster.len() > 1 {
        label_text.push_str("\nEach device signs its own claim of capability support. The running builds of other devices are unverified.");
    }
    let verified_within = crate::verification::required(ctx.tx, &record)?;
    let content_held = crate::verification::hold(ctx, &record)?.is_some();
    let size_buckets = record.policy.padding().to_vec();
    let removal = crate::removal::of(ctx.tx, &record)?;
    let only_inviter = only_inviter(ctx, &record.policy, &roster);
    Ok(SpaceInfo {
        handle_changes: crate::org_handles::changes(ctx, &record, &roster)?,
        pending_leaves: crate::space_management::leaving(ctx.tx, space)?
            .into_iter()
            .map(|(principal, request)| (principal, (request.due_at, ctx.now >= request.due_at)))
            .collect(),
        retention: record.policy.envelope()?.retention,
        default_burn: record.policy.default_burn.triggers.triggers().to_vec(),
        retention_changes: ctx
            .tx
            .scan::<String>(RETENTION_NOTICE, space.as_bytes())?
            .into_iter()
            .map(|(_, text)| text)
            .collect(),
        member_classes: roster
            .iter()
            .map(|member| member_classes(ctx, &record, epoch, member))
            .collect::<Result<_>>()?,
        name: record.shown_name(),
        space,
        creator: record.policy.creator,
        kind: record.policy.kind,
        template: record.policy.template,
        template_policy: record.policy.policy.clone(),
        label: shown_label,
        discoverability: record.policy.policy.discoverability,
        confidentiality: record.policy.policy.confidentiality,
        profile: record.group.profile,
        state: record.state,
        epoch,
        members: roster.iter().map(|m| m.principal).collect(),
        devices: roster.iter().map(|m| m.device).collect(),
        only_inviter,
        policy_generation: record.policy.generation,
        required_capabilities: record.group.required.iter().cloned().collect(),
        main_thread: record.main_thread,
        cursor: record.cursor,
        capability_root: record.policy.capability_root,
        label_text,
        auditor: record.policy.auditor,
        confirmation: crate::newcomer::confirmation(ctx, space)?,
        agents_held: crate::andon::held_here(ctx, space)?,
        verification: if epoch == 0 && roster.is_empty() {
            rtk_kt::VerificationState::Unchecked
        } else {
            crate::verification::state(ctx, space)?
        },
        verified_within,
        content_held,
        size_buckets,
        closed: crate::space_close::view(ctx.tx, space)?,
        removal,
    })
}

/// Whether no other device in `roster` is one of a principal that holds `invite`, and this one is.
fn only_inviter(ctx: &Ctx<'_>, policy: &SpacePolicy, roster: &[DeviceCertificate]) -> bool {
    let mut inviters = roster
        .iter()
        .filter(|member| policy.holds_at(member.principal, "invite", ctx.now));
    let first = inviters.next().filter(|_| inviters.next().is_none());
    first.is_some_and(|only| {
        only.device == ctx.inner.device && ctx.principal().is_ok_and(|own| only.principal == own)
    })
}

/// The label a space earns at this endpoint now (§3.4–§3.5), from `rtk-labels`'s evaluator
/// over recorded admission provenance, the live roster and destinations, current admission
/// policy, witnessed KT and release trust. Closing a policy never reconstructs provenance.
pub(crate) fn earned_label(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
    group: &GroupPolicy,
    roster: &[DeviceCertificate],
    epoch: u64,
) -> Result<rtk_labels::LabelDecision> {
    let assessed = crate::label_state::assess(ctx, space, policy, group, roster, epoch)?;
    Ok(crate::label_state::current_decision(
        ctx,
        &assessed.input,
        &assessed.facts,
        &crate::label_state::history(ctx.tx, space)?,
        epoch,
    ))
}
pub(crate) fn invite(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    invitee: PrincipalId,
    note: Option<String>,
) -> Result<Signed<Invitation>> {
    let way = Way::Person { note, renews: None };
    invite_by(ctx, space, invitee, way)
}
/// Say what `invitation` said to `invitee` again, to what the space is now. Nobody decides anything
/// anew: it takes the place of one that still stands, and runs out with it.
pub(crate) fn invite_again(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    invitee: PrincipalId,
    note: Option<String>,
    invitation: &InvitationDigest,
) -> Result<Signed<Invitation>> {
    let renews = permission::open_until(ctx, space, invitee, invitation)?;
    let renews = Some(renews.ok_or(Outcome::NotAdmitted)?);
    permission::end(
        ctx,
        space,
        permission::Which::Invitation(invitee, invitation),
    )?;
    let way = Way::Person { note, renews };
    invite_by(ctx, space, invitee, way)
}
/// The invitation that answers a redemption of a join link, in the exchange `of`: into the link's
/// guest role (§13.5).
pub(crate) fn invite_guest(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    invitee: PrincipalId,
    of: permission::Exchange,
) -> Result<Signed<Invitation>> {
    invite_by(ctx, space, invitee, Way::Link(of))
}
/// After learning the recipient's card, check their home and kind before sealing an invitation.
pub(crate) fn takes(ctx: &mut Ctx<'_>, space: SpaceId, principal: PrincipalId) -> Result<bool> {
    let Some(record) = find(ctx.tx, space)? else {
        // A direct proposal has no roster yet.
        return Ok(true);
    };
    crate::partner::require_mutual_trust(ctx, space, principal)?;
    let facts = facts::load(ctx.tx, principal)?.ok_or(Outcome::PolicyInputStale)?;
    Ok(record.policy.takes(facts.credential.statement.kind))
}
/// Whether `space` still is what `invitation` asked its invitee to join. Who else is a member, and
/// with which rights, may have changed since: the consent was to the space's terms (§4.3).
pub(crate) fn invitation_stands(ctx: &Ctx<'_>, invitation: &Invitation) -> Result<bool> {
    let record = load(ctx.tx, invitation.space)?;
    Ok(record.group == invitation.group
        && policy_digest(&record.policy)? == policy_digest(&invitation.policy)?)
}
pub(crate) fn invite_requested(
    ctx: &mut Ctx<'_>,
    asked: crate::join::PendingJoinRequest,
) -> Result<Signed<Invitation>> {
    let (space, requester) = (asked.space, asked.requester);
    crate::join::verify_intent(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        &asked.intent,
        space,
        requester,
    )?;
    // Nobody approves by what this device's own change is about to replace.
    if outbox::change_unapplied(ctx.tx, &load(ctx.tx, space)?)? {
        return Err(Outcome::CasConflict.into());
    }
    invite_by(ctx, space, requester, Way::Request(Box::new(asked)))
}
/// Replace a restored member device's leaf with its fresh one (§4.6 step 4), through the
/// consent-gated admission (§4.3). One commit does both, so there is no moment at which the
/// device is out of the space.
pub(crate) fn readmit(
    ctx: &mut Ctx<'_>,
    request: crate::rejoin::RejoinRequest,
) -> Result<PendingAdmission> {
    let space = request.space;
    if let Some(seq) = request.missing
        && crate::missed::still_missing(ctx.tx, space, seq)?
    {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Control,
            "readmission waits for the change missing from the earlier handoff",
            space,
            seq
        );
        return Err(Outcome::PolicyInputStale.into());
    }
    let certificate = &request.certificate.statement;
    let invitation = invite_by(ctx, space, certificate.principal, Way::Return)?;
    let egress = ctx.tx.get(
        "admission-egress",
        &crate::chain::member_key(ctx.tx, space, certificate.principal, certificate.device)?,
    )?;
    admit_device(
        ctx,
        JoinOffer {
            certification: request.certification,
            egress,
            permission: request.permission,
            invitation,
            key_package: request.key_package,
            consent: request.consent,
            certificate: request.certificate,
        },
        true,
        None,
    )
}
/// The removal of `person` that is to come before a yes given now: they asked to leave, or this device
/// takes one of theirs out.
pub(crate) fn removal_under_way(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    person: PrincipalId,
) -> Result<Option<permission::Ordered>> {
    if crate::space_management::leaving(ctx.tx, record.space)?.contains_key(&person) {
        return Ok(Some(permission::Ordered::Leave));
    }
    let Some(commit) = record.pending_commit else {
        return Ok(None);
    };
    let Some(outbox::EntryKind::Commit(purpose)) =
        outbox::load(ctx.tx, commit)?.map(|entry| entry.kind)
    else {
        return Ok(None);
    };
    let CommitPurpose::Remove { device } = *purpose else {
        return Ok(None);
    };
    for member in roster(ctx, record.space)? {
        if member.principal == person
            && crate::chain::slot(ctx.tx, record.space, person, member.device)? == device
        {
            return Ok(Some(permission::Ordered::Commit(commit)));
        }
    }
    Ok(None)
}
/// By which way an invitation lets its invitee in.
enum Way {
    /// It goes to the person, whichever of its devices answers.
    Person {
        note: Option<String>,
        /// When it runs out, and which removal it outlasts, where that is decided already.
        renews: Option<(Timestamp, Option<permission::Ordered>)>,
    },
    Request(Box<crate::join::PendingJoinRequest>),
    Link(permission::Exchange),
    /// A restored member device returns (§4.6 step 4).
    Return,
}
fn invite_by(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    invitee: PrincipalId,
    way: Way,
) -> Result<Signed<Invitation>> {
    let me = ctx.principal()?;
    let record = load(ctx.tx, space)?;
    require_sendable(&record)?;
    // A first invitation starts the lookup. Its recipient is checked again
    // before the introduction leaves this device and at admission.
    let stranger = matches!(way, Way::Person { .. }) && facts::load(ctx.tx, invitee)?.is_none();
    if !matches!(way, Way::Return) && !stranger {
        crate::partner::require_mutual_trust(ctx, space, invitee)?;
    }
    let exchange = match &way {
        Way::Person { .. } | Way::Return => None,
        Way::Request(asked) => Some(permission::Exchange {
            request: asked.request,
            device: asked.device,
            key_package: Some(asked.key_package),
            link: None,
            until: asked.expires,
        }),
        Way::Link(of) => Some(*of),
    };
    let by_rule = matches!(way, Way::Request(_)) && crate::auto_admit::is_agent(&record.policy, me);
    if matches!(way, Way::Return) {
        record.policy.invitation_right(me, false, ctx.now)?;
    } else {
        permission::stands(ctx, &record, invitee, exchange.as_ref(), by_rule)?;
    }
    // `invite` and `admit` are withheld while this principal's recovery window is open (§4.6).
    crate::identity_journal::require_high_risk(ctx)?;
    let recorded = !matches!(way, Way::Return);
    let mut expires = ctx.now.saturating_add(ctx.operational()?.airlock_window);
    let (mut note, mut join_intent, mut link, mut ordered) = (None, None, None, None);
    match way {
        Way::Person { note: said, renews } => {
            note = said;
            ordered = match renews {
                Some((until, ordered)) => {
                    expires = expires.min(until);
                    ordered
                }
                // This is the later decision, and a removal that is under way is what comes first.
                None => removal_under_way(ctx, &record, invitee)?,
            };
        }
        Way::Request(asked) => join_intent = Some(asked.intent),
        Way::Link(of) => link = of.link,
        Way::Return => {}
    }
    check_note(note.as_deref())?;
    let mut policy = record.policy.clone();
    if link.is_some() {
        // Whoever redeemed a link is a stranger until it joins, and a roster is for members
        // (§13.9). It gets the space's own terms, which their author signed without any member's
        // name, and everything else with its Welcome.
        policy.clear_governance();
        policy.generation = record
            .policy_statement
            .statement
            .generation
            .max(Generation(1));
    } else {
        policy
            .rights
            .entry(invitee)
            .or_insert_with(|| expected_rights(&record.policy, invitee));
    }
    let label_snapshot = crate::LabelStateSnapshot::default();
    #[cfg(feature = "test-support")]
    let label_snapshot = ctx
        .tx
        .get(LEGACY_LABELS, space.as_bytes())?
        .unwrap_or(label_snapshot);
    let moves = crate::succession::moves(ctx.tx, space)?;
    let mut appointed_keys = Vec::new();
    for step in &moves {
        let present = crate::server_keys::newest(ctx.tx, step.successor)?;
        // It is recognized in the plan by the first and answers now under the second.
        for key in [step.successor, present] {
            let line = crate::server_keys::line_to(ctx.tx, key)?;
            if !line.is_empty() && !appointed_keys.contains(&line) {
                appointed_keys.push(line);
            }
        }
    }
    let invitation = Invitation {
        appointed_keys,
        appointments: moves.into_iter().map(|m| (m.installed, m.votes)).collect(),
        reuse_direct: false,
        shared_with_partner: !crate::partner::orgs_in(ctx, space)?.is_empty(),
        label_snapshot,
        space,
        inviter: me,
        inviter_device: ctx.inner.device,
        invitee,
        policy,
        group: record.group.clone(),
        main_thread: record.main_thread,
        expires,
        note,
        policy_statement: record.policy_statement.clone(),
        revoked_grants: Vec::new(),
        sequencer: Some(crate::sequencer::id(ctx, space)?),
        broker_generation: broker_generation(ctx.tx, space)?,
        join_intent,
        link,
    };
    let invitation = Signed::sign(invitation, ctx.inner.keys().signing())?;
    if recorded {
        permission::give(ctx, &invitation, exchange, by_rule, ordered)?;
    }
    Ok(invitation)
}

/// Propose a direct space to `peer` (§6.11): plan it and sign the invitation, but create no
/// group until the peer's join is admitted.
fn propose_direct(
    ctx: &mut Ctx<'_>,
    template: TemplateDocument,
    peer: PrincipalId,
    note: Option<String>,
    reuse_direct: bool,
) -> Result<(SpaceId, Signed<Invitation>)> {
    // It invites the peer, whom this device could not admit either (§4.6): said now, and not once
    // the peer has answered.
    crate::identity_journal::require_high_risk(ctx)?;
    let planned = plan_space(ctx, template, SpaceKind::Direct { peer }, None)?;
    let invitation = invite_planned(ctx, &planned, peer, note, reuse_direct)?;
    ctx.tx
        .put(kind::DIRECT_PROPOSAL, planned.space.as_bytes(), &planned)?;
    Ok((planned.space, invitation))
}

/// Invite `invitee` into a space that is planned and not created yet.
pub(crate) fn invite_planned(
    ctx: &Ctx<'_>,
    planned: &ProposedSpace,
    invitee: PrincipalId,
    note: Option<String>,
    reuse_direct: bool,
) -> Result<Signed<Invitation>> {
    invite_planned_on(
        ctx,
        planned,
        invitee,
        note,
        reuse_direct,
        rtk_proto::BrokerId::from_key(&ctx.inner.trust.broker),
    )
}

pub(crate) fn invite_planned_on(
    ctx: &Ctx<'_>,
    planned: &ProposedSpace,
    invitee: PrincipalId,
    note: Option<String>,
    reuse_direct: bool,
    sequencer: rtk_proto::BrokerId,
) -> Result<Signed<Invitation>> {
    check_note(note.as_deref())?;
    let mut policy = planned.policy.clone();
    policy
        .rights
        .entry(invitee)
        .or_insert_with(|| expected_rights(&planned.policy, invitee));
    let invitation = Invitation {
        appointments: Vec::new(),
        appointed_keys: Vec::new(),
        reuse_direct,
        shared_with_partner: false,
        label_snapshot: Default::default(),
        space: planned.space,
        inviter: ctx.principal()?,
        inviter_device: ctx.inner.device,
        invitee,
        policy,
        group: planned.group.clone(),
        main_thread: planned.main_thread,
        expires: ctx.now.saturating_add(ctx.operational()?.airlock_window),
        note,
        policy_statement: planned.statement.clone(),
        revoked_grants: Vec::new(),
        sequencer: Some(sequencer),
        // The space is published with this policy, and its sequencer counts on from there itself.
        broker_generation: Some(
            if ctx
                .tx
                .exists(crate::succession::ARCHIVE, planned.space.as_bytes())?
            {
                Generation(1)
            } else {
                planned.policy.generation
            },
        ),
        join_intent: None,
        link: None,
    };
    let invitation = Signed::sign(invitation, ctx.inner.keys().signing())?;
    permission::give(ctx, &invitation, None, false, None)?;
    Ok(invitation)
}

/// The most a note may be, as for every other note between principals.
const MAX_NOTE: usize = 4096;
fn check_note(note: Option<&str>) -> Result<()> {
    if note.is_some_and(|note| note.len() > MAX_NOTE) {
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}
/// Verify an invitation's signature under its inviter device's recorded key.
pub(crate) fn verify_invitation(ctx: &Ctx<'_>, invitation: &Signed<Invitation>) -> Result<()> {
    verify_invitation_signature(ctx, invitation, ctx.now)?;
    if invitation.statement.expires <= ctx.now {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    Ok(())
}

/// The request it answers and the inviter's right have to stand `at` that time: now, or when the
/// Add was sequenced, for a device that was away since.
fn verify_invitation_signature(
    ctx: &Ctx<'_>,
    invitation: &Signed<Invitation>,
    at: Timestamp,
) -> Result<AdmissionRight> {
    let statement = &invitation.statement;
    // Said before anything of the invitation is taken up, so that nobody consents to a space whose
    // broker this endpoint could not check (§18.1).
    crate::pair_service::invited(ctx, statement)?;
    let key = facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        statement.inviter,
        statement.inviter_device,
    )?;
    invitation.verify(&key)?;
    verify_policy(
        ctx,
        statement.space,
        &statement.policy,
        &statement.policy_statement,
    )?;
    // Name the peer's missing requirement before checking for omissions from
    // our own minimum. Check before answering the invitation or accepting a Welcome.
    rtk_proto::check_requirements(&ctx.inner.supported, &statement.group.required)?;
    statement
        .policy
        .kind
        .verify_membership(statement.policy.creator, &statement.group)?;
    // What the invitee is told of the space, in the airlock and in a ceremony, is read from these:
    // they have to be what a space can be, and agree with each other (§20.1).
    if statement.policy.kind == SpaceKind::Group {
        crate::space_management::policy_shape(ctx, &statement.policy, &statement.group)?;
    } else {
        rtk_proto::check_unattested(&statement.group.required_proven)?;
        crate::transparent::check_agreement(&statement.policy, &statement.group)?;
    }
    check_note(statement.note.as_deref())?;
    // Whoever returns to a space returns to the same kind of space (§6.2).
    if find(ctx.tx, statement.space)?
        .is_some_and(|known| known.group.is_transparent() != statement.group.is_transparent())
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    if !crate::join::publisher_may_list(ctx, statement.space, &statement.policy)? {
        return Err(Outcome::PolicyDenied.into());
    }
    if let Some(intent) = &statement.join_intent {
        crate::join::verify_intent(
            ctx.tx,
            at,
            &ctx.inner.trust,
            intent,
            statement.space,
            statement.invitee,
        )?;
    }
    // An invitation by a link answers this device's own redemption, and comes from who made it.
    if let Some(link) = statement.link {
        crate::link_join::check_invitation(ctx, link, statement)?;
    }
    // The invitee takes no state from an invitation; it only asks whether the documents in it
    // that it can authenticate let the inviter invite. What the space is comes with the Welcome.
    let authentic = crate::governance::authentic(ctx, statement.policy.clone())?;
    let right =
        match authentic.invitation_right(statement.inviter, statement.join_intent.is_some(), at) {
            // A link's invitation shows no rights. The redeemer checked above that it answers its own
            // redemption, and every member checks that the link's creator may admit it.
            Err(_) if statement.link.is_some() => AdmissionRight::Invite,
            Err(_) if crate::succession::invited(ctx, statement)? => AdmissionRight::Invite,
            right => right?,
        };
    if statement.policy.kind == SpaceKind::Group {
        crate::posture::floor(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            &statement.policy.policy,
            statement.inviter,
            statement.inviter_device,
            &rights(&[if right == AdmissionRight::Admit {
                "admit"
            } else {
                "invite"
            }]),
        )?;
    }
    Ok(right)
}

/// The consent action an invitation asks about, and the world it is judged in, with the rights the
/// inviter held `at` that time.
fn admission_world(
    ctx: &Ctx<'_>,
    space: SpaceId,
    inviter: PrincipalId,
    policy: &SpacePolicy,
    group: &rtk_mls::GroupPolicy,
    at: Timestamp,
) -> Result<(ConsentAction, rtk_policy::ConsentWorld)> {
    let direct = matches!(group.membership, MembershipLock::Pair(..));
    let bridged = matches!(group.membership, MembershipLock::BridgedPair { .. });
    let credential = facts::load(ctx.tx, inviter)?.map(|f| f.credential.statement);
    let world = rtk_policy::ConsentWorld {
        sender: Some(inviter),
        sender_roles: crate::consent::named_roles(ctx, inviter)?,
        sender_org: credential.as_ref().map(|c| c.org),
        sender_kind: credential.as_ref().map(|c| c.kind),
        space: Some(space),
        space_confidentiality: Some(policy.policy.confidentiality),
        sender_rights: policy.rights_at(inviter, at),
        via_bridge: bridged,
        ..Default::default()
    };
    // A device joining its own principal's existing direct space answers
    // an admission request. Opening contact with the other principal is separate.
    let action = if (direct && inviter != ctx.principal()?) || bridged {
        ConsentAction::Contact
    } else {
        ConsentAction::Admission
    };
    Ok((action, world))
}

/// A linked account can be refused independently of the bridge inviting
/// us. Its identity never supplies an allowance to the bridge (§17.6).
fn linked_refusal(
    ctx: &Ctx<'_>,
    policy: &SpacePolicy,
    manifest: &rtk_proto::ConsentManifest,
    world: &rtk_policy::ConsentWorld,
    at: Timestamp,
) -> Result<bool> {
    let SpaceKind::BridgedPair {
        linked_principal: Some(principal),
        counterpart,
        ..
    } = &policy.kind
    else {
        return Ok(false);
    };
    if *counterpart != ctx.principal()? {
        return Ok(false);
    }
    let credential = facts::load(ctx.tx, *principal)?.map(|facts| facts.credential.statement);
    let linked = rtk_policy::ConsentWorld {
        sender: Some(*principal),
        sender_roles: crate::consent::named_roles(ctx, *principal)?,
        sender_org: credential.as_ref().map(|c| c.org),
        sender_kind: credential.map(|c| c.kind),
        sender_rights: policy.rights_at(*principal, at),
        ..world.clone()
    };
    Ok(rtk_policy::withdraws(
        at,
        manifest,
        ConsentAction::Contact,
        &linked,
    ))
}

/// Whether this device has to be admitted to the space of `record` again with a fresh leaf (§4.6): it
/// was restored, or it stopped there because it missed a control for good.
pub(crate) fn returns(tx: &Tx<'_>, record: &SpaceRecord) -> Result<bool> {
    Ok(record.state == SpaceState::Rejoining || crate::contradiction::only_behind(tx, record)?)
}

/// Whether this device has to return to the space of `invitation`, and its inviter was a stranger to it
/// there or is somebody it has something against. Then only its controller's word lets it in. One that
/// removed it invites it like anybody else.
fn needs_word(ctx: &mut Ctx<'_>, invitation: &Invitation) -> Result<bool> {
    let Some(record) = find(ctx.tx, invitation.space)? else {
        return Ok(false);
    };
    Ok(returns(ctx.tx, &record)?
        && (!knew_member(ctx, &record, invitation.inviter)?
            || crate::contradiction::concerned(ctx.tx, record.space)?
                .contains(&invitation.inviter)))
}

/// The stay of this device in `space` that stopped because it missed a control is over. Nothing is
/// opened or sent with its state again. What was sequenced since is not read: the leaf of a new stay
/// opens what follows its own admission.
pub(crate) fn end_stay(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    with_mls(ctx, |p, _| Ok(Group::from_space(space).retire(p)?))?;
    ctx.tx.delete_prefix(kind::AHEAD, space.as_bytes())
}

/// Whether this returning device knew `principal` as a member of `record`'s space, or it is this
/// device's own (§4.6 step 4). Everything else it learns of the space now, it learns from the
/// broker, or from somebody the broker chose. So it returns only through a member of its own
/// record: anybody else could lead it into a false copy of the space, and read what it sends.
pub(crate) fn knew_member(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
) -> Result<bool> {
    Ok(principal == ctx.principal()? || record.policy.rights.contains_key(&principal))
}

/// Whether this principal's controller withdrew, since the join, what let this device into
/// `record`'s space: a live deny that covers it with `readmitter` as the inviter. Otherwise
/// the consent given at the join continues, and readmitting the same device to the same space
/// (§4.6) asks for no new one, whatever the manifest would say of a first contact today.
pub(crate) fn consent_withdrawn(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    readmitter: PrincipalId,
) -> Result<bool> {
    let manifest = crate::consent::for_decision(ctx)?.manifest;
    let (action, world) = admission_world(
        ctx,
        record.space,
        readmitter,
        &record.policy,
        &record.group,
        ctx.now,
    )?;
    let Some(held) = manifest else {
        return Ok(false);
    };
    Ok(rtk_policy::withdraws(ctx.now, &held, action, &world)
        || linked_refusal(ctx, &record.policy, &held, &world, ctx.now)?)
}

/// Rights can outlive the last MLS leaf. Only an authenticated current roster
/// of an operational space establishes that the principals still share it (§6.11).
pub(crate) fn shared_space(
    ctx: &mut Ctx<'_>,
    peer: PrincipalId,
    eligible: impl Fn(SpaceId) -> Result<bool>,
) -> Result<Option<SpaceId>> {
    let me = ctx.principal()?;
    for record in all(ctx.tx)?.into_iter().filter(SpaceRecord::is_operational) {
        if eligible(record.space)?
            && crate::endpoint::with_mls_read(ctx, |p, v| {
                let snapshot = Group::from_space(record.space).info(p, v)?;
                Ok(snapshot.active
                    && snapshot
                        .members
                        .iter()
                        .any(|member| member.principal == peer)
                    && snapshot.members.iter().any(|member| member.principal == me))
            })?
        {
            return Ok(Some(record.space));
        }
    }
    Ok(None)
}

/// The invitee's consent to an invitation, and whether it is an introduction. Opening a direct
/// space is `contact` (§6.11): with a principal sharing a space, the manifest's `allow`, `ask`
/// or `deny` decides it; with one sharing none it is an introduction, which lands in the
/// airlock unless denied (§12.9) or allowed by a rule this principal's controller signed. Any
/// other invitation is `admission`, which a principal that denies strangers contact also denies
/// to them. Without a manifest the §12.9 defaults apply; an agent's
/// allowances also need its operator's policy (F3).
pub(crate) fn admission_consent(
    ctx: &mut Ctx<'_>,
    invitation: &Invitation,
) -> Result<(rtk_proto::ConsentDecision, bool)> {
    let now = ctx.now;
    admission_consent_at(ctx, invitation, now, Asked::Anyhow)
}

/// How an invitation or a Welcome reached this endpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Anyhow,
    /// To a service, for a space its operator named as one it serves.
    ForNamed,
}

/// [`admission_consent`] where a request of this device's own has to stand `at` that time, as in
/// [`verify_invitation_signature`].
///
/// A service whose operator named the space has been answered for already, so its default does not
/// ask the operator again. That holds for a group, and every rule of a manifest stands above it.
fn admission_consent_at(
    ctx: &mut Ctx<'_>,
    invitation: &Invitation,
    at: Timestamp,
    asked: Asked,
) -> Result<(rtk_proto::ConsentDecision, bool)> {
    let identity = ctx.identity()?;
    // The complete roster and its declarations arrive with the Welcome.
    let (_, mut posture) = admission_world(
        ctx,
        invitation.space,
        invitation.inviter,
        &invitation.policy,
        &invitation.group,
        at,
    )?;
    posture.notify_allowed = invitation.policy.policy.notify_allowed;
    if !crate::consent::evaluate(ctx, ConsentAction::SpacePosture, &posture)?.is_allow() {
        return Ok((rtk_proto::ConsentDecision::Deny, false));
    }
    // A device returns to the space it was in under the consent given when it joined.
    if let Some(record) = find(ctx.tx, invitation.space)?
        && returns(ctx.tx, &record)?
        && record.group.membership == invitation.group.membership
        && !needs_word(ctx, invitation)?
        && !consent_withdrawn(ctx, &record, invitation.inviter)?
    {
        return Ok((rtk_proto::ConsentDecision::Allow, false));
    }
    let shares_a_space = invitation.inviter == ctx.principal()?
        || shared_space(ctx, invitation.inviter, |_| Ok(true))?.is_some();
    let direct = matches!(invitation.group.membership, MembershipLock::Pair(..));
    // Only an invitation already checked against this device's own
    // appointment can carry consent rules across a change of space ID.
    let source = if let Some(plan) = &invitation.policy.recovery
        && crate::succession::invited(ctx, invitation)?
    {
        Some(load(ctx.tx, plan.source)?)
    } else {
        None
    };
    let (action, mut world) = admission_world(
        ctx,
        source.as_ref().map_or(invitation.space, |old| old.space),
        invitation.inviter,
        source
            .as_ref()
            .map_or(&invitation.policy, |old| &old.policy),
        source.as_ref().map_or(&invitation.group, |old| &old.group),
        at,
    )?;
    world.notify_allowed = invitation.policy.policy.notify_allowed;
    world.shared_space = shares_a_space;
    // A link's invitation names no member's rights (§13.9). It answers this device's own redemption
    // and comes from who made the link, which takes `invite` (§13.8, `verify_invitation`).
    if invitation.link.is_some() {
        world.sender_rights.extend(rights(&["invite"]));
    }
    let crate::consent::DecisionRules {
        manifest, policy, ..
    } = crate::consent::for_decision(ctx)?;
    if let Some(held) = &manifest
        && linked_refusal(ctx, &invitation.policy, held, &world, ctx.now)?
    {
        return Ok((rtk_proto::ConsentDecision::Deny, !shares_a_space));
    }
    // Contact is whether a stranger reaches this principal at all, whatever it proposes: a live
    // `deny` there ends an invitation to a group too (§12.9).
    if action == ConsentAction::Admission
        && !shares_a_space
        && ((policy.as_ref()).is_some_and(|policy| policy.refuses(ConsentAction::Contact))
            || manifest.as_ref().is_some_and(|held| {
                rtk_policy::withdraws(ctx.now, held, ConsentAction::Contact, &world)
            }))
    {
        return Ok((rtk_proto::ConsentDecision::Deny, true));
    }
    let kind = identity.credential.statement.kind;
    let named = asked == Asked::ForNamed
        && kind == rtk_proto::PrincipalKind::Service
        && matches!(invitation.group.membership, MembershipLock::Unlocked);
    let ruled = manifest.as_ref().and_then(|manifest| {
        rtk_policy::ruled_consent(ctx.now, manifest, action, &world, kind, policy.as_ref())
    });
    let result = ruled.unwrap_or_else(|| {
        match rtk_policy::default_consent(action, kind, &world, policy.as_ref()) {
            rtk_policy::ConsentResult::Ask if named => {
                rtk_policy::ConsentResult::Allow { ceiling: None }
            }
            default => default,
        }
    });
    // Everyone who joins a transparent space is told that it is one (§6.2). A person is told by
    // the ceremony that accepts it, so a standing allowance does not stand in for it.
    let returning = match find(ctx.tx, invitation.space)? {
        Some(record) => returns(ctx.tx, &record)?,
        None => false,
    };
    let distrusted = needs_word(ctx, invitation)?;
    let untold = invitation.group.is_transparent()
        && identity.credential.statement.kind == rtk_proto::PrincipalKind::Human
        && !returning;
    let introduction = !shares_a_space;
    // A service asks to join when its operator has it ask (§13.9), and no agent can make it: the
    // invitation that answers its own live request is not put to the operator a second time.
    let own_request = identity.credential.statement.kind == rtk_proto::PrincipalKind::Service
        && match &invitation.join_intent {
            Some(intent) if intent.statement.device == ctx.inner.device => {
                crate::receive::verdict(crate::join::verify_intent(
                    ctx.tx,
                    at,
                    &ctx.inner.trust,
                    intent,
                    invitation.space,
                    identity.certificate.statement.principal,
                ))?
                .is_ok()
            }
            _ => false,
        };
    Ok((
        match result {
            rtk_policy::ConsentResult::Deny { .. } => rtk_proto::ConsentDecision::Deny,
            _ if distrusted => rtk_proto::ConsentDecision::Ask,
            // The controller accepts an introduction: in a ceremony, or beforehand by signing the
            // rule that allows it (§4.3, F3). No other allowance speaks for the controller.
            rtk_policy::ConsentResult::Allow { .. }
                if !untold
                    && (!(direct && introduction)
                        || crate::consent_review::controller_allows(ctx, action, &world)?) =>
            {
                rtk_proto::ConsentDecision::Allow
            }
            rtk_policy::ConsentResult::Ask if own_request && !(direct && introduction) => {
                rtk_proto::ConsentDecision::Allow
            }
            _ => rtk_proto::ConsentDecision::Ask,
        },
        introduction,
    ))
}

/// A join this device consented to, waiting for its Welcome.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PendingJoin {
    pub invitation: Option<Signed<Invitation>>,
    pub consent: Signed<JoinConsent>,
    #[serde(with = "serde_bytes")]
    pub key_package: Vec<u8>,
    /// Accepted from the airlock in a ceremony: an `ask` the controller answered.
    pub accepted_in_ceremony: bool,
}

/// The join of `space` this principal accepted in a ceremony, while it waits for its Welcome.
fn accepted_join(tx: &Tx<'_>, space: SpaceId) -> Result<Option<PendingJoin>> {
    let waiting: Vec<(Vec<u8>, PendingJoin)> = tx.scan(kind::JOIN, &[])?;
    Ok(waiting
        .into_iter()
        .map(|(_, pending)| pending)
        .find(|pending| {
            pending.accepted_in_ceremony
                && pending
                    .invitation
                    .as_ref()
                    .is_some_and(|invitation| invitation.statement.space == space)
        }))
}
pub(crate) fn accepted_in_ceremony(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(accepted_join(tx, space)?.is_some())
}

pub(crate) fn consider(ctx: &mut Ctx<'_>, invitation: Signed<Invitation>) -> Result<JoinDecision> {
    consider_by(ctx, invitation, Asked::Anyhow)
}

/// [`consider`] an invitation to a space that the operator of this service named as one it serves.
///
/// Whoever finds it again on every round until it is answered gets the same answer: one consent over
/// one KeyPackage while it stands, or one question that goes on waiting for the controller.
pub(crate) fn consider_named(
    ctx: &mut Ctx<'_>,
    invitation: Signed<Invitation>,
) -> Result<JoinDecision> {
    verify_invitation(ctx, &invitation)?;
    let now = ctx.now;
    let (decision, _) = admission_consent_at(ctx, &invitation.statement, now, Asked::ForNamed)?;
    let digest = invitation_digest(&invitation)?;
    let consented = latest_join(ctx, &digest)?.is_some_and(|pending| match decision {
        rtk_proto::ConsentDecision::Allow => true,
        rtk_proto::ConsentDecision::Ask => pending.accepted_in_ceremony,
        rtk_proto::ConsentDecision::Deny => false,
    });
    if consented && let Some(offer) = standing_offer(ctx, &digest)? {
        return Ok(JoinDecision::Offer(Box::new(offer)));
    }
    if decision == rtk_proto::ConsentDecision::Ask {
        if ctx.tx.exists(DECLINED, &digest)? {
            return Ok(JoinDecision::Declined);
        }
        burn_lapsed_airlock(ctx)?;
        let key = airlock_key(&invitation, Asked::ForNamed)?;
        if let Some(held) = ctx.tx.get::<AirlockEntry>(kind::AIRLOCK, &key)?
            && held.invitation == invitation
        {
            return Ok(JoinDecision::Held { until: held.until });
        }
    }
    consider_by(ctx, invitation, Asked::ForNamed)
}

fn consider_by(
    ctx: &mut Ctx<'_>,
    invitation: Signed<Invitation>,
    asked: Asked,
) -> Result<JoinDecision> {
    let identity = ctx.identity()?;
    let me = identity.certificate.statement.principal;
    verify_invitation(ctx, &invitation)?;
    if invitation.statement.invitee != me {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    // A space that requires a mechanism withdrawn here is not joined (§23.4).
    crate::withdrawal::require_mandatory(ctx.tx)?;
    crate::withdrawal::require_usable(ctx.tx, &invitation.statement.group.required)?;
    burn_lapsed_airlock(ctx)?;
    let key = airlock_key(&invitation, asked)?;
    let previous: Option<AirlockEntry> = ctx.tx.get(kind::AIRLOCK, &key)?;
    let now = ctx.now;
    let (decision, introduction) = admission_consent_at(ctx, &invitation.statement, now, asked)?;
    if let Some(previous) = &previous {
        burn(ctx, &key, previous)?;
    }
    match rtk_identity::JoinState::invited(decision, ctx.now, ctx.operational()?.airlock_window) {
        rtk_identity::JoinState::Ended => Ok(JoinDecision::Declined),
        rtk_identity::JoinState::AirlockHeld { until } => {
            // Nobody can accept it after its own end.
            let until = until.min(invitation.statement.expires);
            // Endpoint backpressure (§15.2): at most 128 pending introductions/asks.
            let waiting = ctx
                .tx
                .scan_after::<AirlockEntry>(kind::AIRLOCK, &[], None, 128)?;
            // Behind one bridge stands everybody on its platform. They leave room for others, whatever
            // kind of space the bridge says it invites into.
            let inviter = invitation.statement.inviter;
            let of_inviter = waiting
                .iter()
                .filter(|(_, held)| held.invitation.statement.inviter == inviter)
                .count();
            if waiting.len() >= 128
                || of_inviter >= MAX_ASKED_THROUGH_A_BRIDGE && may_be_a_bridge(ctx, inviter)?
            {
                return Err(Outcome::Overloaded.into());
            }
            // Held: nothing is signed and nothing reaches a model (§12.9 airlock). The
            // controller decides in a ceremony over the typed proposal kept here.
            let statement = &invitation.statement;
            let direct = matches!(statement.group.membership, MembershipLock::Pair(..));
            let who = crate::Who::of(ctx, statement.inviter)?;
            let foreign_sequencer = crate::pair_service::invited(ctx, statement)?
                .map(|partner| rtk_proto::BrokerId::from_key(&partner.key));
            let decision = if introduction && direct {
                crate::ceremony::TypedDecision::IntroductionAccept(
                    crate::ceremony::IntroductionDecision {
                        foreign_sequencer,
                        sender: who.clone(),
                        invitation_digest: invitation_digest(&invitation)?,
                        space: statement.space,
                    },
                )
            } else {
                crate::ceremony::TypedDecision::AirlockAsk(Box::new(
                    crate::ceremony::AirlockDecision {
                        archived: statement.group.history.weaker_forward_secrecy(),
                        shared_with_partner: statement.shared_with_partner,
                        foreign_sequencer,
                        space: statement.space,
                        inviter: who.clone(),
                        direct,
                        invitation_digest: invitation_digest(&invitation)?,
                        policy: statement.policy.clone(),
                    },
                ))
            };
            let proposal = crate::ceremony::proposal(me, &decision, ctx.now, until)?;
            crate::ceremony::keep(ctx.tx, &proposal)?;
            ctx.tx.put(
                kind::AIRLOCK,
                &key,
                &AirlockEntry {
                    invitation: invitation.clone(),
                    until,
                    introduction,
                    who,
                    proposal: proposal.id,
                },
            )?;
            Ok(JoinDecision::Held { until })
        }
        _ => join_offer(ctx, invitation, false),
    }
}

/// Sign a join-consent bound to a fresh KeyPackage for an invitation this principal accepts.
pub(crate) fn join_offer(
    ctx: &mut Ctx<'_>,
    invitation: Signed<Invitation>,
    accepted_in_ceremony: bool,
) -> Result<JoinDecision> {
    let identity = ctx.identity()?;
    let keys = ctx.inner.keys();
    let signer = keys.mls();
    let cert = identity.certificate.statement.clone();
    // A link was redeemed, and a request made, with the KeyPackage its device joins with.
    let named = if let Some(link) = invitation.statement.link {
        Some(crate::link_join::key_package(ctx, link)?)
    } else if let Some(intent) = &invitation.statement.join_intent {
        crate::join::requested_package(ctx, intent.statement.request)?.map(|(package, _)| package)
    } else {
        None
    };
    let key_package = crate::endpoint::with_space_mls(ctx, invitation.statement.space, |p, v| {
        let kp = match &named {
            Some(bytes) => KeyPackage::decode(bytes, p, v)?,
            None => {
                // OpenMLS checks a received KeyPackage against the OS clock.
                // In elapsed-time process tests, issue its normal 84-day
                // lifetime on that clock. Receivers still validate it on
                // both clocks. The one-hour consent below uses elapsed time.
                #[cfg(feature = "test-clock")]
                let v = &rtk_mls::Validation {
                    now: v
                        .now
                        .checked_sub(rtk_env::SystemClock::test_elapsed())
                        .ok_or(rtk_mls::Error::Malformed)?,
                    ..*v
                };
                KeyPackage::generate(p, signer, &cert, rtk_mls::KEY_PACKAGE_LIFETIME, v)?
            }
        };
        Ok((kp.encode()?, kp.reference()))
    })?;
    let consent = JoinConsent {
        space: invitation.statement.space,
        key_package_ref: key_package.1,
        inviter_principal: invitation.statement.inviter,
        expiry: ctx.now.saturating_add(DurationMs::from_hours(1)),
        redemption: match invitation.statement.link {
            Some(link) => Some(crate::link_join::consent_digest(ctx, link)?),
            None => None,
        },
    };
    let consent = rtk_identity::sign_join_consent(consent, ctx.inner.keys().signing())?;
    let pending = PendingJoin {
        invitation: Some(invitation.clone()),
        consent: consent.clone(),
        key_package: key_package.0.clone(),
        accepted_in_ceremony,
    };
    ctx.tx.put(kind::JOIN, &key_package.1.0, &pending)?;
    let egress = crate::egress::prepared_for(ctx, &invitation.statement)?;
    crate::egress::check_join_declaration(
        egress.as_ref(),
        &cert,
        invitation.statement.space,
        &invitation.statement.policy,
        invitation.statement.policy.policy.min_label,
        ctx.now,
    )?;
    crate::egress::check_local_admission(
        ctx,
        egress.as_ref(),
        invitation.statement.space,
        &invitation.statement.policy,
        invitation.statement.policy.policy.min_label,
    )?;
    let permission = journal_permission(ctx, &invitation, &consent)?;
    Ok(JoinDecision::Offer(Box::new(JoinOffer {
        certification: crate::identity_bindings::certification(
            ctx,
            &invitation.statement.policy.policy,
        )?,
        egress,
        permission,
        invitation,
        key_package: key_package.0,
        consent,
        certificate: identity.certificate,
    })))
}

/// The offer a join this device consented to stands for.
fn offer_of(ctx: &Ctx<'_>, pending: PendingJoin) -> Result<Option<JoinOffer>> {
    let Some(invitation) = pending.invitation else {
        return Ok(None);
    };
    Ok(Some(JoinOffer {
        certification: crate::identity_bindings::certification(
            ctx,
            &invitation.statement.policy.policy,
        )?,
        egress: crate::egress::prepared_for(ctx, &invitation.statement)?,
        permission: journal_permission(ctx, &invitation, &pending.consent)?,
        invitation,
        key_package: pending.key_package,
        consent: pending.consent,
        certificate: ctx.identity()?.certificate,
    }))
}

/// A join-consent is signed again when less than this is left of it.
const CONSENT_RENEWAL: DurationMs = DurationMs::from_mins(15);

/// The latest join this device consented to through exactly this invitation.
fn latest_join(ctx: &Ctx<'_>, asked: &InvitationDigest) -> Result<Option<PendingJoin>> {
    Ok(ctx
        .tx
        .scan::<PendingJoin>(kind::JOIN, &[])?
        .into_iter()
        .map(|(_, pending)| pending)
        .filter(|pending| {
            pending.invitation.as_ref().is_some_and(|invitation| {
                invitation_digest(invitation).is_ok_and(|digest| digest == *asked)
            })
        })
        .max_by_key(|pending| pending.consent.statement.expiry))
}

/// Whether this principal's manifest still gives the consent this device signed to an invitation: a
/// tightening since takes it back before any Welcome (§4.3).
pub(crate) fn still_consents(ctx: &mut Ctx<'_>, asked: &InvitationDigest) -> Result<bool> {
    let Some(pending) = latest_join(ctx, asked)? else {
        return Ok(false);
    };
    let Some(invitation) = pending.invitation else {
        return Ok(false);
    };
    Ok(match admission_consent(ctx, &invitation.statement)?.0 {
        rtk_proto::ConsentDecision::Allow => true,
        rtk_proto::ConsentDecision::Ask => pending.accepted_in_ceremony,
        rtk_proto::ConsentDecision::Deny => false,
    })
}

/// Whether the latest consent given to this invitation still stands long enough to be admitted.
pub(crate) fn offer_stands(ctx: &Ctx<'_>, asked: &InvitationDigest) -> Result<bool> {
    Ok(latest_join(ctx, asked)?.is_some_and(|pending| {
        pending.consent.statement.expiry > ctx.now.saturating_add(CONSENT_RENEWAL)
    }))
}

/// The offer this principal's consent to this invitation stands for, signed again over a fresh
/// KeyPackage when it is about to lapse. `None` when it did not consent to it. An earlier
/// consent keeps its key until its Welcome can no longer arrive.
pub(crate) fn standing_offer(
    ctx: &mut Ctx<'_>,
    asked: &InvitationDigest,
) -> Result<Option<JoinOffer>> {
    let Some(pending) = latest_join(ctx, asked)? else {
        return Ok(None);
    };
    if offer_stands(ctx, asked)? {
        return offer_of(ctx, pending);
    }
    let Some(invitation) = pending.invitation else {
        return Ok(None);
    };
    // An agreement to a successor has its own expiry. Only the recovery
    // ceremony knows whether it can authorize a new offer (§18.4).
    if ctx.tx.exists(
        crate::succession::ARCHIVE,
        invitation.statement.space.as_bytes(),
    )? {
        return Ok(None);
    }
    match join_offer(ctx, invitation, pending.accepted_in_ceremony)? {
        JoinDecision::Offer(offer) => Ok(Some(*offer)),
        _ => Ok(None),
    }
}

/// A direct conversation `peer` started with this principal that is not open here yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncomingDirect {
    /// Its introduction waits for this principal's controller, who decides about this proposal.
    Held(rtk_types::ProposalId),
    /// This principal accepted, and the space opens when its Welcome arrives.
    Opening(SpaceId),
}

impl Endpoint {
    /// The direct conversation `peer` started and that this principal would double by starting
    /// one of its own (§6.11: the pair reuses its direct space).
    pub async fn incoming_direct(&self, peer: PrincipalId) -> Result<Option<IncomingDirect>> {
        self.run_changed(move |ctx| {
            burn_lapsed_airlock(ctx)?;
            let from_peer = |invitation: &Signed<Invitation>| {
                let statement = &invitation.statement;
                statement.inviter == peer
                    && matches!(statement.group.membership, MembershipLock::Pair(..))
                    && statement.expires > ctx.now
            };
            // A consent whose introduction ended opens nothing any more.
            let joins = ctx.tx.scan::<PendingJoin>(kind::JOIN, &[])?;
            for invitation in joins.into_iter().filter_map(|(_, join)| join.invitation) {
                if from_peer(&invitation)
                    && crate::contact::carries(ctx, &invitation_digest(&invitation)?)?
                {
                    return Ok(Some(IncomingDirect::Opening(invitation.statement.space)));
                }
            }
            let held = ctx.tx.scan::<AirlockEntry>(kind::AIRLOCK, &[])?;
            Ok(held
                .into_iter()
                .find(|(_, entry)| from_peer(&entry.invitation))
                .map(|(_, entry)| IncomingDirect::Held(entry.proposal)))
        })
        .await
    }
}

/// What names one signed invitation, whoever else invites to the same space.
pub(crate) type InvitationDigest = [u8; 32];
pub(crate) fn invitation_digest(invitation: &Signed<Invitation>) -> Result<InvitationDigest> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.sdk.invitation",
        invitation,
    )?)
}

/// Each inviting device holds one place in the airlock for a space, so invitations of two members
/// wait side by side and a newer one of the same device replaces its older one. An invitation to a
/// space that the caller named has a place of its own: one device may attach a bridge there twice, and
/// each attachment waits for its own answer ([`Endpoint::keep_named_questions`]).
fn airlock_key(invitation: &Signed<Invitation>, asked: Asked) -> Result<Vec<u8>> {
    let told = &invitation.statement;
    let mut key = [
        told.space.as_bytes().as_slice(),
        told.inviter_device.as_bytes(),
    ]
    .concat();
    if matches!(asked, Asked::ForNamed) {
        key.extend(invitation_digest(invitation)?);
    }
    Ok(key)
}
fn airlock_entries(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<(Vec<u8>, AirlockEntry)>> {
    ctx.tx.scan(kind::AIRLOCK, space.as_bytes())
}
fn burn(ctx: &Ctx<'_>, key: &[u8], entry: &AirlockEntry) -> Result<()> {
    ctx.tx.delete(kind::PROPOSAL, entry.proposal.as_bytes())?;
    ctx.tx.delete(kind::AIRLOCK, key)
}

/// Invitations of one bridge that wait in the airlock at once. Its others wait outside until one of
/// these is decided or ends.
const MAX_ASKED_THROUGH_A_BRIDGE: usize = 16;

/// Whether many people may stand behind `inviter`: a service, by the credential its organization
/// signed, or whoever is attached as a bridge to a space of this device.
pub(crate) fn may_be_a_bridge(ctx: &Ctx<'_>, inviter: PrincipalId) -> Result<bool> {
    let kind = facts::load(ctx.tx, inviter)?.map(|facts| facts.credential.statement.kind);
    Ok(kind == Some(rtk_proto::PrincipalKind::Service)
        || crate::bridge_approval::is_attached(ctx, inviter)?)
}

/// When an invitation ends that was declined in the airlock, by its digest.
const DECLINED: &str = "invitation-declined";
/// How long a decline is remembered after its invitation ended: whoever has to act on it may have been
/// offline until then.
const DECLINE_KEPT: DurationMs = DurationMs::from_days(30);

/// The controller said no: the entry is burned, and the same invitation is not put to them again.
fn decline(ctx: &Ctx<'_>, key: &[u8], entry: &AirlockEntry) -> Result<()> {
    for (digest, ends) in ctx.tx.scan::<Timestamp>(DECLINED, &[])? {
        if ends.saturating_add(DECLINE_KEPT) <= ctx.now {
            ctx.tx.delete(DECLINED, &digest)?;
        }
    }
    let digest = invitation_digest(&entry.invitation)?;
    let ends = entry.invitation.statement.expires;
    ctx.tx.put(DECLINED, &digest, &ends)?;
    burn(ctx, key, entry)
}

/// Whether this invitation to `space` still waits for this principal's controller.
pub(crate) fn in_airlock(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    asked: &InvitationDigest,
) -> Result<bool> {
    burn_lapsed_airlock(ctx)?;
    for (_, entry) in airlock_entries(ctx, space)? {
        if invitation_digest(&entry.invitation)? == *asked {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Take this invitation out of the airlock: it was withdrawn, or answered elsewhere.
pub(crate) fn burn_invitation(
    ctx: &Ctx<'_>,
    space: SpaceId,
    asked: &InvitationDigest,
) -> Result<()> {
    for (key, entry) in airlock_entries(ctx, space)? {
        if invitation_digest(&entry.invitation)? == *asked {
            burn(ctx, &key, &entry)?;
        }
    }
    Ok(())
}

/// Reuse the pending consent to create the same audience-bound permission after an airlock.
pub(crate) fn journal_permission(
    ctx: &Ctx<'_>,
    invitation: &Signed<Invitation>,
    consent: &Signed<JoinConsent>,
) -> Result<Option<Signed<rtk_broker::identity_admission::JournalPermission>>> {
    let identity = ctx.identity()?;
    invitation
        .statement
        .sequencer
        .map(|sequencer| {
            Signed::sign(
                rtk_broker::identity_admission::JournalPermission {
                    home: crate::secret_gate::directory(ctx)?.map(Box::new),
                    principal: identity.certificate.statement.principal,
                    org: identity.credential.statement.org,
                    device: ctx.inner.device,
                    space: consent.statement.space,
                    sequencer,
                    expires: consent.statement.expiry,
                    consent: Some(consent.clone()),
                },
                ctx.inner.keys().signing(),
            )
            .map_err(SdkError::from)
        })
        .transpose()
}

/// The airlock's entries burn when their window lapses (§12.9: unaccepted introductions burn
/// after the airlock window), with their proposals.
fn burn_lapsed_airlock(ctx: &mut Ctx<'_>) -> Result<()> {
    let mut after = None;
    loop {
        let entries =
            ctx.tx
                .scan_after::<AirlockEntry>(kind::AIRLOCK, &[], after.as_deref(), 64)?;
        if entries.is_empty() {
            break;
        }
        for (key, entry) in entries {
            if entry.until <= ctx.now {
                burn(ctx, &key, &entry)?;
            }
            after = Some(key);
        }
    }
    Ok(())
}

/// Decide again what waits in the airlock, by the consent in force now: what it allows joins, and
/// what it denies burns. What still asks goes on waiting under the proposal it was shown as.
pub(crate) fn reconsider_airlock(ctx: &mut Ctx<'_>) -> Result<()> {
    burn_lapsed_airlock(ctx)?;
    for (key, entry) in ctx.tx.scan::<AirlockEntry>(kind::AIRLOCK, &[])? {
        let (decision, _) = admission_consent(ctx, &entry.invitation.statement)?;
        if decision == rtk_proto::ConsentDecision::Ask {
            continue;
        }
        let space = entry.invitation.statement.space;
        // A decision that fails halfway leaves the invitation as it was: it goes on waiting, and
        // neither it nor what it had begun is lost. The others are decided all the same.
        ctx.tx.raw().execute_batch("SAVEPOINT airlock_item")?;
        let decided =
            burn(ctx, &key, &entry).and_then(|()| consider(ctx, entry.invitation).map(drop));
        if decided.is_err() {
            ctx.tx.raw().execute_batch("ROLLBACK TO airlock_item")?;
        }
        ctx.tx.raw().execute_batch("RELEASE airlock_item")?;
        if let Err(error) = decided {
            if !crate::receive::item_error(&error) {
                return Err(error);
            }
            note!(
                Debug,
                Step::Consent,
                "a held invitation could not be decided again",
                space,
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
    }
    Ok(())
}

impl Endpoint {
    /// Decide again what waits in the airlock after the consent in force changed.
    ///
    /// The consent it follows from stands already: an invitation this endpoint can no longer read
    /// goes on waiting, and never keeps a person from blocking somebody.
    pub async fn reconsider_airlock(&self) {
        if let Err(error) = self.run_changed(reconsider_airlock).await {
            note!(
                Warn,
                Step::Consent,
                "what waits in the airlock could not be decided again",
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
    }
}

fn accept_from_airlock(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    confirmation: Signed<rtk_proto::CeremonyConfirmation>,
) -> Result<JoinDecision> {
    burn_lapsed_airlock(ctx)?;
    let (key, entry) = airlock_entries(ctx, space)?
        .into_iter()
        .find(|(_, entry)| entry.proposal == confirmation.statement.proposal)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let proposal = crate::ceremony::pending(ctx.tx, entry.proposal)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    // The inviter's policy says what the space asks of its members. It takes nothing from an
    // invitee that has a separated device to decide on (§20.1).
    let policy = &entry.invitation.statement.policy;
    let asked = separation_for(policy, policy.policy.min_label);
    let separation = crate::ceremony::own_separation(ctx, asked)?;
    crate::ceremony::complete_own(ctx, &proposal, &confirmation, separation)?;
    verify_invitation(ctx, &entry.invitation)?;
    burn(ctx, &key, &entry)?;
    // A deny since the entry was held still declines.
    let (decision, _) = admission_consent(ctx, &entry.invitation.statement)?;
    if decision == rtk_proto::ConsentDecision::Deny {
        return Ok(JoinDecision::Declined);
    }
    join_offer(ctx, entry.invitation, true)
}

/// Apply a controller-key-authorized answer to this endpoint's existing airlock proposal.
pub(crate) fn answer_airlock(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    proposal: rtk_types::ProposalId,
    answer: rtk_proto::AskAnswer,
) -> Result<()> {
    burn_lapsed_airlock(ctx)?;
    let (key, entry) = airlock_entries(ctx, space)?
        .into_iter()
        .find(|(_, entry)| entry.proposal == proposal)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if answer == rtk_proto::AskAnswer::Allow {
        let (decision, _) = admission_consent(ctx, &entry.invitation.statement)?;
        if decision == rtk_proto::ConsentDecision::Deny {
            return Err(Outcome::DeclinedByRecipientPolicy.into());
        }
        join_offer(ctx, entry.invitation.clone(), true)?;
    }
    burn(ctx, &key, &entry)
}

/// The admission lock in rtk-identity's terms.
pub(crate) fn admission_lock(group: &GroupPolicy) -> AdmissionLock {
    match &group.membership {
        MembershipLock::Unlocked => AdmissionLock::None,
        MembershipLock::Pair(first, second) => AdmissionLock::Pair {
            first: *first,
            second: *second,
        },
        MembershipLock::Solo(owner) => AdmissionLock::Solo(*owner),
        MembershipLock::BridgedPair {
            bridge,
            linked_principal: None,
            counterpart,
            ..
        } => AdmissionLock::UnlinkedBridgedPair {
            bridge: *bridge,
            counterpart: *counterpart,
        },
        MembershipLock::BridgedPair {
            bridge,
            linked_principal,
            counterpart,
            ..
        } => AdmissionLock::BridgedPair {
            parties: [Some(*bridge), *linked_principal, Some(*counterpart)]
                .into_iter()
                .flatten()
                .collect(),
        },
    }
}

/// Build and run checks (a)–(f) for one Add (§4.3, spec 02 §4.2), and those of the join link it
/// came by, which is judged at `at`, the time the Add was sequenced.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_admission(
    ctx: &Ctx<'_>,
    (now, at): (Timestamp, Timestamp),
    (record, current): (&SpaceRecord, ConfidentialityLabel),
    policy: &EndpointAdmissionPolicy,
    candidate: &DeviceCertificate,
    key_package_ref: KeyPackageRef,
    data: &AdmissionData,
    committer: &DeviceCertificate,
) -> Result<Option<rtk_links::ticket::TicketGrant>> {
    let (tx, trust) = (ctx.tx, &ctx.inner.trust);
    // Whoever the evidence named stays out of the space its members went on in (§7.7).
    if record
        .policy
        .recovery
        .as_ref()
        .is_some_and(|r| r.excluded.contains(&candidate.principal))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let candidate_facts = facts::load(tx, candidate.principal)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    if data.bridge.is_some()
        && (!matches!(record.policy.kind, SpaceKind::Group)
            || !record
                .policy
                .holds_at(committer.principal, crate::bridge_approval::OP, at)
            || candidate_facts.credential.statement.kind == rtk_proto::PrincipalKind::Human)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if !record
        .policy
        .takes(candidate_facts.credential.statement.kind)
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let entry = candidate_facts
        .entry(candidate.device)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    // What was sequenced is judged as things stood then, by every member and however late one reads
    // it: the commit counted for the others, and only the root of an org is asked how it stands now.
    let candidate_set = candidate_facts
        .clone()
        .device_set_naming(tx, at, trust, candidate, None)?;
    let certificate = candidate_set
        .device(candidate.device)
        .map(rtk_identity::Device::current_certificate)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let org = candidate_facts.credential.statement.org;
    check_client_floor(&record.policy, candidate)?;
    let label = required_label(&record.policy, current);
    let (log, witness_k) = crate::partner::admission_log(tx, trust, record, org, current)?;
    let (kt, entry_at_admission) = candidate_facts.kt_evidence_at(
        data.candidate.as_ref().map(IdentityCard::lookups),
        &certificate,
        &log,
        (now, at),
        record.policy.kt_max_staleness,
    )?;
    crate::identity_bindings::require_certification(
        &record.policy.policy,
        data.certification.as_deref(),
        entry_at_admission,
        at,
    )?;
    let committer_facts = facts::load(tx, committer.principal)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    let committer_entry = committer_facts
        .entry(committer.device)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    // A claim is tied to the exact Add and its signed header, never to the broker's view of
    // the committer's rights. A missing claim is an input the commit must wait for.
    let authorization = facts::committer_admission(
        tx,
        record.space,
        candidate.principal,
        committer.device,
        key_package_ref,
        Generation(policy.generation),
    )?
    .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    let mut policy = policy.clone();
    if authorization.statement.right == AdmissionRight::Invite
        && crate::succession::agreed_add(
            tx,
            record.space,
            committer.device,
            candidate.principal,
            Some(candidate),
        )?
    {
        policy.invite_holders.insert(committer.principal);
    }
    let holders = match authorization.statement.right {
        AdmissionRight::Invite => &policy.invite_holders,
        AdmissionRight::Admit | AdmissionRight::AutoAdmit => &policy.admit_holders,
    };
    // §4.6 requires an explicit decision by an invite holder even where an
    // ordinary request needs only admit, or a guest link needs no comparison.
    if candidate_facts.credential.statement.reissued
        && (!policy.invite_holders.contains(&committer.principal)
            || (data.redemption.is_some() && data.approval.is_none()))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if !holders.contains(&committer.principal) {
        return Err(Outcome::PolicyDenied.into());
    }
    // A committer whose principal is inside a recovery window, or whose recovered device was
    // vetoed, holds no `invite` or `admit` until the window closes (§4.6).
    if crate::identity_journal::withheld_from(tx, trust, at, committer.principal, committer.device)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // Nor does such a device get into the note-to-self of its principal (§6.11).
    if matches!(record.group.membership, MembershipLock::Solo(_))
        && crate::identity_journal::withheld_from(
            tx,
            trust,
            at,
            candidate.principal,
            candidate.device,
        )?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    // An org whose root is compromised has its admissions treated as stale until it is
    // re-pinned out of band (§18.6); so does a credential its live root no longer certifies.
    for facts in [&candidate_facts, &committer_facts] {
        facts::standing_at(tx, trust, facts, now, at)?;
    }
    let join_consent = rtk_identity::VerifiedJoinConsent::verify(
        &data.consent,
        candidate,
        record.space,
        key_package_ref,
        committer.principal,
        at,
    )
    .ok();
    // Whose confirmation the Add carries may have been linked just before it, by a clock ahead.
    let confirmed_by = data
        .approval
        .as_ref()
        .map(|approval| approval.confirmation.statement.device);
    let request = AdmissionRequest {
        certificate: entry.certificate.clone(),
        certificate_signer: entry.signer,
        device_set: candidate_set,
        kt,
        kt_max_staleness: record.policy.kt_max_staleness,
        witness_k,
        policy_generation: authorization.statement.policy_generation,
        committer: authorization,
        committer_certificate: committer_entry.certificate.clone(),
        committer_device_set: committer_facts.clone().device_set_naming(
            tx,
            at,
            trust,
            committer,
            confirmed_by,
        )?,
        committer_device_key: committer.device_key,
        // §7.6 permits a founding log without witnesses only while the
        // space does not earn host confidentiality, even for a Team.
        label: current,
        lock: admission_lock(&record.group),
        space: record.space,
        key_package_ref,
        inviter_principal: committer.principal,
        join_consent,
        sequenced_at: at,
    };
    let declaration = tx.get(
        "admission-egress",
        &crate::chain::member_key(tx, record.space, candidate.principal, candidate.device)?,
    )?;
    crate::egress::check_join_declaration(
        declaration.as_ref(),
        candidate,
        record.space,
        &record.policy,
        label,
        at,
    )?;
    if let Some(intent) = tx.get::<Signed<crate::JoinIntent>>(
        "approved-join-intent",
        &rtk_codec::to_vec(&(record.space, key_package_ref))?,
    )? {
        crate::join::verify_intent(tx, at, trust, &intent, record.space, candidate.principal)?;
        if intent.statement.device != candidate.device
            // Nobody enters an invite-only space by asking (§13.2).
            || record.policy.policy.join_mode == rtk_proto::JoinMode::InviteOnly
            || (record.policy.template == SpaceTemplate::Community
                && request.committer.statement.right == AdmissionRight::Invite)
            // The admission agent answers requests by the rule, and in no other way.
            || (crate::auto_admit::is_agent(&record.policy, committer.principal)
                && request.committer.statement.right != AdmissionRight::AutoAdmit)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        // Into a host-confidential space a person lets a requester in only after comparing codes
        // with it (§13.9 step 4).
        let demanded = label == ConfidentialityLabel::HostConfidential
            && request.committer.statement.right != AdmissionRight::AutoAdmit;
        #[cfg(feature = "test-support")]
        let demanded = demanded && !tx.exists(UNCOMPARED, record.space.as_bytes())?;
        if demanded {
            let context = crate::join::comparison_context(
                &intent.statement,
                &candidate.device_key,
                key_package_ref,
            );
            data.approval
                .as_ref()
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
                .verify_sequenced(ctx, &request.committer_device_set, &context, at)?;
        }
        // The rule answers requests only, so it is applied where there is one.
        if crate::auto_admit::permits(
            &record.policy,
            committer.principal,
            &candidate_facts.credential.statement,
        ) {
            policy
                .auto_admit
                .insert((committer.device, candidate.principal, key_package_ref.0));
        }
        policy
            .approved_joins
            .insert((candidate.principal, key_package_ref.0));
    }
    // What the newcomer consented to decides its way in: a consent that answers a link's
    // redemption admits a guest of that link and nobody else, and no other consent does.
    if data.consent.statement.redemption.is_some() != data.redemption.is_some() {
        return Err(Outcome::NotAdmitted.into());
    }
    if let Some(redemption) = &data.redemption {
        return crate::join_link::check(
            ctx,
            &request.committer_device_set,
            &record.policy,
            redemption,
            data.approval.as_ref(),
            &request,
            &policy,
            at,
        )
        .map(Some);
    }
    rtk_identity::validate_add_commit(&request, &policy, at)?;
    Ok(None)
}

/// Project locally authenticated rights and MLS membership into check (c). Only a verified
/// signed join intent in check_admission adds an approval for a particular KeyPackage.
fn admission_policy(
    record: &SpaceRecord,
    roster: &[DeviceCertificate],
    at: Timestamp,
) -> EndpointAdmissionPolicy {
    let holders = |right| {
        roster
            .iter()
            .map(|m| m.principal)
            .filter(|principal| record.policy.holds_at(*principal, right, at))
            .collect()
    };
    EndpointAdmissionPolicy {
        space: record.space,
        generation: record.policy.generation.0,
        members: roster.iter().map(|m| (m.device, m.principal)).collect(),
        // This projection is used only to check this Add. Check (e) still
        // requires the candidate's principal and custody to satisfy the lock.
        invite_holders: if record.policy.kind == SpaceKind::Group {
            holders("invite")
        } else {
            roster.iter().map(|member| member.principal).collect()
        },
        admit_holders: holders("admit"),
        approved_joins: BTreeSet::new(),
        auto_admit: BTreeSet::new(),
    }
}

/// The admission agent uses `admit` (§13.2).
fn right_name(right: AdmissionRight) -> &'static str {
    match right {
        AdmissionRight::Admit | AdmissionRight::AutoAdmit => "admit",
        AdmissionRight::Invite => "invite",
    }
}

/// An offer this device answers with an Add, as far as that goes without touching the group: it
/// answers this device's own live invitation, by a right this device still holds, and everything
/// [`check_admission`] reads about the newcomer is on record.
struct Staged {
    current: ConfidentialityLabel,
    record: SpaceRecord,
    committer: DeviceCertificate,
    admission: AdmissionData,
    /// Who its Welcome introduces.
    introduced: crate::identity_card::Introductions,
    /// When the first runs out of what it rests on: this device's yes, the newcomer's consent, the
    /// comparison of codes, and the link with its approval.
    until: Timestamp,
}
/// A prepared admission holds one place until it is abandoned or its Add settles.
pub(crate) fn release_admission(tx: &Tx<'_>, consent: &Signed<JoinConsent>) -> Result<()> {
    tx.delete(
        "identity-join-permission",
        &crate::native_broker::permission_key(consent)?,
    )
}

fn stage(ctx: &mut Ctx<'_>, offer: &JoinOffer, readmission: bool) -> Result<Staged> {
    let space = offer.invitation.statement.space;
    let requested = offer.invitation.statement.join_intent.as_ref();
    let candidate = &offer.certificate.statement;
    let agreed = !readmission
        && requested.is_none()
        && offer.invitation.statement.link.is_none()
        && crate::succession::agreed_add(
            ctx.tx,
            space,
            ctx.inner.device,
            candidate.principal,
            Some(candidate),
        )?;
    if readmission {
        crate::missed::require_no_hole(ctx.tx, offer.invitation.statement.space)?;
    }
    // Admitting a device is never done on stale authority (§5.1).
    if agreed {
        crate::succession::require_agreed_add(ctx, space)?;
        crate::succession::late::require_admissible(ctx, space, candidate)?;
    } else {
        facts::require_fresh_in(ctx, space)?;
    }
    // Nor while this principal's recovery window withholds `invite` and `admit` (§4.6).
    crate::identity_journal::require_high_risk(ctx)?;
    let identity = ctx.identity()?;
    let me = identity.certificate.statement.clone();
    // The peer answered a proposed direct space: it goes live now (§6.11).
    if find(ctx.tx, space)?.is_none()
        && offer.invitation.statement.inviter_device == ctx.inner.device
        && let Some(planned) = ctx
            .tx
            .get::<ProposedSpace>(kind::DIRECT_PROPOSAL, space.as_bytes())?
    {
        offer.invitation.verify(&ctx.inner.keys().verifying_key())?;
        ctx.tx.delete(kind::DIRECT_PROPOSAL, space.as_bytes())?;
        materialize(ctx, planned)?;
    }
    if offer.invitation.statement.sequencer.is_some() && offer.permission.is_none() {
        return Err(Outcome::CapabilityAbsent.into());
    }
    if let Some(permission) = &offer.permission {
        permission.verify(&offer.certificate.statement.device_key)?;
        if permission.statement.consent.as_ref() != Some(&offer.consent)
            || Some(permission.statement.sequencer) != offer.invitation.statement.sequencer
            || permission.statement.principal != offer.certificate.statement.principal
            || permission.statement.device != offer.certificate.statement.device
        {
            return Err(Outcome::NotAdmitted.into());
        }
        // A replacement takes nobody whose home has not just confirmed the device (§4.3). Say so
        // before the Add goes out: its refusal could not tell what to do.
        if !offer.invitation.statement.appointments.is_empty()
            && permission
                .statement
                .home
                .as_ref()
                .is_none_or(|home| home.statement.listed(ctx.now).is_none())
        {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Admission,
                "the new device brought no current confirmation of its home server",
                space = space,
                principal = permission.statement.principal
            );
            return Err(SdkError::RecoveryStep {
                outcome: Outcome::PolicyInputStale,
                reason: "The new device brought no current confirmation from its home server. Ask its person to connect there and to answer the invitation again. If that home server is gone, nobody can be added to this conversation. Start a new one on a server that works and invite everybody there.",
            });
        }
        // This runs twice for a guest of a link, before the use of its ticket and for the Add.
        let own = crate::native_broker::permission_key(&offer.consent)?;
        let pending = ctx
            .tx
            .scan_after::<Signed<rtk_broker::identity_admission::JournalPermission>>(
                "identity-join-permission",
                &[],
                None,
                128,
            )?;
        let mut live = 0;
        for (key, held) in pending {
            if held.statement.expires <= ctx.now {
                ctx.tx.delete("identity-join-permission", &key)?;
            } else if key != own {
                live += 1;
            }
        }
        if live >= 128 {
            return Err(Outcome::Overloaded.into());
        }
        ctx.tx.put("identity-join-permission", &own, permission)?;
    }
    let record = load(ctx.tx, space)?;
    require_sendable(&record)?;
    // Check before taking permission. Retrying the same offer after the
    // witnesses return must not need another consent (§7.6).
    if record.policy.policy.min_label == ConfidentialityLabel::HostConfidential
        && !record.group.witness_keys.is_empty()
        && crate::transparency::isolated(ctx, &record)?
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    if record.pending_commit.is_some() {
        return Err(SdkError::Outcome(Outcome::CasConflict));
    }
    if offer.invitation.statement.inviter != me.principal
        || offer.invitation.statement.inviter_device != ctx.inner.device
    {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    offer.invitation.verify(&ctx.inner.keys().verifying_key())?;
    let mut until = offer.consent.statement.expiry;
    if !readmission {
        until = until.min(permission::take(ctx, &record, offer)?);
    }
    crate::partner::require_mutual_trust(ctx, space, candidate.principal)?;
    let admission_right = if agreed {
        AdmissionRight::Invite
    } else {
        record
            .policy
            .invitation_right(me.principal, requested.is_some(), ctx.now)?
    };
    let right = right_name(admission_right);
    // What the members agreed when they reopened the group stands for the right of whoever commits.
    if !agreed {
        if record.policy.kind == SpaceKind::Group {
            outbox::require_lasting(ctx, &record, right)?;
        } else {
            crate::missed::require_rights_known(ctx, space)?;
        }
    }
    let mut compared = None;
    if let Some(intent) = requested {
        crate::join::verify_intent(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            intent,
            space,
            offer.certificate.statement.principal,
        )?;
        if crate::auto_admit::needs_comparison(ctx, &record)? {
            let request = intent.statement.request;
            compared = Some(crate::join::comparison_proof(ctx, space, request)?);
        }
    }
    // The floor for that right (§25 F1): this device holds itself to it, and presents the posture the
    // members judge it by.
    let mut admitter = None;
    if record.policy.kind == SpaceKind::Group {
        own_floor(ctx, &record.policy, &rights(&[right]))?;
        let conferred = BTreeMap::from([(me.principal, rights(&[right]))]);
        let own = std::slice::from_ref(&me);
        admitter = crate::authority::postures(ctx, &record, own, &conferred)?.pop();
    }
    let current = crate::label_state::live_label(ctx, &record)?;
    let label = required_label(&record.policy, current);
    // The admission data reaches every current member before the commit that needs it.
    crate::egress::check_join_declaration(
        offer.egress.as_ref(),
        &offer.certificate.statement,
        space,
        &record.policy,
        label,
        ctx.now,
    )?;
    crate::egress::check_local_admission(ctx, offer.egress.as_ref(), space, &record.policy, label)?;
    if let Some(d) = &offer.egress {
        ctx.tx.put(
            "admission-egress",
            &crate::chain::member_key(
                ctx.tx,
                space,
                offer.certificate.statement.principal,
                offer.certificate.statement.device,
            )?,
            d,
        )?;
    }
    let link = offer
        .invitation
        .statement
        .link
        .map(|link| crate::link_join::redeemed(ctx, link, offer.certificate.statement.device))
        .transpose()?;
    let (redemption, approval) = match link {
        Some(link) => {
            until = until.min(link.until);
            (Some(link.redemption), link.approval)
        }
        None => {
            // The Add has to be sequenced while the comparison stands.
            if let Some(proof) = &compared {
                until = until.min(proof.proposal.expiry);
            }
            (None, compared)
        }
    };
    // Everybody has to be able to authenticate everybody once the Add is sequenced, so whatever
    // that takes is in hand before it. A readmitted device met the members before, and so did the
    // survivors of a space (§7.7).
    let introduced = crate::identity_card::introductions(ctx, space, candidate.principal);
    let card = IdentityCard::candidate(ctx, candidate);
    let (introduced, card) = if readmission || record.policy.recovery.is_some() {
        let introduced = crate::receive::verdict(introduced)?;
        let card = crate::receive::verdict(card)?;
        (introduced.unwrap_or_default(), card.ok())
    } else {
        (introduced?, Some(card?))
    };
    #[cfg(feature = "test-support")]
    let card = card.filter(|_| !matches!(ctx.tx.exists(CARDLESS, space.as_bytes()), Ok(true)));
    let admission = AdmissionData {
        certification: offer.certification.clone(),
        bridge: None,
        redemption,
        approval,
        candidate: card,
        egress: offer.egress.clone(),
        consent: offer.consent.clone(),
        certificate: offer.certificate.clone(),
        join_intent: offer.invitation.statement.join_intent.clone(),
        admitter,
        committer: Signed::sign(
            rtk_identity::CommitterAdmission {
                space,
                candidate_principal: offer.certificate.statement.principal,
                committer_principal: me.principal,
                committer: me.device,
                right: admission_right,
                key_package_ref: offer.consent.statement.key_package_ref,
                policy_generation: record.policy.generation.0,
            },
            ctx.inner.keys().signing(),
        )?,
    };
    facts::record_committer_admission(ctx, ctx.now, admission.committer.clone())?;
    if let Some(intent) = &admission.join_intent {
        ctx.tx.put(
            "approved-join-intent",
            &rtk_codec::to_vec(&(space, admission.consent.statement.key_package_ref))?,
            intent,
        )?;
    }
    Ok(Staged {
        current,
        record,
        committer: me,
        admission,
        introduced,
        until,
    })
}

/// The creator's grant for a device that redeemed its join link and answered with `offer`: every
/// check its Add will have to pass, made before the ticket is used up (§13.8).
pub(crate) fn link_grant(
    ctx: &mut Ctx<'_>,
    offer: &JoinOffer,
) -> Result<rtk_links::ticket::TicketGrant> {
    let staged = stage(ctx, offer, false)?;
    let members = roster(ctx, staged.record.space)?;
    // The guest may know nobody here: its Welcome has to introduce everybody, and the state must
    // still have room for it.
    let mls = (members.len() + 1).saturating_mul(crate::identity_card::TREE);
    crate::identity_card::require_carried(
        ctx,
        staged.record.space,
        offer,
        &staged.admission,
        mls,
        &staged.introduced,
    )?;
    crate::state_control::require_room(ctx, staged.record.space)?;
    let policy = admission_policy(&staged.record, &members, ctx.now);
    check_admission(
        ctx,
        (ctx.now, ctx.now),
        (
            &crate::operational::admitting(ctx.tx, &staged.record)?,
            staged.current,
        ),
        &policy,
        &offer.certificate.statement,
        offer.consent.statement.key_package_ref,
        &staged.admission,
        &staged.committer,
    )?
    .ok_or_else(|| Outcome::NotAdmitted.into())
}

#[cfg(feature = "test-support")]
pub(crate) const LEGACY_LABELS: &str = "legacy-invitation-labels";
#[cfg(feature = "test-support")]
const CARDLESS: &str = "admits-without-card";
#[cfg(feature = "test-support")]
pub(crate) const UNCOMPARED: &str = "admits-without-comparison";
#[cfg(feature = "test-support")]
impl crate::Endpoint {
    /// Emulate an older inviter that signed the snapshot in the invitation
    /// and omitted it from the sealed Welcome.
    pub async fn use_legacy_invitation_labels(
        &self,
        space: SpaceId,
        labels: crate::LabelStateSnapshot,
    ) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(LEGACY_LABELS, space.as_bytes(), &labels))
            .await
    }

    /// Test support: from now on admit to `space` without saying who the newcomer is, as happens
    /// where this device cannot prove it.
    pub async fn admit_without_card(&self, space: SpaceId) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(CARDLESS, space.as_bytes(), &()))
            .await
    }
    /// Test support: play a client that lets requesters into `space` without comparing codes with
    /// them, whatever the space demands.
    pub async fn admit_without_comparison(&self, space: SpaceId) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(UNCOMPARED, space.as_bytes(), &()))
            .await
    }
}

pub(crate) fn admit(ctx: &mut Ctx<'_>, offer: JoinOffer) -> Result<PendingAdmission> {
    crate::reinitialize::check_handover(ctx, &offer.invitation.statement)?;
    admit_device(ctx, offer, false, None)
}

/// Queue the commit that adds the offered device, or with `readmission` the one that replaces its
/// old leaf.
pub(crate) fn admit_device(
    ctx: &mut Ctx<'_>,
    offer: JoinOffer,
    readmission: bool,
    bridge: Option<rtk_types::RegistrationId>,
) -> Result<PendingAdmission> {
    let Staged {
        current,
        mut record,
        committer: me,
        mut admission,
        introduced,
        until,
    } = stage(ctx, &offer, readmission)?;
    if let Some(redemption) = &admission.redemption {
        crate::derivation::projection_guest(
            ctx,
            redemption.statement.link,
            Some(&admission.certificate.statement),
        )?;
    }
    admission.bridge = bridge;
    let replaces = readmission.then_some(offer.certificate.statement.device);
    let space = record.space;
    let admission_data = outbox::queue(
        ctx,
        Compose::new(
            space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: ADMISSION_CONTROL.into(),
                body: rtk_codec::to_vec(&admission)?,
            }),
        ),
    )?;
    outbox::prepare_membership(ctx, space, Some(admission_data))?;
    record = load(ctx.tx, space)?;
    let header = outbox::commit_header(ctx, &mut record)?;
    let keys = ctx.inner.keys();
    let signer = keys.mls();
    let now = ctx.now;
    let data_for_check = admission.clone();
    let record_for_check = crate::operational::admitting(ctx.tx, &record)?;
    let me_for_check = me.clone();
    let messages = crate::endpoint::with_space_mls_judged(ctx, space, |ctx, p, v| {
        let kp = KeyPackage::decode(&offer.key_package, p, v)?;
        let consent = rtk_mls::VerifiedJoinConsent::verify(
            offer.consent.clone(),
            &kp,
            space,
            me.principal,
            v,
        )?;
        let reference = kp.reference();
        let group = Group::from_space(space);
        let policy = admission_policy(&record_for_check, &group.info(p, v)?.members, now);
        record_for_check.policy.check_newcomers(
            policy
                .members
                .iter()
                .filter(|(device, _)| Some(**device) != replaces)
                .map(|(_, principal)| *principal),
            std::iter::once(offer.certificate.statement.principal),
        )?;
        // MLS has room for the outcome only. Preserve the endpoint's
        // explanation for the person deciding how to retry an admission.
        let mut refusal = None;
        let check = |candidate: &DeviceCertificate| {
            check_admission(
                ctx,
                (now, now),
                (&record_for_check, current),
                &policy,
                candidate,
                reference,
                &data_for_check,
                &me_for_check,
            )
            .map(|_| ())
            .map_err(|error| {
                let outcome = rtk_types::HasOutcome::outcome(&error);
                refusal = Some(error);
                rtk_mls::Error::Refused(outcome)
            })
        };
        match replaces {
            Some(_) => group.replace_member(p, signer, &header, &consent, v, check),
            None => group.add_member(p, signer, &header, &consent, v, check),
        }
        .map_err(|error| refusal.unwrap_or_else(|| error.into()))
    })?;
    let mls = messages.welcome.len();
    let commit = outbox::queue_commit(
        ctx,
        space,
        header,
        messages.commit,
        CommitPurpose::Add {
            consent: Box::new(offer.consent.clone()),
            welcome: messages.welcome,
            invitation: Box::new(offer.invitation.clone()),
            candidate: offer.certificate.statement.principal,
            replaces,
        },
    )?;
    crate::identity_card::hold(ctx, space, commit, &offer, &admission, mls, &introduced)?;
    let right = (record.policy.kind == SpaceKind::Group)
        .then(|| right_name(admission.committer.statement.right));
    outbox::commit_rests_on(ctx, &record, commit, right, Some(until))?;
    record.pending_commit = Some(commit);
    store(ctx.tx, &record)?;
    Ok(PendingAdmission {
        space,
        admission_data,
        commit,
    })
}

/// The right that a removal of the device `target` by `remover` rests on, or `None` where it takes
/// none. Refused where `remover` may not remove it.
pub(crate) fn removal_right(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    remover: PrincipalId,
    (principal, device): (PrincipalId, DeviceId),
) -> Result<Option<&'static str>> {
    if principal == remover
        || crate::join_link::may_remove(&record.policy, remover, principal)
        || crate::space_management::self_remove_requested(ctx.tx, record.space, principal, device)?
    {
        Ok(None)
    } else if record.policy.holds_at(remover, "space:admin", ctx.now) {
        Ok(Some("space:admin"))
    } else {
        Err(SdkError::Outcome(Outcome::PolicyDenied))
    }
}

pub(crate) fn unique_owner(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    device: DeviceId,
) -> Result<Option<PrincipalId>> {
    let mut owners = roster(ctx, space)?
        .into_iter()
        .filter(|m| m.device == device);
    let first = owners.next().map(|m| m.principal);
    if owners.next().is_some() {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Admission,
            "more than one member holds this device number",
            space,
            device
        );
        return Err(SdkError::RecoveryStep {
            outcome: Outcome::PolicyDenied,
            reason: "More than one person has this device number. Name the principal and device together.",
        });
    }
    Ok(first)
}

pub(crate) fn remove_device(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    target_principal: PrincipalId,
    device: DeviceId,
) -> Result<OutboxId> {
    let identity = ctx.identity()?;
    let me = identity.certificate.statement.principal;
    let mut record = load(ctx.tx, space)?;
    require_sendable(&record)?;
    if record.pending_commit.is_some() {
        return Err(SdkError::Outcome(Outcome::CasConflict));
    }
    outbox::prepare_membership(ctx, space, None)?;
    record = load(ctx.tx, space)?;
    if !roster(ctx, space)?
        .iter()
        .any(|m| (m.principal, m.device) == (target_principal, device))
    {
        return Err(Outcome::NotFound.into());
    }
    let slot = crate::chain::slot(ctx.tx, space, target_principal, device)?;
    let right = match removal_right(ctx, &record, me, (target_principal, device)) {
        Err(SdkError::Outcome(Outcome::PolicyDenied)) => {
            crate::departure::announce(ctx, &record, target_principal, device)?;
            record = load(ctx.tx, space)?;
            None
        }
        result => result?,
    };
    if let Some(right) = right {
        outbox::require_lasting(ctx, &record, right)?;
    }
    let header = outbox::commit_header(ctx, &mut record)?;
    let keys = ctx.inner.keys();
    let signer = keys.mls();
    let commit = crate::endpoint::with_space_mls(ctx, space, |p, v| {
        Ok(Group::from_space(space).remove_leaf(
            p,
            signer,
            &header,
            (Some(target_principal), device),
            v,
        )?)
    })?;
    let id = outbox::queue_commit(
        ctx,
        space,
        header,
        commit,
        CommitPurpose::Remove { device: slot },
    )?;
    if right.is_some() {
        outbox::commit_rests_on(ctx, &record, id, right, None)?;
    }
    record.pending_commit = Some(id);
    store(ctx.tx, &record)?;
    Ok(id)
}

/// Whether this device's controller forbids the join by `welcome` in so many words, although it was
/// consented to (§4.3): a live `deny` covers it, whatever else this device may come to know. It may
/// not have read yet that it shares a space with the inviter or what roles they hold, so neither
/// decides here. An allowance that ended may be renewed, and an `ask` answered. Rules end on a date
/// and this device's clock may be wrong, so the rule has to be live at the time as well at which the
/// sequencer took the Add: that stays true.
pub(crate) fn rules_out(ctx: &Ctx<'_>, welcome: &Welcome) -> Result<bool> {
    let Some(manifest) = crate::ops::consent_config(ctx.tx)?.0 else {
        return Ok(false);
    };
    let invitation = &welcome.invitation.statement;
    let added_at = welcome.commit.statement.delivered_at;
    let (action, mut world) = admission_world(
        ctx,
        invitation.space,
        invitation.inviter,
        &invitation.policy,
        &invitation.group,
        added_at,
    )?;
    world.sender_roles.clear();
    let live = |at| -> Result<bool> {
        Ok(rtk_policy::withdraws(at, &manifest, action, &world)
            || linked_refusal(ctx, &invitation.policy, &manifest, &world, at)?)
    };
    Ok(live(added_at)? && live(ctx.now)?)
}

pub(crate) fn accept_welcome(ctx: &mut Ctx<'_>, welcome: Welcome) -> Result<SpaceId> {
    accept_welcome_by(ctx, welcome, Asked::Anyhow)
}

/// [`accept_welcome`] to a space that the operator of this service names as one it serves.
pub(crate) fn accept_named_welcome(ctx: &mut Ctx<'_>, welcome: Welcome) -> Result<SpaceId> {
    accept_welcome_by(ctx, welcome, Asked::ForNamed)
}

fn accept_welcome_by(ctx: &mut Ctx<'_>, mut welcome: Welcome, asked: Asked) -> Result<SpaceId> {
    crate::reinitialize::check_handover(ctx, &welcome.invitation.statement)?;
    let introduced = crate::identity_card::introduced(ctx, &welcome)?;
    for card in std::mem::take(&mut welcome.introductions) {
        card.take_member(ctx)?;
    }
    let identity = ctx.identity()?;
    let invitation = welcome.invitation.clone();
    // Only invitation expiry may be ignored here; signature/admission/policy failures never
    // become an expiry exception. The pending join-consent still bounds this Welcome.
    // What the invitation rests on had to stand when the Add was sequenced, like the consent below.
    // The broker's signature on that time is checked before anything is kept.
    let added_at = welcome.commit.statement.delivered_at;
    let right = verify_invitation_signature(ctx, &invitation, added_at)?;
    let statement = invitation.statement.clone();
    let sequencer = crate::pair_service::invited(ctx, &statement)?;
    let known = find(ctx.tx, statement.space)?;
    // Who sequences a space this device has been in stays the same, unless its members appointed
    // another server while the device was away. The org that it belongs to never changes.
    if known.is_some() {
        let held = crate::sequencer::partner(ctx.tx, statement.space)?;
        let stays = held == sequencer
            || held.zip(sequencer).is_some_and(|(held, now)| {
                held.org == now.org && !statement.appointments.is_empty()
            });
        if !stays {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    // One that stopped only because it missed a control comes back this way, with what it held.
    let behind = known.filter(|record| record.state == SpaceState::Contradicted);
    if let Some(record) = &behind
        && !crate::contradiction::only_behind(ctx.tx, record)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    check_client_floor(&statement.policy, &identity.certificate.statement)?;
    if statement.invitee != identity.certificate.statement.principal {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    // The position the invitee's history starts after: the Add commit's broker-signed
    // annotation over the inviting device's signed membership header (§4.3, §6.3).
    crate::pair_service::bind(ctx, statement.space, &statement.policy.kind)?;
    crate::succession::join_installed(ctx, &statement)?;
    crate::sequencer::joined(ctx, statement.space, sequencer)?;
    let commit = crate::sequencer::verify_item(ctx, &welcome.commit)?.clone();
    crate::receive::dated(ctx.tx, &welcome.commit)?;
    let inviter_key = facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        statement.inviter,
        statement.inviter_device,
    )?;
    let commit_header = welcome.commit_header.verify(&inviter_key)?;
    if commit.space != statement.space
        || commit.header_digest != welcome.commit_header.digest()?
        || commit_header.space != statement.space
        || commit_header.sender_device != statement.inviter_device
        || commit_header.op_class != rtk_types::OpClass::Membership
    {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    let commit_seq = commit.seq;
    let previous = find(ctx.tx, statement.space)?;
    let mut joins_again = false;
    if let Some(record) = &previous {
        // A device that left or was removed may be invited again (§4.3); a direct space ended for
        // both when one of them left it (§6.11).
        joins_again = record.state == SpaceState::Removed
            && !matches!(record.group.membership, MembershipLock::Pair(..));
        // The Add has to come after what this device applied. One from before its removal admits it
        // to nothing, and a position it passed already would be signed for twice, as an epoch would.
        if !(returns(ctx.tx, record)? || joins_again) || commit_seq <= record.cursor {
            return Err(SdkError::Outcome(Outcome::CasConflict));
        }
        crate::missed::comes_back(ctx, record, commit_seq)?;
        // Nor does what was written under rights that may be gone go out under the new ones.
        if joins_again || behind.is_some() {
            crate::removal::forget(ctx.tx, statement.space)?;
            outbox::abandon(ctx, statement.space)?;
            crate::links::abandon_deposits(ctx, statement.space)?;
        }
        // Whoever left meanwhile did so without this device seeing it.
        permission::ended_for(ctx, statement.space)?;
    }
    // Epochs only grow. A Welcome into one this device was in or past already is of another history
    // of the space, which a broker's lost record made possible. What this device signed of that
    // epoch and what it would sign now could not both be true, and would convict it (§7.7).
    if crate::verification::last_epoch(ctx.tx, statement.space)?
        .is_some_and(|(last, _)| commit.epoch < last)
    {
        return Err(Outcome::EpochStale.into());
    }
    // A mechanism withdrawn since the invitation was considered stops the join here, before
    // the group is joined (§23.4).
    crate::withdrawal::require_mandatory(ctx.tx)?;
    crate::withdrawal::require_usable(ctx.tx, &statement.group.required)?;
    // A retry can leave more than one signed consent for this space. Select only the
    // KeyPackage named by this Welcome, then authenticate it before consuming any key.
    let (decision, _) = admission_consent_at(ctx, &statement, added_at, asked)?;
    // The consent had to stand when the commit was sequenced. A device that was away since reads
    // the Welcome later, and is a member all the same.
    let authorized = |pending: &PendingJoin| {
        pending.consent.statement.space == statement.space
            && pending.consent.statement.inviter_principal == statement.inviter
            && pending.consent.statement.expiry > commit.delivered_at
            && (pending.accepted_in_ceremony || decision == rtk_proto::ConsentDecision::Allow)
    };
    // On Ask the ceremony must cover this exact signed invitation before even
    // the public routing hint is read. Recheck the selected package below.
    if decision == rtk_proto::ConsentDecision::Deny
        || (decision == rtk_proto::ConsentDecision::Ask
            && !ctx
                .tx
                .scan::<PendingJoin>(kind::JOIN, &[])?
                .iter()
                .any(|(_, p)| authorized(p) && p.invitation.as_ref() == Some(&invitation)))
    {
        return Err(Outcome::NotAdmitted.into());
    }
    let recipient = Group::welcome_recipient(&welcome.welcome)?;
    let pending: PendingJoin = ctx
        .tx
        .get(kind::JOIN, &recipient.0)?
        .ok_or(Outcome::NotAdmitted)?;
    match &pending.invitation {
        Some(original) if original != &invitation => return Err(Outcome::PolicyDenied.into()),
        None if previous.is_none() => return Err(Outcome::NotAdmitted.into()),
        None if commit.readmitted != Some(ctx.inner.device) => {
            return Err(Outcome::HeaderMismatch.into());
        }
        None if right != AdmissionRight::Invite || statement.link.is_some() => {
            return Err(Outcome::PolicyDenied.into());
        }
        _ => {}
    }
    let consented = authorized(&pending);
    let expected = statement.group.clone();
    let space = statement.space;
    if behind.is_some() {
        end_stay(ctx, space)?;
        crate::contradiction::returned(ctx.tx, space)?;
    }
    let joined = crate::endpoint::with_space_mls(ctx, space, |p, v| {
        let v = &rtk_mls::Validation {
            now: commit.delivered_at,
            ..*v
        };
        let kp = KeyPackage::decode(&pending.key_package, p, v)?;
        let consent = rtk_mls::VerifiedJoinConsent::verify(
            pending.consent.clone(),
            &kp,
            space,
            statement.inviter,
            v,
        )?;
        Group::join(p, &welcome.welcome, &consent, &expected, v, |_| {
            if !consented {
                return Err(rtk_mls::Error::JoinConsent);
            }
            Ok(())
        })?;
        Ok(())
    });
    if let Err(error) = joined {
        note!(
            Warn,
            Step::Admission,
            "Welcome discarded unprocessed",
            space,
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
        return Err(error);
    }
    // Whoever admits a newcomer introduces every member. One it leaves out would be judged by what
    // this device happens to hold, however old. A device that returns met them before, and so did the
    // survivors of a space (§7.7).
    if previous.is_none() && statement.policy.recovery.is_none() {
        let me = ctx.principal()?;
        for member in roster(ctx, space)? {
            if member.principal != me && !introduced.contains(&member.principal) {
                note!(
                    Refused,
                    Step::Admission,
                    "a Welcome does not introduce a member",
                    space,
                    principal = member.principal
                );
                return Err(Outcome::NotAdmitted.into());
            }
        }
    }
    // The group joined is at the epoch the authenticated commit produced.
    let epoch = crate::endpoint::with_space_mls(ctx, space, |p, v| {
        Ok(Group::from_space(space).info(p, v)?.epoch)
    })?;
    if Some(epoch) != commit.epoch.checked_add(1) {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    if let Some(minimum) = statement.broker_generation {
        if commit_header.policy_generation < minimum {
            return Err(Outcome::HeaderMismatch.into());
        }
        begin_broker_generation(
            ctx.tx,
            space,
            commit_header.policy_generation,
            statement.policy.generation,
        )?;
    }
    ctx.tx
        .delete(kind::JOIN, &pending.consent.statement.key_package_ref.0)?;
    crate::join_packages::joined(ctx, space)?;
    crate::contact::joined_here(ctx, space)?;
    // Every sender chain continues from the committer's checkpoint at the commit; a device in
    // the roster without a head there has not sent yet and starts at genesis.
    crate::space_archive::joined(ctx, space, &welcome.checkpoint.statement.chain_heads)?;
    // What was sequenced of this device's own chain, as far as it knows.
    let members = shown_roster(ctx, space)?;
    crate::chain::learn_later(ctx.tx, space, &welcome.checkpoint.statement)?;
    crate::chain::remember(ctx.tx, space, &members, Seq(0))?;
    let own_slot = crate::chain::slot(ctx.tx, space, ctx.principal()?, ctx.inner.device)?;
    let own_sequenced = crate::chain::load(ctx.tx, space, own_slot)?;
    crate::chain::accept_checkpoint(
        ctx,
        &welcome.checkpoint,
        &welcome.commit_header,
        &inviter_key,
        space,
        commit_seq,
    )?;
    let roster = roster_devices(ctx, space)?;
    for device in &roster {
        if *device != own_slot {
            crate::chain::start(ctx.tx, space, *device)?;
        }
    }
    let own_head = welcome
        .checkpoint
        .statement
        .chain_heads
        .iter()
        .find(|head| head.sender == own_slot)
        .map(|head| crate::chain::ChainState {
            position: head.position,
            link: head.link,
        });
    let rejoined = previous.is_some();
    // A returning device was in the space with the policy it still holds. Anybody else's human saw
    // the invitation's; an agent saw none.
    let human = ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human;
    let known = match &previous {
        Some(record) if !joins_again => Some(record.policy.clone()),
        _ => human.then(|| statement.policy.clone()),
    };
    // A restored device may have lost what the space last saw of its chain, or know more of it than
    // the checkpoint says. What it only signed is no part of it: nobody else saw that, and it is
    // signed anew. A device that comes back after its removal has nothing in flight: the space's word
    // is all.
    let own = previous.as_ref().filter(|_| !joins_again);
    let chain = [own.and(own_sequenced), own_head]
        .into_iter()
        .flatten()
        .max_by_key(|head| head.position)
        .unwrap_or(crate::chain::ChainState::GENESIS);
    // Nor did its human agree to anybody by its return: who came since they last did is growth like
    // any other (§4.3), and one they had not agreed to yet stays open.
    let (acknowledged_devices, membership_generation, acknowledged_generation, grown_at) = match own
    {
        Some(own) => {
            let grew = !roster.is_subset(&own.acknowledged_devices);
            (
                own.acknowledged_devices.clone(),
                own.membership_generation.saturating_add(grew.into()),
                own.acknowledged_generation,
                if grew { Some(ctx.now) } else { own.grown_at },
            )
        }
        None => (roster, 0, 0, None),
    };
    let record = SpaceRecord {
        space,
        policy: statement.policy.clone(),
        group: statement.group.clone(),
        state: SpaceState::Active,
        main_thread: statement.main_thread,
        cursor: commit_seq,
        joined_at: commit_seq,
        chain_position: chain.position,
        chain_link: chain.link,
        pending_commit: None,
        issuer: previous.and_then(|p| p.issuer),
        membership_generation,
        acknowledged_generation,
        acknowledged_devices,
        grown_at,
        erasure_pending: false,
        leaf_renewed_at: None,
        policy_statement: invitation.statement.policy_statement.clone(),
        invitation: Some(invitation),
        opened_at: ctx.now,
        paired_at: None,
    };
    let confirmed_return = if !rejoined {
        false
    } else if pending.accepted_in_ceremony {
        true
    } else if let Some(fork) = crate::contradiction::fork(ctx, space)? {
        crate::contradiction::acknowledged(ctx.tx, space, fork.evidence)?
    } else {
        false
    };
    store(ctx.tx, &record)?;
    if joins_again {
        crate::derivation::readmitted(ctx, space)?;
    }
    crate::let_in::joined(ctx, space, rejoined && !joins_again)?;
    // The state as it stands after the Add replaces the invitation's, which was signed before it.
    // Everything in it was sequenced by then, so it is judged at that time.
    let local_now = std::mem::replace(&mut ctx.now, commit.delivered_at);
    let accepted = crate::newcomer::accept(
        ctx,
        space,
        commit_seq,
        (statement.inviter_device, statement.inviter),
        &inviter_key,
        (&welcome.state, &welcome.checkpoint.statement.chain_heads),
        (behind.as_ref(), confirmed_return),
    );
    ctx.now = local_now;
    let labels = accepted?;
    if labels.is_some() && !statement.label_snapshot.declarations.is_empty() {
        // A newer snapshot supersedes the invitation but cannot excuse a forged declaration.
        crate::label_state::check_snapshot(
            ctx,
            space,
            &statement.label_snapshot,
            commit.delivered_at,
        )?;
    }
    let labels = labels.as_ref().unwrap_or(&statement.label_snapshot);
    crate::secret_standing::joined(ctx, space, commit_seq)?;
    let record = load(ctx.tx, space)?;
    crate::transparent::joined(ctx, space, known.as_ref(), &record.policy)?;
    if rejoined {
        crate::rejoin::readmitted(ctx.tx, space)?;
        crate::dispatch::returned(ctx, space)?;
        // Whether its right went and came back meanwhile, the state it was handed does not say.
        crate::links::left(ctx, space)?;
    }
    let members = crate::endpoint::with_mls_read(ctx, |p, v| {
        Ok(Group::from_space(space).info(p, v)?.members)
    })?;
    crate::label_state::accept_snapshot(ctx, space, labels, commit.delivered_at, &members)?;
    if pending.invitation.is_none() {
        record
            .policy
            .invitation_right(statement.inviter, false, commit.delivered_at)?;
    }
    for member in &members {
        if member.principal == record.policy.creator
            && member.device == statement.policy_statement.statement.creator_device
            && !labels.admissions.contains_key(&member.device)
        {
            crate::label_state::record_creator(ctx, &record, member)?;
        }
    }
    crate::label_state::record_admission(
        ctx,
        &record,
        &identity.certificate.statement,
        epoch,
        admission_path(statement.join_intent.is_some()),
    )?;
    crate::label_state::advance(ctx, space)?;
    if !crate::egress::posture_allows(ctx, &record, None)? {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::governance::share_restrictions(ctx, space)?;
    crate::derivation::republish_restored(ctx, space)?;
    // The newcomer passes on the withdrawals it holds, which may not have reached the space.
    crate::withdrawal::republish(ctx, space)?;
    crate::blocks::pass_on(ctx, space)?;
    crate::reputation::pass_on(ctx, space)?;
    crate::availability::announce(ctx, space)?;
    // The broker sequenced the commit this Welcome follows, so the space is published there
    // whichever device of this principal created it.
    crate::native_broker::published(ctx.tx, space)?;
    Ok(space)
}

/// The broker sequenced this device's commit: merge it with the same checks a received commit
/// gets, and release a Welcome for an Add.
pub(crate) fn commit_accepted(
    ctx: &mut Ctx<'_>,
    entry: &outbox::OutboxEntry,
    annotation: &rtk_proto::SignedAnnotation,
    header: &rtk_proto::SignedHeader,
) -> Result<u64> {
    let seq = annotation.statement.seq;
    let outbox::EntryKind::Commit(purpose) = &entry.kind else {
        return Ok(0);
    };
    let mut record = load(ctx.tx, entry.space)?;
    let identity = ctx.identity()?;
    let me = identity.certificate.statement.clone();
    let consents: Vec<Signed<JoinConsent>> = match &**purpose {
        CommitPurpose::Add { consent, .. } => vec![(**consent).clone()],
        CommitPurpose::Remove { .. } | CommitPurpose::Update | CommitPurpose::Rotate(_) => {
            Vec::new()
        }
    };
    let keys = ctx.inner.keys();
    let signer = keys.mls();
    let space = entry.space;
    let roster_before = roster(ctx, space)?;
    crate::chain::remember(ctx.tx, space, &roster_before, Seq(0))?;
    let before: BTreeSet<DeviceId> = roster_before
        .iter()
        .map(|m| crate::chain::slot(ctx.tx, space, m.principal, m.device))
        .collect::<Result<_>>()?;
    let joined = match &**purpose {
        CommitPurpose::Add { candidate, .. }
            if !roster_before.iter().any(|m| m.principal == *candidate) =>
        {
            1
        }
        _ => 0,
    };
    let held_growth = record.membership_generation > record.acknowledged_generation;
    let at = annotation.statement.delivered_at;
    if crate::rejoin::external_pending(&record) {
        if record.pending_commit != Some(entry.id) || !matches!(&**purpose, CommitPurpose::Update) {
            return Err(Outcome::PolicyDenied.into());
        }
        // OpenMLS already finalized the new group. Only its own sequenced commit opens it.
        record.state = SpaceState::Active;
        crate::rejoin::readmitted(ctx.tx, space)?;
        crate::dispatch::returned(ctx, space)?;
    } else {
        crate::endpoint::with_space_mls(ctx, space, |p, v| {
            // The consent stood when the commit was sequenced, however late that is learned here.
            let v = rtk_mls::Validation { now: at, ..*v };
            Ok(Group::from_space(space).merge_pending(p, signer, &consents, &v, |_| Ok(()))?)
        })?;
    }
    record.pending_commit = None;
    record.cursor = record.cursor.max(seq);
    // The committer acknowledges only its own change. Maintenance must not silently
    // acknowledge another member's earlier growth while payloads are held (§4.3).
    let own_slot = crate::chain::slot(ctx.tx, space, me.principal, me.device)?;
    if !matches!(&**purpose, CommitPurpose::Remove { device } if *device == own_slot) {
        let members = roster(ctx, space)?;
        crate::chain::remember(ctx.tx, space, &members, seq)?;
        let current = roster_devices(ctx, space)?;
        record
            .acknowledged_devices
            .retain(|device| current.contains(device));
        record
            .acknowledged_devices
            .extend(current.difference(&before).copied());
    }
    // The Welcome of an Add, sealed with the state once the commit is applied in full.
    let mut release = None;
    match &**purpose {
        CommitPurpose::Add {
            consent,
            welcome,
            invitation,
            candidate,
            replaces,
        } => {
            if replaces.is_none() {
                record.membership_generation = record.membership_generation.saturating_add(1);
                if !held_growth {
                    record.acknowledged_generation = record.membership_generation;
                }
            }
            let snapshot = crate::endpoint::with_space_mls(ctx, space, |p, v| {
                Ok(Group::from_space(space).info(p, v)?)
            })?;
            let data = admission_data(ctx.tx, space, consent.statement.key_package_ref, me.device)?;
            let device = crate::chain::slot_of(ctx.tx, space, &data.certificate.statement)?;
            if replaces.is_none()
                && let Some(binding) =
                    crate::let_in::Binding::at_add(ctx.tx, space, device, data.bridge)?
            {
                crate::let_in::bind(ctx.tx, space, device, binding)?;
            }
            if let Some(redemption) = &data.redemption {
                crate::link_join::admitted(ctx, &redemption.statement)?;
            }
            crate::governance::arrived(&mut record.policy, *candidate, data.redemption.as_ref());
            for certificate in &snapshot.members {
                if certificate.device == data.certificate.statement.device
                    && certificate.principal == *candidate
                {
                    crate::label_state::record_admission(
                        ctx,
                        &record,
                        certificate,
                        snapshot.epoch,
                        admission_path(invitation.statement.join_intent.is_some()),
                    )?;
                }
            }
            for device in roster_devices(ctx, space)? {
                if device != crate::chain::slot(ctx.tx, space, me.principal, me.device)? {
                    crate::chain::start(ctx.tx, space, device)?;
                }
            }
            let own = rtk_proto::ChainHead {
                sender: crate::chain::slot(ctx.tx, space, me.principal, me.device)?,
                position: record.chain_position,
                link: record.chain_link,
            };
            let checkpoint = crate::chain::checkpoint(ctx, space, seq, own)?;
            let introduced = crate::identity_card::take_held(ctx, entry.id)?;
            release = Some(Welcome {
                invitation: (**invitation).clone(),
                commit: annotation.clone(),
                commit_header: header.clone(),
                checkpoint,
                state: Vec::new(),
                welcome: welcome.clone(),
                introductions: introduced.cards,
                stored: introduced.stored,
            });
        }
        CommitPurpose::Remove { device } => {
            let mut removal = (*device == own_slot).then_some((me.principal, RemovalCause::Left));
            if matches!(record.group.membership, MembershipLock::Pair(..)) {
                for m in &roster_before {
                    if crate::chain::slot(ctx.tx, space, m.principal, m.device)? == *device
                        && crate::space_management::self_remove_requested(
                            ctx.tx,
                            space,
                            m.principal,
                            m.device,
                        )?
                    {
                        removal.get_or_insert((m.principal, RemovalCause::Ended));
                    }
                }
            }
            if let Some((by, cause)) = removal {
                crate::removal::note(ctx, space, by, cause, at)?;
                record.state = SpaceState::Removed;
                crate::links::left(ctx, space)?;
            }
        }
        CommitPurpose::Update => record.leaf_renewed_at = Some(ctx.now),
        CommitPurpose::Rotate(_) => {
            record.leaf_renewed_at = Some(ctx.now);
            crate::device_rotation::rotated(ctx.tx, space)?;
        }
    }
    let actual_group = crate::endpoint::with_space_mls(ctx, space, |p, v| {
        Ok(Group::from_space(space).info(p, v)?.policy)
    })?;
    crate::space_management::commit_applied(
        ctx,
        &mut record,
        &me,
        seq,
        &actual_group,
        matches!(&**purpose, CommitPurpose::Update),
    )?;
    store(ctx.tx, &record)?;
    if record.state != SpaceState::Removed {
        let snapshot = crate::endpoint::with_space_mls(ctx, space, |p, v| {
            Ok(Group::from_space(space).info(p, v)?)
        })?;
        let current: BTreeSet<_> = snapshot
            .members
            .iter()
            .map(|m| (m.principal, m.device))
            .collect();
        // A readmitted device is in the group before and after, with another leaf.
        let replaced = match &**purpose {
            CommitPurpose::Add {
                candidate,
                replaces,
                ..
            } => replaces.map(|device| (*candidate, device)),
            _ => None,
        };
        let mut adds = Vec::new();
        for &(principal, device) in &current {
            let slot = crate::chain::slot(ctx.tx, space, principal, device)?;
            if replaced == Some((principal, device)) || !before.contains(&slot) {
                adds.push(slot);
            }
        }
        let removes: Vec<_> = roster_before
            .into_iter()
            .filter(|member| {
                let id = (member.principal, member.device);
                !current.contains(&id) || replaced == Some(id)
            })
            .collect();
        for removed in &removes {
            crate::removal::departed(
                ctx.tx,
                space,
                crate::chain::slot(ctx.tx, space, removed.principal, removed.device)?,
                seq,
            )?;
        }
        let at = annotation.statement.delivered_at;
        #[cfg(feature = "calls")]
        {
            let removes = crate::chain::placed(ctx.tx, space, &removes)?;
            let removes: Vec<DeviceId> = removes.iter().map(|m| m.device).collect();
            crate::calls::commit_applied(ctx, space, snapshot.epoch, at, &adds, &removes)?;
        }
        let slots = match &**purpose {
            CommitPurpose::Add { .. } => adds,
            _ => Vec::new(),
        };
        crate::acknowledgment::members_changed(ctx.tx, space, seq, &slots, &removes)?;
        crate::newcomer::epoch_started(
            ctx,
            space,
            (seq, at),
            &me,
            Some(entry.id),
            &slots,
            &removes,
        )?;
        if let (Some(mut welcome), [newcomer]) = (release, slots.as_slice()) {
            let room = crate::identity_card::MAX_WELCOME
                .saturating_sub(rtk_codec::to_vec(&welcome)?.len());
            welcome.state = crate::newcomer::handoff(ctx, space, seq, *newcomer, room)?;
            if rtk_codec::to_vec(&welcome)?.len() > crate::identity_card::MAX_WELCOME {
                return Err(crate::identity_card::TOO_LARGE.into());
            }
            ctx.tx.put(kind::WELCOME, &entry.id.0, &welcome)?;
        }
    }
    if matches!(&**purpose, CommitPurpose::Add { .. }) {
        // The newcomer gets the space's current locator key, so locators made from now on
        // resolve for it too (§6.12).
        crate::ops::redistribute_locator_key(ctx, space)?;
        // And every withdrawal this member holds, which it may have applied before the
        // newcomer could read the space (§23.4).
        crate::withdrawal::republish(ctx, space)?;
        // As with this person's blocks, where a device of theirs came into their note-to-self.
        crate::blocks::pass_on(ctx, space)?;
        crate::reputation::pass_on(ctx, space)?;
        crate::availability::pass_on(ctx, space)?;
        if let CommitPurpose::Add { invitation, .. } = &**purpose
            && let Some(link) = invitation.statement.link
        {
            // The Add has already committed. A source burn or consent withdrawal racing
            // admission must stop the copy without rolling back membership or its Welcome.
            ctx.tx.raw().execute_batch("SAVEPOINT projection_seed")?;
            let seeded = crate::derivation::projection_guest(ctx, link, None);
            if seeded.is_err() {
                ctx.tx.raw().execute_batch("ROLLBACK TO projection_seed")?;
            }
            ctx.tx.raw().execute_batch("RELEASE projection_seed")?;
            if let Err(outcome) = crate::receive::verdict(seeded)? {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Disclosure,
                    "projection no longer permitted at guest admission",
                    outcome = outcome
                );
            }
        }
    }
    Ok(joined)
}

/// The broker refused this device's commit: discard the pending commit; the operation fails.
pub(crate) fn commit_refused(ctx: &mut Ctx<'_>, entry: &outbox::OutboxEntry) -> Result<()> {
    let mut record = load(ctx.tx, entry.space)?;
    let space = entry.space;
    crate::endpoint::with_space_mls(ctx, space, |p, _| {
        if crate::rejoin::external_pending(&record) {
            return Ok(Group::from_space(space).retire(p)?);
        }
        Ok(Group::from_space(space).discard_pending(p)?)
    })?;
    crate::identity_card::take_held(ctx, entry.id)?;
    if let outbox::EntryKind::Commit(purpose) = &entry.kind {
        match &**purpose {
            CommitPurpose::Add { consent, .. } => release_admission(ctx.tx, consent)?,
            CommitPurpose::Remove { .. } => permission::removal_refused(ctx.tx, space, entry.id)?,
            CommitPurpose::Update => record.erasure_pending = true,
            CommitPurpose::Rotate(_) => {}
        }
    }
    record.pending_commit = None;
    store(ctx.tx, &record)
}

/// A commit from another member: authenticate it (MLS), run admission checks (a)–(f) for every
/// Add and the committer's right for every Remove, then merge. Any failure rejects the commit
/// before the epoch advances and moves the space to `contradicted` (§4.3 rule 47). What the
/// committer may do is judged at `at`, the commit's sequenced time, so a member that reads it
/// late decides as the others did.
pub(crate) fn process_commit(
    ctx: &Ctx<'_>,
    (now, at): (Timestamp, Timestamp),
    (record, label): (&SpaceRecord, ConfidentialityLabel),
    policy_generation: Generation,
    roster: &[DeviceCertificate],
    summary: &CommitSummary,
) -> Result<Vec<Signed<JoinConsent>>> {
    let tx = ctx.tx;
    crate::space_management::check_commit(tx, record, at, summary)?;
    let mut policy = admission_policy(record, roster, at);
    if crate::missed::any(tx, record.space)? {
        // The commit may rest on a policy that this device went on without. Waiting brings none.
        policy.generation = u64::MAX;
    } else if policy_generation > header_generation(tx, record)? {
        return Err(Outcome::PolicyInputStale.into());
    }
    record.policy.check_newcomers(
        roster
            .iter()
            .filter(|m| {
                !summary
                    .removes
                    .iter()
                    .any(|r| r.device == m.device && r.principal == m.principal)
            })
            .map(|m| m.principal),
        summary.adds.iter().map(|a| a.certificate.principal),
    )?;
    let mut consents = Vec::new();
    for added in &summary.adds {
        let data = admission_data(
            tx,
            record.space,
            added.key_package_ref,
            summary.committer.device,
        )?;
        if data.certificate.statement != added.certificate {
            return Err(SdkError::Outcome(Outcome::NotAdmitted));
        }
        check_admission(
            ctx,
            (now, at),
            (record, label),
            &policy,
            &added.certificate,
            added.key_package_ref,
            &data,
            &summary.committer,
        )?;
        consents.push(data.consent);
    }
    if removes_unasked(tx, record, summary)?
        && !crate::departure::proved(tx, record, summary)?
        && !record
            .policy
            .holds_at(summary.committer.principal, "space:admin", at)
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    Ok(consents)
}

/// Whether a commit removes a device of somebody else who did not ask to leave.
fn removes_unasked(tx: &Tx<'_>, record: &SpaceRecord, summary: &CommitSummary) -> Result<bool> {
    let readmitted = readmitted(summary);
    for removed in &summary.removes {
        // The Add that replaces a readmitted device's leaf is judged on that device's consent, and
        // MLS holds one leaf for each device.
        if !readmitted.contains(&(removed.principal, removed.device))
            && removed.principal != summary.committer.principal
            && !crate::space_management::self_remove_requested(
                tx,
                record.space,
                removed.principal,
                removed.device,
            )?
            // Whoever let a guest in by a link may show it out again (§13.5).
            && !crate::join_link::may_remove(
                &record.policy,
                summary.committer.principal,
                removed.principal,
            )
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// How a device came into the space, as every member records it, whether it committed the Add,
/// received it or joined by it: a readmitter's view must agree with the restored device's own.
pub(crate) fn admission_path(requested: bool) -> &'static str {
    if requested {
        "approved-join-request"
    } else {
        "invite"
    }
}

/// Whether a commit replaces the leaf of `member` with a fresh one of its own.
pub(crate) fn readmits(summary: &CommitSummary, member: (PrincipalId, DeviceId)) -> bool {
    readmitted(summary).contains(&member)
}
/// The member devices whose leaf a commit replaces with a fresh one of theirs (§4.6 step 4).
fn readmitted(summary: &CommitSummary) -> BTreeSet<(PrincipalId, DeviceId)> {
    let removed = summary.removes.iter();
    removed
        .filter(|removed| {
            summary.adds.iter().any(|added| {
                added.certificate.device == removed.device
                    && added.certificate.principal == removed.principal
            })
        })
        .map(|removed| (removed.principal, removed.device))
        .collect()
}

/// Record a merged commit's effects on the space: new members' default rights and the
/// membership generation, this device's own removal, and the cursor.
pub(crate) fn record_commit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    summary: &CommitSummary,
    seq: Seq,
    admitted_at: Timestamp,
) -> Result<()> {
    let mut record = load(ctx.tx, space)?;
    if !summary.adds.is_empty() {
        // A member device's fresh leaf is no growth (§4.3): nobody new receives anything.
        let readmitted = readmitted(summary);
        let mut added = summary
            .adds
            .iter()
            .map(|added| (added.certificate.principal, added.certificate.device));
        if added.any(|member| !readmitted.contains(&member)) {
            record.membership_generation = record.membership_generation.saturating_add(1);
            record.grown_at = Some(ctx.now);
        }
        for added in &summary.adds {
            let data = admission_data(
                ctx.tx,
                space,
                added.key_package_ref,
                summary.committer.device,
            )?;
            let device = crate::chain::slot_of(ctx.tx, space, &added.certificate)?;
            if !readmitted.contains(&(added.certificate.principal, added.certificate.device)) {
                // Whoever comes back after a removal is as new as anybody else.
                record.acknowledged_devices.remove(&device);
                if let Some(binding) =
                    crate::let_in::Binding::at_add(ctx.tx, space, device, data.bridge)?
                {
                    crate::let_in::bind(ctx.tx, space, device, binding)?;
                }
            }
            crate::governance::arrived(
                &mut record.policy,
                added.certificate.principal,
                data.redemption.as_ref(),
            );
            crate::label_state::record_admission(
                ctx,
                &record,
                &added.certificate,
                summary.to_epoch,
                admission_path(data.join_intent.is_some()),
            )?;
            // Its chain starts here (a re-added device continues its own).
            let new = std::slice::from_ref(&added.certificate);
            crate::chain::remember(ctx.tx, space, new, seq)?;
            let slot = crate::chain::slot(
                ctx.tx,
                space,
                added.certificate.principal,
                added.certificate.device,
            )?;
            crate::chain::start(ctx.tx, space, slot)?;
        }
    }
    crate::chain::remember(ctx.tx, space, &summary.updates, seq)?;
    let readmitted = readmitted(summary);
    for removed in &summary.removes {
        if !readmitted.contains(&(removed.principal, removed.device)) {
            crate::admission_key::left(ctx, &record, removed.principal)?;
        }
        crate::removal::departed(
            ctx.tx,
            space,
            crate::chain::slot(ctx.tx, space, removed.principal, removed.device)?,
            seq,
        )?;
    }
    let me = ctx.inner.device;
    let mut ended_by = None;
    if matches!(record.group.membership, MembershipLock::Pair(..)) {
        for removed in &summary.removes {
            let principal = removed.principal;
            if crate::space_management::self_remove_requested(
                ctx.tx,
                space,
                principal,
                removed.device,
            )? {
                ended_by = Some(principal);
            }
        }
    }
    let (own, committer) = (ctx.principal()?, summary.committer.principal);
    let removed = summary.self_removed
        || summary
            .removes
            .iter()
            .any(|r| r.device == me && r.principal == own);
    let removal = match ended_by {
        _ if removed && record.state == SpaceState::Leaving => Some((own, RemovalCause::Left)),
        _ if removed && committer == own => Some((own, RemovalCause::OwnDevice)),
        _ if removed => Some((committer, RemovalCause::Removed)),
        Some(principal) => Some((principal, RemovalCause::Ended)),
        None => None,
    };
    if let Some((by, cause)) = removal {
        crate::removal::note(ctx, space, by, cause, admitted_at)?;
        record.state = SpaceState::Removed;
        crate::links::left(ctx, space)?;
    }
    // Everybody who came since the last confirmation is gone again, so the members have not grown
    // since then (§4.3) and nobody is asked about them.
    if !summary.removes.is_empty()
        && record.state == SpaceState::Active
        && record.membership_generation > record.acknowledged_generation
    {
        let now = shown_roster(ctx, space)?
            .into_iter()
            .map(|cert| crate::chain::slot(ctx.tx, space, cert.principal, cert.device))
            .collect::<Result<BTreeSet<_>>>()?;
        if !now.is_empty() && now.is_subset(&record.acknowledged_devices) {
            note!(
                Change,
                Step::Admission,
                "the growth of the members that their human has heard of",
                from = record.acknowledged_generation,
                to = record.membership_generation,
                space
            );
            record.acknowledged_generation = record.membership_generation;
        }
    }
    record.cursor = record.cursor.max(seq);
    crate::space_management::commit_applied(
        ctx,
        &mut record,
        &summary.committer,
        seq,
        &summary.policy,
        summary.adds.is_empty()
            && summary.removes.is_empty()
            && !summary.self_removed
            && summary.policy == summary.previous_policy
            && summary.updates.as_slice() == std::slice::from_ref(&summary.committer),
    )?;
    let adds: Vec<DeviceId> = summary
        .adds
        .iter()
        .map(|added| crate::chain::slot_of(ctx.tx, space, &added.certificate))
        .collect::<Result<_>>()?;
    store(ctx.tx, &record)?;
    #[cfg(feature = "calls")]
    {
        let removes = crate::chain::placed(ctx.tx, space, &summary.removes)?;
        let removes: Vec<DeviceId> = removes.iter().map(|r| r.device).collect();
        crate::calls::commit_applied(ctx, space, summary.to_epoch, admitted_at, &adds, &removes)?;
    }
    if record.state == SpaceState::Removed {
        outbox::removed(ctx, space)?;
    } else {
        let at = (seq, admitted_at);
        let removes = &summary.removes;
        crate::acknowledgment::members_changed(ctx.tx, space, seq, &adds, removes)?;
        crate::newcomer::epoch_started(ctx, space, at, &summary.committer, None, &adds, removes)?;
        if !adds.is_empty() && record.policy.kind == SpaceKind::Solo {
            crate::reputation::pass_on(ctx, space)?;
        }
    }
    Ok(())
}

/// Move a space to `contradicted` naming the kind of conflicting evidence (§7.7).
pub(crate) fn contradict_with(ctx: &mut Ctx<'_>, space: SpaceId, evidence: &str) -> Result<()> {
    note_contradiction(ctx, space, evidence)?;
    contradict(ctx, space)
}

/// Move a space to `contradicted`, except that this device's own signed side of the
/// conflict still goes out: the evidence identifies who conflicted (§7.7). The group keeps
/// following commits until it has, so that a commit racing it does not suppress it.
pub(crate) fn contradict_after(ctx: &mut Ctx<'_>, space: SpaceId, evidence: &str) -> Result<()> {
    suspend(ctx, space, evidence)?;
    note!(
        Warn,
        Step::Policy,
        "space contradicted; only the evidence is sent",
        space
    );
    Ok(())
}

/// Move a space to `contradicted` while the group keeps following commits, so that this device is
/// not behind when the space may go on.
pub(crate) fn suspend(ctx: &mut Ctx<'_>, space: SpaceId, evidence: &str) -> Result<()> {
    note_contradiction(ctx, space, evidence)?;
    let mut record = load(ctx.tx, space)?;
    record.state = SpaceState::Contradicted;
    store(ctx.tx, &record)
}

fn note_contradiction(ctx: &Ctx<'_>, space: SpaceId, evidence: &str) -> Result<()> {
    // Each reason counts, also where two are found at one time: one that is evidence against somebody
    // keeps this device from returning ([`crate::contradiction::only_behind`]).
    let mut at = ctx.now.as_millis();
    let key = |at: u64| [space.as_bytes().as_slice(), &at.to_be_bytes()].concat();
    while ctx.tx.exists(kind::CONTRADICTION, &key(at))? {
        at = at.saturating_add(1);
    }
    ctx.tx
        .put(kind::CONTRADICTION, &key(at), &evidence.to_owned())?;
    note!(
        Warn,
        Step::Policy,
        "evidence against the space kept",
        space,
        found = evidence.parse().unwrap_or(rtk_types::Contradiction::Other)
    );
    crate::contradiction::mark(ctx, space, false)
}

/// Move a space to `contradicted`: stop sending and automation there, keep the evidence (§7.7).
pub(crate) fn contradict(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    crate::contradiction::mark(ctx, space, false)?;
    let mut record = load(ctx.tx, space)?;
    record.state = SpaceState::Contradicted;
    store(ctx.tx, &record)?;
    if crate::recovery_evidence::require_ready(ctx).is_ok() {
        with_mls(ctx, |p, _| {
            // The group may already be gone (removed); the record state governs either way. A
            // group that cannot be written is this endpoint's fault: the space is not left
            // contradicted but not blocked.
            match Group::from_space(space).mark_contradicted(p) {
                Err(error @ rtk_mls::Error::Storage(_)) => Err(error.into()),
                _ => Ok(()),
            }
        })?;
    }
    note!(
        Warn,
        Step::Policy,
        "space contradicted; sending and automation stopped",
        space
    );
    Ok(())
}

fn admission_data_key(
    space: SpaceId,
    package: rtk_proto::KeyPackageRef,
    committer: DeviceId,
) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        &package.0,
        committer.as_bytes(),
    ]
    .concat()
}

/// The admission data `committer` sent ahead of an Add with `package`.
fn admission_data(
    tx: &Tx<'_>,
    space: SpaceId,
    package: rtk_proto::KeyPackageRef,
    committer: DeviceId,
) -> Result<AdmissionData> {
    tx.get(
        kind::ADMISSION_DATA,
        &admission_data_key(space, package, committer),
    )?
    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
}

/// Authenticate the complete admission carrier, including its enclosing sender and space.
/// A missing candidate chain is local readiness, so the receiver waits at this sequence.
pub(crate) fn check_admission_data(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: DeviceId,
    at: Timestamp,
    body: &[u8],
) -> Result<AdmissionData> {
    let data: AdmissionData = rtk_codec::from_slice(body)?;
    let claim = &data.committer.statement;
    let consent = &data.consent.statement;
    let certificate = &data.certificate.statement;
    if claim.space != space
        || consent.space != space
        || claim.committer != sender
        || claim.committer_principal != consent.inviter_principal
        || claim.candidate_principal != certificate.principal
        || claim.key_package_ref != consent.key_package_ref
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let keys = facts::device_keys_at(
        ctx.tx,
        at,
        &ctx.inner.trust,
        claim.committer_principal,
        sender,
    )?;
    facts::verify_with_one(&data.committer, &keys)?;
    let held = load(ctx.tx, space)?;
    if data.join_intent.is_some() {
        let right = held
            .policy
            .invitation_right(claim.committer_principal, true, at)?;
        if held.policy.template == SpaceTemplate::Community && claim.right != right {
            return Err(Outcome::PolicyDenied.into());
        }
    } else if !held
        .policy
        .holds_at(claim.committer_principal, "space:admin", at)
        && !(claim.right == AdmissionRight::Invite
            && crate::succession::agreed_add(
                ctx.tx,
                space,
                sender,
                claim.candidate_principal,
                Some(certificate),
            )?)
    {
        held.policy
            .invitation_right(claim.committer_principal, false, at)?;
    }
    // Every member judges the committer by the posture it presents, at the sequenced time. One signed
    // by a root of its org this device was not told of is an input it waits for.
    ctx.unjudged.set(false);
    let floor = crate::authority::check_device_floor(
        ctx,
        &held,
        (claim.committer_principal, sender),
        &rights(&[right_name(claim.right)]),
        data.admitter.as_ref(),
        at,
    );
    if ctx.unjudged.take() {
        return Err(Outcome::PolicyInputStale.into());
    }
    floor?;
    data.consent.verify(&certificate.device_key)?;
    crate::egress::check_join_declaration(
        data.egress.as_ref(),
        certificate,
        space,
        &held.policy,
        held.policy.policy.min_label,
        at,
    )?;
    // The committer says who the newcomer is. That is checked here like any other source's word.
    if let Some(card) = &data.candidate {
        if card.principal() != certificate.principal {
            return Err(Outcome::PolicyDenied.into());
        }
        card.clone().take_at(ctx, at)?;
    }
    // By now also a member that never met the newcomer knows the device that signed its request.
    if let Some(intent) = &data.join_intent {
        crate::join::verify_intent(
            ctx.tx,
            at,
            &ctx.inner.trust,
            intent,
            space,
            certificate.principal,
        )?;
    }
    let candidate = facts::load(ctx.tx, certificate.principal)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    let entry = candidate
        .entry(certificate.device)
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    data.certificate.verify(&entry.signer)?;
    if data.certificate != entry.certificate {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(data)
}

/// Record admission data under the exact committer the subsequent MLS Add authenticates.
pub(crate) fn record_admission_data(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: DeviceId,
    (seq, at): (Seq, Timestamp),
    body: &[u8],
) -> Result<()> {
    let data = check_admission_data(ctx, space, sender, at, body)?;
    let key = admission_data_key(space, data.consent.statement.key_package_ref, sender);
    if ctx
        .tx
        .get::<AdmissionData>(kind::ADMISSION_DATA, &key)?
        .as_ref()
        == Some(&data)
    {
        return Ok(());
    }
    facts::record_committer_admission(ctx, at, data.committer.clone())?;
    if let Some(d) = &data.egress {
        let of = &data.certificate.statement;
        let key = crate::chain::member_key(ctx.tx, space, of.principal, of.device)?;
        ctx.tx.put("admission-egress", &key, d)?;
        crate::egress::applied(ctx, space, seq, d)?;
        ctx.tx.put("egress-sequenced", &key, &(seq, d))?;
    }
    if let Some(intent) = &data.join_intent {
        ctx.tx.put(
            "approved-join-intent",
            &rtk_codec::to_vec(&(space, data.consent.statement.key_package_ref))?,
            intent,
        )?;
    }
    ctx.tx.put(kind::ADMISSION_DATA, &key, &data)
}

/// Whether this device knows `thread`: its title, or a message in it.
pub(crate) fn knows_thread(tx: &Tx<'_>, record: &SpaceRecord, thread: ThreadId) -> Result<bool> {
    Ok(thread == record.main_thread
        || tx.exists(kind::THREAD, &thread_key(record.space, thread))?
        || crate::mention::in_use(tx, record.space, thread)?)
}

fn title(ctx: &Ctx<'_>, space: SpaceId, thread: ThreadId) -> Result<Option<String>> {
    let key = thread_key(space, thread);
    let source = ctx
        .tx
        .get::<rtk_types::MessageRef>(kind::THREAD_TITLE_SOURCE, &key)?
        .or(ctx.tx.get(kind::THREAD_ORIGIN, &key)?);
    let readable = match source {
        Some(source) => crate::dispatch::retention_gate(ctx, source)?.is_ok(),
        None => true,
    };
    if readable && let Some(announcement) = ctx.tx.get::<ThreadAnnouncement>(kind::THREAD, &key)? {
        return Ok(Some(announcement.title));
    }
    Ok(crate::mention::in_use(ctx.tx, space, thread)?.then(String::new))
}

/// Record a thread announcement.
pub(crate) fn record_thread(
    tx: &Tx<'_>,
    space: SpaceId,
    body: &[u8],
    message: rtk_types::MessageRef,
) -> Result<()> {
    let announcement: ThreadAnnouncement = rtk_codec::from_slice(body)?;
    if announcement.title.len() > 4096 {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    let key = thread_key(space, announcement.thread);
    if let Some(previous) = tx.get::<rtk_types::MessageRef>(kind::THREAD_TITLE_SOURCE, &key)? {
        tx.delete(
            kind::THREAD_TITLE_INDEX,
            &crate::store::seq_key(space, previous.seq),
        )?;
    }
    tx.put(kind::THREAD, &key, &announcement)?;
    tx.put(kind::THREAD_TITLE_SOURCE, &key, &message)?;
    tx.put(
        kind::THREAD_TITLE_INDEX,
        &crate::store::seq_key(space, message.seq),
        &announcement.thread,
    )?;
    // The announcement locates the thread (§6.12); the first one stands.
    if !tx.exists(kind::THREAD_ORIGIN, &key)? {
        tx.put(kind::THREAD_ORIGIN, &key, &message)?;
    }
    Ok(())
}

/// Only a continuing group can retain its explicit exception to separation (§25 F1).
pub(crate) fn retains_exception(source: &SpacePolicy, survivors: &BTreeSet<PrincipalId>) -> bool {
    source.kind == SpaceKind::Group
        && survivors.len() > 1
        && source.policy.floor.without_separation()
}

/// What the space the members of a contradicted one go on in is (§7.7): the template's policy
/// under the old name, and where it came from. The members compute the same.
fn recovery_policy(
    ctx: &Ctx<'_>,
    template: TemplateDocument,
    recovery: crate::RecoveryMembership,
    creator: PrincipalId,
    capability_root: CapabilityRoot,
) -> Result<(SpacePolicy, GroupPolicy)> {
    let source = load(ctx.tx, recovery.source)?.policy;
    let (kind, auditor) = recovery_kind(&source, &template, &recovery.participants, creator);
    let (mut policy, mut group) = initial_policy(
        template,
        kind,
        creator,
        capability_root,
        auditor,
        &Default::default(),
    )?;
    // The signed template stays intact. The independent recovery agreement
    // covers this exception, leaving the template's key count and rights intact.
    if retains_exception(&source, &recovery.participants) {
        policy.policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    }
    let founding = crate::partner::log_of_principal(ctx.tx, &ctx.inner.trust, creator)?;
    let previous = crate::partner::log_of_principal(ctx.tx, &ctx.inner.trust, source.creator)?;
    if founding.partner() == previous.partner() {
        group.witness_keys = load(ctx.tx, recovery.source)?.group.witness_keys;
        policy.witness_k = source.witness_k;
    } else {
        pin_witnesses(&mut policy, &mut group, &founding.kt.witnesses)?;
    }
    policy.name = source.name;
    policy.recovery = Some(recovery);
    Ok((policy, group))
}

fn recovery_kind(
    source: &SpacePolicy,
    template: &TemplateDocument,
    participants: &BTreeSet<PrincipalId>,
    creator: PrincipalId,
) -> (SpaceKind, Option<PrincipalId>) {
    let kind = if participants.len() == 1 {
        SpaceKind::Solo
    } else if let (SpaceKind::Direct { .. }, Some(peer)) = (
        &source.kind,
        participants.iter().copied().find(|p| *p != creator),
    ) {
        SpaceKind::Direct { peer }
    } else {
        SpaceKind::Group
    };
    // A template that names an auditor keeps the one the members already had.
    let auditor = source
        .auditor
        .filter(|auditor| template.policy.incident_auditor && participants.contains(auditor));
    (kind, auditor)
}

/// Plan the space the members of a contradicted one go on in.
pub(crate) fn plan_reinitialized(
    ctx: &mut Ctx<'_>,
    template: TemplateDocument,
    recovery: crate::RecoveryMembership,
) -> Result<ProposedSpace> {
    let source = load(ctx.tx, recovery.source)?.policy;
    let me = ctx.principal()?;
    let (kind, auditor) = recovery_kind(&source, &template, &recovery.participants, me);
    let mut plan = plan_space(ctx, template.clone(), kind, auditor)?;
    let root = plan.policy.capability_root;
    (plan.policy, plan.group) = recovery_policy(ctx, template, recovery, me, root)?;
    require_creator_floor(ctx, &plan.policy)?;
    plan.statement = Signed::sign(
        PolicyStatement {
            generation: Generation(1),
            space: plan.space,
            creator_device: ctx.inner.device,
            digest: policy_digest(&plan.policy)?,
        },
        ctx.inner.keys().signing(),
    )?;
    Ok(plan)
}

/// Whether an invitation into a planned recovery offers exactly the space its plan describes.
pub(crate) fn offers_recovery(
    ctx: &Ctx<'_>,
    invitation: &Invitation,
    template: &TemplateDocument,
    recovery: crate::RecoveryMembership,
) -> Result<bool> {
    let offered = &invitation.policy;
    let (mut policy, group) = recovery_policy(
        ctx,
        template.clone(),
        recovery,
        offered.creator,
        offered.capability_root,
    )?;
    let granted = expected_rights(&policy, invitation.invitee);
    policy.rights.entry(invitation.invitee).or_insert(granted);
    Ok(offered.creator == invitation.inviter && *offered == policy && invitation.group == group)
}

/// Create a planned space that is not used before the broker has it.
pub(crate) fn materialize_pending(ctx: &mut Ctx<'_>, planned: ProposedSpace) -> Result<()> {
    let space = materialize(ctx, planned)?;
    let mut record = load(ctx.tx, space)?;
    record.state = SpaceState::PendingPublication;
    store(ctx.tx, &record)
}

pub(crate) fn host_export_for(record: &SpaceRecord, principal: PrincipalId) -> Result<()> {
    if record.policy.policy.min_label == ConfidentialityLabel::HostConfidential
        || !record
            .policy
            .rules(principal)
            .is_some_and(|rules| rules.host_exports && !rules.revoked)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

pub(crate) fn host_export_gate(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<()> {
    host_export_for(record, ctx.principal()?)
}
