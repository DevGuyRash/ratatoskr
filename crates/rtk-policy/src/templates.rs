use crate::authority::Right;
use crate::enforcement::{normative_template_floor_rights, template_floor_right};
use crate::error::PolicyError;
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{
    Confidentiality, ConfidentialityLabel, ControllerSeparation, Discoverability, EnforcementClass,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Release-signer domain for built-in templates.
pub const RELEASE_TEMPLATE: StatementClass =
    StatementClass::new("ratatoskr.template.release", KeyClass::ReleaseSigner);
/// Org-publisher domain for org templates.
pub const ORG_TEMPLATE: StatementClass =
    StatementClass::new("ratatoskr.template.org", KeyClass::OrgRoot);

/// Built-in signed template names from §6.15.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpaceTemplate {
    Direct,
    Solo,
    Team,
    Swarm,
    Incident,
    Community,
    Forum,
    Announce,
    Paste,
}

impl SpaceTemplate {
    /// Reserved release names (§6.15).
    pub const ALL: [Self; 9] = [
        Self::Direct,
        Self::Solo,
        Self::Team,
        Self::Swarm,
        Self::Incident,
        Self::Community,
        Self::Forum,
        Self::Announce,
        Self::Paste,
    ];

    pub fn named(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|template| template.id() == id)
    }

    /// Stable capability-style template ID.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Direct => "template.direct",
            Self::Solo => "template.solo",
            Self::Team => "template.team",
            Self::Swarm => "template.swarm",
            Self::Incident => "template.incident",
            Self::Community => "template.community",
            Self::Forum => "template.forum",
            Self::Announce => "template.announce",
            Self::Paste => "template.paste",
        }
    }

    /// What the template is for, and what choosing it means (§6.15).
    pub const fn description(self) -> &'static str {
        match self {
            Self::Direct => "A sealed conversation locked to two principals.",
            Self::Solo => "A sealed note-to-self space for one principal's devices.",
            Self::Team => "A private, sealed, invite-only space without history for newcomers.",
            Self::Swarm => "A private, sealed space for agents, with roles, budgets and approvals.",
            Self::Incident => {
                "A private, sealed space with a retention floor for evidence and a declared auditor."
            }
            Self::Community => "A listed, sealed space joined on request, with reporting.",
            Self::Forum => {
                "A listed, transparent space joined on request: its host and moderators can read \
                 it, and the broker searches, ranks and moderates its posts and publishes them in \
                 a feed."
            }
            Self::Announce => {
                "A space in which only publishers send and members read and react. It is sealed \
                 unless created transparent. MLS cost grows with the number of readers: a very \
                 large readership is better served by a listed transparent space with a feed."
            }
            Self::Paste => {
                "A sealed note-to-self space for pastes. Nobody else can join. What you share from \
                 it leaves by a link: use `rtk paste` for one paste."
            }
        }
    }

    /// Built-in template policy before caller edits.
    pub fn policy(self) -> TemplatePolicy {
        let mut policy = match self {
            // A paste is a note to oneself that leaves by a link (§13.10).
            Self::Direct | Self::Solo | Self::Paste => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: true,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: ConfidentialityLabel::Sealed,
                ..Default::default()
            },
            Self::Team => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: true,
                expansion_hold: true,
                agents_only: false,
                anycast: true,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: ConfidentialityLabel::HostConfidential,
                ..Default::default()
            },
            Self::Swarm => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: false,
                expansion_hold: false,
                agents_only: true,
                anycast: true,
                approvals_on_e3: true,
                min_s2_enforcement: Some(EnforcementClass::X2),
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: ConfidentialityLabel::Sealed,
                ..Default::default()
            },
            Self::Incident => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: true,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: true,
                andon_pre_wired: true,
                min_label: ConfidentialityLabel::HostConfidential,
                ..Default::default()
            },
            Self::Community => TemplatePolicy {
                discoverability: Discoverability::Listed,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::RequestToJoin,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: true,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: ConfidentialityLabel::Sealed,
                ..Default::default()
            },
            Self::Forum => TemplatePolicy {
                discoverability: Discoverability::Listed,
                confidentiality: Confidentiality::Transparent,
                join_mode: rtk_proto::JoinMode::RequestToJoin,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: true,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: ConfidentialityLabel::Transparent,
                ..Default::default()
            },
            Self::Announce => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: true,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: true,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: ConfidentialityLabel::Sealed,
                ..Default::default()
            },
        };
        match self {
            Self::Swarm => {
                policy.swarm_budget = Some(1);
                policy.respond_only_when_addressed = true;
                policy.contained_secret_named_only = true;
            }
            Self::Incident => {
                policy.incident_retention_floor_days = Some(30);
            }
            Self::Community => {
                policy.community_reporting = true;
                policy.probationary_member_limit = Some(100);
            }
            Self::Forum => {
                policy.forum_search = true;
                policy.forum_feeds = true;
                policy.forum_reaction_ranking = true;
                policy.moderation = true;
            }
            Self::Announce => {
                policy.respond_only_when_addressed = true;
            }
            Self::Direct | Self::Solo | Self::Team | Self::Paste => {}
        }
        policy
    }
}

/// The full policy that a template preview displays before creation.
///
/// Whether webhooks are allowed came later. It is left out while they are, which is what a policy
/// without it meant, so an endpoint reads the policies it stored before, and their signatures hold
/// (§19).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct TemplatePolicy {
    /// Content kinds or request operations that need a new checkpoint exchange (§9.1).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub checkpoint_before: BTreeSet<String>,
    /// Whether recipients may register fixed-schema activity notices (§17.6).
    pub notify_allowed: bool,
    /// Time allowed for members to commit a self-removal (§12.9).
    #[serde(
        default = "default_leave_minutes",
        skip_serializing_if = "default_leave_window"
    )]
    pub leave_window_minutes: u16,
    /// Whether members may register ping, egress and ingest webhooks (§17.3). A member's own
    /// delivery webhook is its transport, and not the space's to refuse.
    #[serde(default = "allowed", skip_serializing_if = "is_allowed")]
    pub webhooks_allowed: bool,
    /// Only the main thread, with space-wide policy (§24 T30).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub single_thread: bool,
    /// Levels disabled for every creator, independent of role grants (§13.5).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disabled_link_levels: BTreeSet<rtk_types::LinkLevel>,
    /// §4.11. Exact public OpenPGP certificate required to vouch for a candidate's identity key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_certifier: Option<String>,
    pub discoverability: Discoverability,
    pub confidentiality: Confidentiality,
    pub join_mode: rtk_proto::JoinMode,
    pub history_none: bool,
    pub expansion_hold: bool,
    pub agents_only: bool,
    /// A message to a role wakes one claimant. Every space does this (§11.5), so it is shown and
    /// not chosen.
    pub anycast: bool,
    pub approvals_on_e3: bool,
    pub min_s2_enforcement: Option<EnforcementClass>,
    pub publishers_only: bool,
    pub incident_auditor: bool,
    pub andon_pre_wired: bool,
    pub min_label: ConfidentialityLabel,
    pub floor: TemplateFloor,
    /// Optional policy details shown by previews for specialized templates.
    /// `1` when a request to somebody else needs a budget claim. It is no amount: amounts are in
    /// the ledgers the claims name (§14.3), and another number is refused.
    #[serde(default)]
    pub swarm_budget: Option<u32>,
    #[serde(default)]
    pub respond_only_when_addressed: bool,
    #[serde(default)]
    pub contained_secret_named_only: bool,
    #[serde(default)]
    pub incident_retention_floor_days: Option<u32>,
    #[serde(default)]
    pub community_reporting: bool,
    #[serde(default)]
    pub probationary_member_limit: Option<u32>,
    #[serde(default)]
    pub forum_search: bool,
    #[serde(default)]
    pub forum_feeds: bool,
    #[serde(default)]
    pub forum_reaction_ranking: bool,
    #[serde(default)]
    pub moderation: bool,
}

fn default_leave_minutes() -> u16 {
    60
}
fn default_leave_window(value: &u16) -> bool {
    *value == default_leave_minutes()
}

impl TemplatePolicy {
    /// Bounds on the operations named by the checkpoint rule, for both the
    /// publisher's document and a member's edited policy.
    pub fn valid_checkpoint_names(&self) -> bool {
        self.checkpoint_before.len() <= 256
            && self.checkpoint_before.iter().all(|name| {
                !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_whitespace)
            })
    }

    /// A space commits departures within one minute to one day.
    pub fn leave_window(&self) -> Result<rtk_types::DurationMs, PolicyError> {
        if !(1..=1440).contains(&self.leave_window_minutes) {
            return Err(PolicyError::InvalidTemplate);
        }
        Ok(rtk_types::DurationMs::from_mins(u64::from(
            self.leave_window_minutes,
        )))
    }

    /// Nobody but its members can read a sealed space, so none has a feed (PC-71, §17.5).
    pub fn check_feed(&self) -> Result<(), PolicyError> {
        if self.confidentiality == Confidentiality::Sealed && self.forum_feeds {
            return Err(PolicyError::ProhibitedCombination(
                "PC-71".parse().map_err(|_| PolicyError::InvalidTemplate)?,
            ));
        }
        Ok(())
    }

    /// Set where the space stands on the two axes of §6.2, with everything that follows from it, so
    /// that a policy shown before creation says what the space will do: the broker searches and
    /// moderates what it can read, and it feeds and ranks a transparent space that is Listed
    /// (§6.9, §13.1, §17.5).
    pub fn set_axes(&mut self, confidentiality: Confidentiality, discoverability: Discoverability) {
        self.confidentiality = confidentiality;
        self.discoverability = discoverability;
        self.anycast = true;
        let readable = confidentiality == Confidentiality::Transparent;
        let public = readable && discoverability == Discoverability::Listed;
        self.forum_search = readable;
        self.moderation = readable;
        self.forum_feeds = public;
        self.forum_reaction_ranking = public;
        if readable {
            self.min_label = ConfidentialityLabel::Transparent;
        } else if self.min_label == ConfidentialityLabel::Transparent {
            self.min_label = ConfidentialityLabel::Sealed;
        }
    }
}

fn allowed() -> bool {
    true
}
fn is_allowed(value: &bool) -> bool {
    *value
}
impl Serialize for TemplatePolicy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}
impl<'de> Deserialize<'de> for TemplatePolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct Fields(#[serde(with = "TemplatePolicy")] TemplatePolicy);
        rtk_proto::compat::fields(deserializer).map(|Fields(policy)| policy)
    }
}

impl Default for TemplatePolicy {
    fn default() -> Self {
        Self {
            checkpoint_before: BTreeSet::new(),
            notify_allowed: true,
            leave_window_minutes: default_leave_minutes(),
            webhooks_allowed: true,
            single_thread: false,
            disabled_link_levels: BTreeSet::new(),
            admission_certifier: None,
            discoverability: Discoverability::Private,
            confidentiality: Confidentiality::Sealed,
            join_mode: rtk_proto::JoinMode::InviteOnly,
            history_none: false,
            expansion_hold: false,
            agents_only: false,
            anycast: true,
            approvals_on_e3: false,
            min_s2_enforcement: None,
            publishers_only: false,
            incident_auditor: false,
            andon_pre_wired: false,
            min_label: ConfidentialityLabel::Sealed,
            floor: TemplateFloor::default(),
            swarm_budget: None,
            respond_only_when_addressed: false,
            contained_secret_named_only: false,
            incident_retention_floor_days: None,
            community_reporting: false,
            probationary_member_limit: None,
            forum_search: false,
            forum_feeds: false,
            forum_reaction_ranking: false,
            moderation: false,
        }
    }
}

/// F1's controller/separation floor for built-in multi-party templates. A template never sets less.
/// A space may do without the separation, but not without the keys, by its own signed policy
/// ([`check`](Self::check)). The product floor, which nobody
/// can lower, is another rule: an approval that needs a human always needs a separated one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateFloor {
    /// Rights covered by the floor.
    pub rights: BTreeSet<Right>,
    /// Minimum controller key count.
    pub min_controller_keys: u8,
    /// Maximum enum value (CC-1 or CC-2) accepted.
    pub max_separation: ControllerSeparation,
}

impl TemplateFloor {
    /// Check the floor a space's own policy sets: it covers every right F1 names, and asks for the
    /// two controller keys. What is left to lower is the separation, which
    /// [`without_separation`](Self::without_separation) tells.
    pub fn check(&self) -> Result<(), PolicyError> {
        if self.min_controller_keys < 2 || !self.covers_every_right() {
            return Err(PolicyError::InvalidTemplate);
        }
        Ok(())
    }

    fn covers_every_right(&self) -> bool {
        normative_floor_rights()
            .iter()
            .all(|required| self.rights.iter().any(|granted| granted.covers(required)))
    }

    /// Whether a member may hold these rights although nothing separates its controller from it.
    pub fn without_separation(&self) -> bool {
        self.max_separation == ControllerSeparation::Cc3
    }

    /// Whether this asks for at least as much as `other`.
    pub fn is_at_least(&self, other: &Self) -> bool {
        self.min_controller_keys >= other.min_controller_keys
            && self.max_separation <= other.max_separation
    }
}

impl Default for TemplateFloor {
    fn default() -> Self {
        Self {
            rights: normative_floor_rights(),
            min_controller_keys: 2,
            max_separation: ControllerSeparation::Cc2,
        }
    }
}

/// A controller profile used when applying a high-authority role to a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerProfile {
    pub key_count: u8,
    pub separation: ControllerSeparation,
}

/// A signed template document. Release-signed built-ins and org-signed templates use the same
/// canonical policy bytes at verification time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateDocument {
    pub template: SpaceTemplate,
    /// Stable identity for an organization-owned template.
    #[serde(default)]
    pub custom_id: Option<String>,
    pub policy: TemplatePolicy,
    pub publisher: TemplatePublisher,
    /// A separate signature by the grantee's own org. The publisher does not
    /// decide who may apply its policy in another organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_grant: Option<rtk_proto::Signed<crate::ScopedGrant>>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// Template publisher class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TemplatePublisher {
    Release,
    Org(rtk_types::OrgId),
}

impl TemplateDocument {
    /// A built-in document of this release. It carries no signature of its own: the release
    /// signers sign the program that contains it (§7.8), and [`Self::is_builtin`] compares.
    pub fn builtin(template: SpaceTemplate) -> Self {
        Self {
            template,
            custom_id: None,
            policy: template.policy(),
            publisher: TemplatePublisher::Release,
            apply_grant: None,
            signature: Vec::new(),
        }
    }

    /// Whether this is exactly what this program was built with. Nothing else may go under the
    /// release's name without a release signer's own signature.
    pub fn is_builtin(&self) -> bool {
        self.publisher == TemplatePublisher::Release
            && self.custom_id.is_none()
            && self.apply_grant.is_none()
            && self.policy == self.template.policy()
    }

    /// The name of the signed document, distinct from its base policy.
    pub fn id(&self) -> &str {
        self.custom_id.as_deref().unwrap_or(self.template.id())
    }

    /// The home org's grant for an external publisher. Both roots and the
    /// grantee's identity come from the endpoint's current trust state.
    pub fn has_publisher_grant(
        &self,
        registry: &crate::OperationRegistry,
        now: Timestamp,
        principal: rtk_types::PrincipalId,
        home: rtk_types::OrgId,
        generation: u64,
        root: &VerifyingKey,
    ) -> bool {
        let TemplatePublisher::Org(publisher) = self.publisher else {
            return false;
        };
        self.apply_grant
            .as_ref()
            .and_then(|signed| signed.verify(root).ok())
            .is_some_and(|grant| {
                grant.right.as_str() == "template:apply"
                    && grant.target
                        == (crate::GrantTarget::TemplatePublisher {
                            issuer: home,
                            publisher,
                        })
                    && grant.authority_generation == rtk_types::Generation(generation)
                    && grant.active_for(registry, now, principal)
            })
    }

    /// Sign a template with its publisher's key. Release templates use a release signer; org
    /// templates use the org root.
    pub fn sign(mut self, key: &SigningKey) -> Result<Self, PolicyError> {
        self.signature.clear();
        let grant = self.apply_grant.take();
        let class = match self.publisher {
            TemplatePublisher::Release => RELEASE_TEMPLATE,
            TemplatePublisher::Org(_) => ORG_TEMPLATE,
        };
        let signature = key
            .sign(class, &self)
            .map_err(|_| PolicyError::SignatureInvalid)?;
        self.signature = signature.to_bytes().to_vec();
        self.apply_grant = grant;
        Ok(self)
    }

    /// Verify the publisher signature before applying or previewing the template.
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), PolicyError> {
        let bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| PolicyError::SignatureInvalid)?;
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        unsigned.apply_grant = None;
        let class = match self.publisher {
            TemplatePublisher::Release => RELEASE_TEMPLATE,
            TemplatePublisher::Org(_) => ORG_TEMPLATE,
        };
        key.verify(class, &unsigned, &Signature::from_bytes(&bytes))
            .map_err(|_| PolicyError::SignatureInvalid)
    }

    /// Validate the floor and policy shape before loading.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let named = match self.publisher {
            TemplatePublisher::Release => self.custom_id.is_none() && self.apply_grant.is_none(),
            TemplatePublisher::Org(_) => self.custom_id.as_deref().is_some_and(|id| {
                id.parse::<rtk_types::CapabilityId>().is_ok() && SpaceTemplate::named(id).is_none()
            }),
        };
        if !self.is_builtin() && self.signature.len() != 64 || !named {
            return Err(PolicyError::InvalidTemplate);
        }
        // Check the signed choices before a caller can replace the axes.
        // Locked spaces cannot be public and a sealed space has no feed.
        let locked = matches!(
            self.template,
            SpaceTemplate::Direct | SpaceTemplate::Solo | SpaceTemplate::Paste
        );
        let sealed = self.policy.confidentiality == Confidentiality::Sealed;
        if (locked && (!sealed || self.policy.discoverability != Discoverability::Private))
            || (sealed && self.policy.forum_feeds)
            || (!sealed && self.policy.min_label != ConfidentialityLabel::Transparent)
        {
            return Err(PolicyError::ProhibitedCombination(
                "PC-81".parse().map_err(|_| PolicyError::InvalidTemplate)?,
            ));
        }
        if self.policy.floor.without_separation() || !self.policy.valid_checkpoint_names() {
            return Err(PolicyError::InvalidTemplate);
        }
        self.policy.leave_window()?;
        self.policy.floor.check()
    }

    /// Verify and validate a document as one atomic load operation.
    pub fn load(&self, key: &VerifyingKey, _now: Timestamp) -> Result<Self, PolicyError> {
        self.verify(key)?;
        self.validate()?;
        Ok(self.clone())
    }

    /// Check whether a member may hold the selected rights in this template.
    pub fn permits_member_rights(
        &self,
        rights: &BTreeSet<Right>,
        controller: ControllerProfile,
    ) -> Result<(), PolicyError> {
        self.validate()?;
        if rights.iter().any(template_floor_right)
            && (controller.key_count < self.policy.floor.min_controller_keys
                || controller.separation > self.policy.floor.max_separation)
        {
            return Err(PolicyError::SeparationRequired);
        }
        Ok(())
    }

    /// Full policy and resulting label shown by `template.preview`.
    pub fn preview(&self) -> TemplatePreview {
        TemplatePreview {
            template: self.template,
            policy: self.policy.clone(),
            earned_label: self.policy.min_label,
        }
    }
}

/// Template preview output; it is also suitable as preflight data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePreview {
    pub template: SpaceTemplate,
    pub policy: TemplatePolicy,
    pub earned_label: ConfidentialityLabel,
}

/// Verify a template floor for a named set of rights.
pub fn validate_template_floor(
    template: SpaceTemplate,
    rights: &BTreeSet<Right>,
    controller: ControllerProfile,
) -> Result<(), PolicyError> {
    let document = TemplateDocument::builtin(template);
    // Keep the rule registry in one place while allowing an org to raise the floor.
    if rights.iter().any(template_floor_right)
        && (controller.key_count < document.policy.floor.min_controller_keys
            || controller.separation > document.policy.floor.max_separation)
    {
        return Err(PolicyError::SeparationRequired);
    }
    Ok(())
}

fn normative_floor_rights() -> BTreeSet<Right> {
    normative_template_floor_rights().collect()
}
