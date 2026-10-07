use crate::authority::Right;
use crate::enforcement::template_floor_right;
use crate::error::PolicyError;
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{Confidentiality, ControllerSeparation, Discoverability, EnforcementClass};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Release-signer domain for built-in templates.
pub const RELEASE_TEMPLATE: StatementClass =
    StatementClass::new("ratatoskr.template.release", KeyClass::ReleaseSigner);
/// Org-publisher domain for org templates.
pub const ORG_TEMPLATE: StatementClass =
    StatementClass::new("ratatoskr.template.org", KeyClass::Controller);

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

    /// Built-in template policy before caller edits.
    pub fn policy(self) -> TemplatePolicy {
        match self {
            Self::Direct | Self::Solo => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: false,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: "sealed".to_owned(),
                floor: TemplateFloor::default(),
            },
            Self::Team => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: true,
                expansion_hold: true,
                agents_only: false,
                anycast: false,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: "host-confidential".to_owned(),
                floor: TemplateFloor::default(),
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
                min_label: "sealed".to_owned(),
                floor: TemplateFloor::default(),
            },
            Self::Incident => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: false,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: true,
                andon_pre_wired: true,
                min_label: "host-confidential".to_owned(),
                floor: TemplateFloor::default(),
            },
            Self::Community => TemplatePolicy {
                discoverability: Discoverability::Listed,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::RequestToJoin,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: false,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: "sealed".to_owned(),
                floor: TemplateFloor::default(),
            },
            Self::Forum => TemplatePolicy {
                discoverability: Discoverability::Listed,
                confidentiality: Confidentiality::Transparent,
                join_mode: rtk_proto::JoinMode::RequestToJoin,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: false,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: "transparent".to_owned(),
                floor: TemplateFloor::default(),
            },
            Self::Announce => TemplatePolicy {
                discoverability: Discoverability::Private,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: false,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: true,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: "sealed".to_owned(),
                floor: TemplateFloor::default(),
            },
            Self::Paste => TemplatePolicy {
                discoverability: Discoverability::Unlisted,
                confidentiality: Confidentiality::Sealed,
                join_mode: rtk_proto::JoinMode::InviteOnly,
                history_none: false,
                expansion_hold: false,
                agents_only: false,
                anycast: false,
                approvals_on_e3: false,
                min_s2_enforcement: None,
                publishers_only: false,
                incident_auditor: false,
                andon_pre_wired: false,
                min_label: "sealed".to_owned(),
                floor: TemplateFloor::default(),
            },
        }
    }
}

/// The full policy that a template preview displays before creation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePolicy {
    pub discoverability: Discoverability,
    pub confidentiality: Confidentiality,
    pub join_mode: rtk_proto::JoinMode,
    pub history_none: bool,
    pub expansion_hold: bool,
    pub agents_only: bool,
    pub anycast: bool,
    pub approvals_on_e3: bool,
    pub min_s2_enforcement: Option<EnforcementClass>,
    pub publishers_only: bool,
    pub incident_auditor: bool,
    pub andon_pre_wired: bool,
    pub min_label: String,
    pub floor: TemplateFloor,
}

/// F1's controller/separation floor for built-in multi-party templates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateFloor {
    /// Rights covered by the floor.
    pub rights: BTreeSet<Right>,
    /// Minimum controller key count.
    pub min_controller_keys: u8,
    /// Maximum enum value (CC-1 or CC-2) accepted.
    pub max_separation: ControllerSeparation,
}

impl Default for TemplateFloor {
    fn default() -> Self {
        Self {
            rights: [
                "invite",
                "admit",
                "declassify",
                "spend",
                "secret:share",
                "bridge:attach",
                "webhook:register",
                "link:create:L1",
                "link:create:L2",
                "link:create:L3",
                "role:create",
                "role:edit",
                "space:admin",
            ]
            .into_iter()
            .map(Right::from)
            .collect(),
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
    pub policy: TemplatePolicy,
    pub publisher: TemplatePublisher,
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
    /// Build a built-in document from the release's policy.
    pub fn builtin(template: SpaceTemplate) -> Self {
        Self {
            template,
            policy: template.policy(),
            publisher: TemplatePublisher::Release,
            signature: Vec::new(),
        }
    }

    /// Sign a template with its publisher's key. Release templates use a release signer; org
    /// templates use a controller key.
    pub fn sign(mut self, key: &SigningKey) -> Result<Self, PolicyError> {
        self.signature.clear();
        let class = match self.publisher {
            TemplatePublisher::Release => RELEASE_TEMPLATE,
            TemplatePublisher::Org(_) => ORG_TEMPLATE,
        };
        let signature = key
            .sign(class, &self)
            .map_err(|_| PolicyError::SignatureInvalid)?;
        self.signature = signature.to_bytes().to_vec();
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
        let class = match self.publisher {
            TemplatePublisher::Release => RELEASE_TEMPLATE,
            TemplatePublisher::Org(_) => ORG_TEMPLATE,
        };
        key.verify(class, &unsigned, &Signature::from_bytes(&bytes))
            .map_err(|_| PolicyError::SignatureInvalid)
    }

    /// Validate the floor and policy shape before loading.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.signature.len() != 64 || self.policy.min_label.trim().is_empty() {
            return Err(PolicyError::InvalidTemplate);
        }
        if self.policy.floor.min_controller_keys < 2
            || self.policy.floor.max_separation > ControllerSeparation::Cc2
        {
            return Err(PolicyError::InvalidTemplate);
        }
        Ok(())
    }

    /// Check whether a member may hold the selected rights in this template.
    pub fn permits_member_rights(
        &self,
        rights: &BTreeSet<Right>,
        controller: ControllerProfile,
    ) -> Result<(), PolicyError> {
        self.validate()?;
        if self
            .policy
            .floor
            .rights
            .intersection(rights)
            .next()
            .is_some()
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
            earned_label: self.policy.min_label.clone(),
        }
    }
}

/// Template preview output; it is also suitable as preflight data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplatePreview {
    pub template: SpaceTemplate,
    pub policy: TemplatePolicy,
    pub earned_label: String,
}

/// Verify a template floor for a named set of rights.
pub fn validate_template_floor(
    template: SpaceTemplate,
    rights: &BTreeSet<Right>,
    controller: ControllerProfile,
) -> Result<(), PolicyError> {
    let document = TemplateDocument::builtin(template);
    // Keep the rule registry in one place while allowing an org to raise the floor.
    let floor_rights: BTreeSet<_> = rights
        .iter()
        .filter(|right| template_floor_right(right))
        .cloned()
        .collect();
    if floor_rights
        .intersection(&document.policy.floor.rights)
        .next()
        .is_some()
        && (controller.key_count < document.policy.floor.min_controller_keys
            || controller.separation > document.policy.floor.max_separation)
    {
        return Err(PolicyError::SeparationRequired);
    }
    Ok(())
}
