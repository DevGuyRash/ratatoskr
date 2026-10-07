use crate::authority::Right;
use crate::error::PolicyError;
use rtk_types::{DurationMs, E3Stance, EffectClass, OpClass};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A registry entry for one typed operation (§6.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationDescriptor {
    /// Stable operation name, including a namespace for extension operations.
    pub op_name: String,
    /// Identifier of the argument schema.
    pub args_schema_id: String,
    /// Rights that must all be present.
    pub required_rights: BTreeSet<Right>,
    /// Coarse operation class shown in the public header.
    pub op_class: OpClass,
    /// Effect guarantee.
    pub effect_class: EffectClass,
    /// E3 retry stance; at-most-once is the default.
    pub e3_stance: E3Stance,
    /// Whether a named approval is required.
    pub approval_required: bool,
    /// Whether the approval must be completed through a human ceremony.
    pub ceremony_required: bool,
    /// Whether recipient consent is bypassed for a governance/safety control.
    pub consent_exempt: bool,
    /// E2 external retention window used by reconciliation.
    #[serde(default)]
    pub external_retention_window: Option<DurationMs>,
}

impl OperationDescriptor {
    /// Construct a descriptor. Empty operation names and schemas are rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        op_name: impl Into<String>,
        args_schema_id: impl Into<String>,
        required_rights: impl IntoIterator<Item = Right>,
        op_class: OpClass,
        effect_class: EffectClass,
        e3_stance: E3Stance,
        approval_required: bool,
        ceremony_required: bool,
    ) -> Result<Self, PolicyError> {
        let op_name = op_name.into();
        let args_schema_id = args_schema_id.into();
        if op_name.trim().is_empty() || args_schema_id.trim().is_empty() {
            return Err(PolicyError::InvalidOperation);
        }
        let e3_stance = if effect_class == EffectClass::E3 {
            e3_stance
        } else {
            E3Stance::AtMostOnce
        };
        Ok(Self {
            op_name,
            args_schema_id,
            required_rights: required_rights.into_iter().collect(),
            op_class,
            effect_class,
            e3_stance,
            approval_required,
            ceremony_required,
            consent_exempt: false,
            external_retention_window: None,
        })
    }
}

/// A bounded argument schema. The full schema language lives at the API surface; policy keeps a
/// small deterministic check so a malformed request cannot be authorized by registry lookup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgsSchema {
    /// Stable schema ID.
    pub id: String,
}

impl ArgsSchema {
    /// A schema accepting any bounded canonical argument bytes.
    pub fn any(id: impl Into<String>) -> Self {
        Self { id: id.into() }
    }
}

/// Maximum canonical argument encoding accepted before the owning API decodes typed arguments.
pub const MAX_OPERATION_ARGS: usize = 64 * 1024;

/// The operation registry. Core operations are present by default; an undeclared external op is
/// resolved to E3 at-most-once, which is the safe default required by §10.2.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRegistry {
    descriptors: BTreeMap<String, OperationDescriptor>,
}

impl OperationRegistry {
    /// Construct the registry with all core operations named by the specifications.
    pub fn core() -> Self {
        let mut registry = Self::default();
        for descriptor in core_descriptors() {
            registry
                .descriptors
                .insert(descriptor.op_name.clone(), descriptor);
        }
        registry
    }

    /// Register or replace a namespaced extension operation. Core names may not be replaced by an
    /// extension caller through this method.
    pub fn register(
        &mut self,
        descriptor: OperationDescriptor,
        schema: ArgsSchema,
    ) -> Result<(), PolicyError> {
        if self.descriptors.contains_key(&descriptor.op_name) || !descriptor.op_name.contains('.') {
            return Err(PolicyError::PolicyDenied);
        }
        if schema.id != descriptor.args_schema_id || schema.id.is_empty() {
            return Err(PolicyError::InvalidOperation);
        }
        self.descriptors
            .insert(descriptor.op_name.clone(), descriptor);
        Ok(())
    }

    /// Look up a descriptor, applying the undeclared-external E3 default.
    pub fn resolve(&self, op: &str) -> OperationDescriptor {
        self.descriptors
            .get(op)
            .cloned()
            .unwrap_or_else(|| OperationDescriptor {
                op_name: op.to_owned(),
                args_schema_id: "external.any".to_owned(),
                required_rights: [Right::literal(op)].into_iter().collect(),
                op_class: OpClass::Act,
                effect_class: EffectClass::E3,
                e3_stance: E3Stance::AtMostOnce,
                approval_required: false,
                ceremony_required: false,
                consent_exempt: false,
                external_retention_window: None,
            })
    }

    /// Validate operation arguments against its registered schema.
    pub fn validate_args(
        &self,
        _descriptor: &OperationDescriptor,
        args: &[u8],
    ) -> Result<(), PolicyError> {
        let _ = self;
        if args.len() <= MAX_OPERATION_ARGS {
            Ok(())
        } else {
            Err(PolicyError::InvalidOperation)
        }
    }

    /// Whether a right is required by an operation whose effect class has the one-hour bound.
    /// Unknown namespaced operations are E3 by default, so their operation right is sensitive too.
    pub(crate) fn right_requires_sensitive_lifetime(right: &Right) -> bool {
        let value = right.as_str();
        value == "webhook:register"
            || value.starts_with("webhook:register:")
            || core_descriptors().iter().any(|descriptor| {
                descriptor.effect_class != EffectClass::E1
                    && descriptor
                        .required_rights
                        .iter()
                        .any(|required| right.covers(required) || required.covers(right))
            })
            || (!value.is_empty() && value.contains('.'))
    }

    /// All registered descriptors in stable order.
    pub fn descriptors(&self) -> impl Iterator<Item = &OperationDescriptor> {
        self.descriptors.values()
    }

    /// Whether a name is explicitly declared.
    pub fn contains(&self, op: &str) -> bool {
        self.descriptors.contains_key(op)
    }
}

fn rights(values: &[&str]) -> BTreeSet<Right> {
    values.iter().map(|v| Right::literal(v)).collect()
}

fn descriptor(
    op: &str,
    rights_: &[&str],
    class: OpClass,
    effect: EffectClass,
    approval: bool,
    ceremony: bool,
) -> OperationDescriptor {
    OperationDescriptor {
        op_name: op.to_owned(),
        args_schema_id: format!("core.{op}"),
        required_rights: rights(rights_),
        op_class: class,
        effect_class: effect,
        e3_stance: E3Stance::AtMostOnce,
        approval_required: approval,
        ceremony_required: ceremony,
        consent_exempt: matches!(op, "andon" | "cancel" | "revoke" | "remove"),
        external_retention_window: (effect == EffectClass::E2).then_some(DurationMs::from_days(30)),
    }
}

fn core_descriptors() -> Vec<OperationDescriptor> {
    let mut out = vec![
        descriptor(
            "send",
            &["send"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "wake",
            &["wake:normal"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "wake:interrupt",
            &["wake:interrupt", "interrupt"],
            OpClass::Control,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "claim",
            &["claim"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "spend",
            &["spend"],
            OpClass::Spend,
            EffectClass::E2,
            true,
            false,
        ),
        descriptor(
            "secret.use",
            &["secret:use"],
            OpClass::Act,
            EffectClass::E2,
            false,
            false,
        ),
        descriptor(
            "secret.relay",
            &["secret:share"],
            OpClass::Act,
            EffectClass::E2,
            false,
            false,
        ),
        descriptor(
            "declassify",
            &["declassify"],
            OpClass::Act,
            EffectClass::E2,
            true,
            true,
        ),
        descriptor(
            "invite",
            &["invite"],
            OpClass::Membership,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "admit",
            &["admit"],
            OpClass::Membership,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "role:create",
            &["role:create"],
            OpClass::Membership,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "role:edit",
            &["role:edit"],
            OpClass::Membership,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "authority:replace",
            &["role:edit"],
            OpClass::Membership,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "grant:issue",
            &["grant:issue"],
            OpClass::Membership,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "delegate:spawn",
            &["delegate:spawn"],
            OpClass::Membership,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "delegate:teardown",
            &["delegate:teardown"],
            OpClass::Control,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "consent:narrow",
            &["consent:narrow"],
            OpClass::Control,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "consent:loosen",
            &["consent:loosen"],
            OpClass::Control,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "consent:replace",
            &["consent:replace"],
            OpClass::Control,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "derivative-relax",
            &["consent:loosen"],
            OpClass::Control,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "controller:change",
            &["controller:change"],
            OpClass::Membership,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "list",
            &["list"],
            OpClass::Membership,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "join.request",
            &["send"],
            OpClass::Membership,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "join.approve",
            &["admit"],
            OpClass::Membership,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "introduction.send",
            &["send"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "approval.sign",
            &["approval:sign"],
            OpClass::Control,
            EffectClass::E1,
            false,
            true,
        ),
        descriptor(
            "approval.verify_and_consume",
            &["approval:verify"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "reaction.send",
            &["read"],
            OpClass::Inform,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "progress.send",
            &["read"],
            OpClass::Inform,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "notice:post",
            &["notice:post"],
            OpClass::Control,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "andon",
            &["space:admin"],
            OpClass::Control,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "cancel",
            &["space:admin"],
            OpClass::Control,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "bridge:attach",
            &["bridge:attach"],
            OpClass::Membership,
            EffectClass::E3,
            true,
            true,
        ),
        descriptor(
            "webhook:register",
            &["webhook:register"],
            OpClass::Membership,
            EffectClass::E3,
            true,
            true,
        ),
        descriptor(
            "call:start",
            &["call:start"],
            OpClass::Act,
            EffectClass::E3,
            false,
            false,
        ),
        descriptor(
            "call:join",
            &["call:join"],
            OpClass::Act,
            EffectClass::E3,
            false,
            false,
        ),
        descriptor(
            "template:apply",
            &["template:apply"],
            OpClass::Membership,
            EffectClass::E1,
            true,
            true,
        ),
        descriptor(
            "fork",
            &["declassify"],
            OpClass::Act,
            EffectClass::E2,
            true,
            true,
        ),
        descriptor(
            "cross-post",
            &["declassify"],
            OpClass::Act,
            EffectClass::E2,
            true,
            true,
        ),
        descriptor(
            "summary",
            &["send"],
            OpClass::Inform,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "floor.request",
            &["send"],
            OpClass::Control,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "quorum-wake",
            &["wake:multicast"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "commit-reveal",
            &["send"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "anycast.claim",
            &["claim"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "workflow.define",
            &["request:root"],
            OpClass::Act,
            EffectClass::E1,
            true,
            false,
        ),
        descriptor(
            "announce.post",
            &["send"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "announce.react",
            &["read"],
            OpClass::Inform,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "wait-for",
            &["send"],
            OpClass::Inform,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "link:create:L0",
            &["link:create:L0"],
            OpClass::Membership,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "link:create:L1",
            &["link:create:L1", "declassify"],
            OpClass::Membership,
            EffectClass::E2,
            true,
            true,
        ),
        descriptor(
            "link:create:L2",
            &["link:create:L2", "declassify"],
            OpClass::Membership,
            EffectClass::E2,
            true,
            true,
        ),
        descriptor(
            "link:create:L3",
            &["link:create:L3", "declassify"],
            OpClass::Membership,
            EffectClass::E3,
            true,
            true,
        ),
        descriptor(
            "link:view",
            &["link:view"],
            OpClass::Inform,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "link:post",
            &["link:post"],
            OpClass::Act,
            EffectClass::E1,
            false,
            false,
        ),
        descriptor(
            "link:join-guest",
            &["link:join-guest"],
            OpClass::Membership,
            EffectClass::E1,
            false,
            true,
        ),
        descriptor(
            "link:enroll",
            &["link:enroll"],
            OpClass::Membership,
            EffectClass::E1,
            false,
            true,
        ),
    ];
    for descriptor in &mut out {
        if descriptor.effect_class == EffectClass::E3 {
            descriptor.e3_stance = E3Stance::AtMostOnce;
        }
    }
    out
}
