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
    /// The JSON schema an extension's module declares for its arguments (§6.4). Requests whose
    /// arguments don't match it are refused before the operation is authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_schema: Option<String>,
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
    /// The provisioned adapter declares both durable keys and lookup (§10.2).
    /// A retention interval alone establishes neither.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keyed_lookup: bool,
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
            arguments_schema: None,
            required_rights: required_rights.into_iter().collect(),
            op_class,
            effect_class,
            e3_stance,
            approval_required,
            ceremony_required,
            consent_exempt: false,
            external_retention_window: None,
            keyed_lookup: false,
        })
    }

    /// This descriptor read for a join or enrollment link (§13.8). Such a link discloses nothing
    /// of its space and lets somebody in, so creating one asks for `invite` where the creation
    /// of a snapshot link asks for `declassify`.
    #[must_use]
    pub fn admitting(mut self) -> Self {
        self.required_rights
            .retain(|right| right.as_str() != "declassify");
        self.required_rights.insert(Right::literal("invite"));
        self
    }
}

/// Maximum canonical argument encoding accepted before the owning API decodes typed arguments.
pub const MAX_OPERATION_ARGS: usize = 64 * 1024;

/// The operation registry. Core operations are present by default; an undeclared external op is
/// resolved to E3 at-most-once, which is the safe default required by §10.2.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRegistry {
    descriptors: BTreeMap<String, OperationDescriptor>,
    /// The message kinds declared by the extensions of this endpoint (§6.1).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    kinds: BTreeSet<rtk_types::ExtensionKind>,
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

    /// Register a new namespaced extension operation. Core names may not be replaced by an
    /// extension caller through this method.
    pub fn register(&mut self, descriptor: OperationDescriptor) -> Result<(), PolicyError> {
        if self.descriptors.contains_key(&descriptor.op_name) || !descriptor.op_name.contains('.') {
            return Err(PolicyError::PolicyDenied);
        }
        if descriptor.op_name.trim().is_empty() || descriptor.args_schema_id.trim().is_empty() {
            return Err(PolicyError::InvalidOperation);
        }
        self.descriptors
            .insert(descriptor.op_name.clone(), descriptor);
        Ok(())
    }

    /// Declare a message kind an extension of this endpoint may send (§6.1).
    pub fn declare_kind(&mut self, kind: rtk_types::ExtensionKind) {
        self.kinds.insert(kind);
    }

    /// Whether `kind` is declared here.
    pub fn declares_kind(&self, kind: &rtk_types::ExtensionKind) -> bool {
        self.kinds.contains(kind)
    }

    /// Read the link creation `op` as [`OperationDescriptor::admitting`] does, for a check of an
    /// operation that admits. No other operation changes.
    pub fn admit_by_link(&mut self, op: &str) {
        if op.starts_with("link:create:")
            && let Some(descriptor) = self.descriptors.remove(op)
        {
            self.descriptors
                .insert(op.to_owned(), descriptor.admitting());
        }
    }

    /// Look up a descriptor, applying the undeclared-external E3 default.
    pub fn resolve(&self, op: &str) -> OperationDescriptor {
        self.descriptors
            .get(op)
            .cloned()
            .unwrap_or_else(|| OperationDescriptor {
                op_name: op.to_owned(),
                args_schema_id: "external.any".to_owned(),
                arguments_schema: None,
                required_rights: [
                    Right::new(op).unwrap_or_else(|_| Right::literal("invalid-operation"))
                ]
                .into_iter()
                .collect(),
                op_class: OpClass::Act,
                effect_class: EffectClass::E3,
                e3_stance: E3Stance::AtMostOnce,
                approval_required: false,
                ceremony_required: false,
                consent_exempt: false,
                external_retention_window: None,
                keyed_lookup: false,
            })
    }

    /// Whether any operation authorized by this right has the one-hour bound (§3.9).
    pub(crate) fn right_requires_sensitive_lifetime(&self, right: &Right) -> bool {
        if ["invite", "admit"]
            .iter()
            .any(|name| right.covers(&Right::literal(name)))
        {
            return true;
        }
        let mut known = false;
        for descriptor in self.descriptors() {
            if descriptor
                .required_rights
                .iter()
                .any(|required| right.covers(required) || required.covers(right))
            {
                known = true;
                if descriptor.effect_class != EffectClass::E1 {
                    return true;
                }
            }
        }
        // An undeclared operation is E3 regardless of the spelling of its right.
        !known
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
        arguments_schema: None,
        required_rights: rights(rights_),
        op_class: class,
        effect_class: effect,
        e3_stance: E3Stance::AtMostOnce,
        approval_required: approval,
        ceremony_required: ceremony,
        consent_exempt: matches!(op, "andon" | "cancel" | "revoke" | "remove"),
        keyed_lookup: false,
        external_retention_window: (effect == EffectClass::E2).then_some(DurationMs::from_days(30)),
    }
}

struct CoreSpec {
    op: &'static str,
    rights: &'static [&'static str],
    class: OpClass,
    effect: EffectClass,
    approval: bool,
    ceremony: bool,
}

const CORE_SPECS: &[CoreSpec] = &[
    CoreSpec {
        op: "ext:grant:metadata",
        rights: &["ext:grant:metadata"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "ext:grant:plaintext",
        rights: &["ext:grant:plaintext"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "ext:grant:output",
        rights: &["ext:grant:output"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "ext:grant:log",
        rights: &["ext:grant:log"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "ext:grant:state",
        rights: &["ext:grant:state"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "ext:grant:resources",
        rights: &["ext:grant:resources"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "ext:grant:timer",
        rights: &["ext:grant:timer"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "ext:grant:network",
        rights: &["ext:grant:network"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "send",
        rights: &["send"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "wake",
        rights: &["wake:normal"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "wake:interrupt",
        rights: &["wake:interrupt", "interrupt"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "claim",
        rights: &["claim"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "spend",
        rights: &["spend"],
        class: OpClass::Spend,
        effect: EffectClass::E2,
        approval: true,
        ceremony: false,
    },
    // §10.2: only external uses submit this operation. No adapter promises
    // both durable keys and outcome lookup for the whole retry horizon.
    CoreSpec {
        op: "secret.use",
        rights: &["secret:use"],
        class: OpClass::Act,
        effect: EffectClass::E3,
        approval: false,
        ceremony: false,
    },
    // §10.6: creating a secret by `exchange` is an E3 effect under the creator's
    // `secret:create` right; the effect identity is the creation request's.
    CoreSpec {
        op: "secret.create",
        rights: &["secret:create"],
        class: OpClass::Act,
        effect: EffectClass::E3,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "secret.relay",
        rights: &["secret:share"],
        class: OpClass::Act,
        effect: EffectClass::E2,
        approval: false,
        ceremony: false,
    },
    // §6.9: only where the secret's policy names who approves.
    CoreSpec {
        op: "secret:relay-approval",
        rights: &["secret:share"],
        class: OpClass::Act,
        effect: EffectClass::E2,
        approval: true,
        ceremony: true,
    },
    // §7.11: the second signature under a large top-up of uses.
    CoreSpec {
        op: "secret:top-up-approval",
        rights: &["secret:share"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    // §7.11 ORP (b): one request, made with a secret, that changes who may do what.
    CoreSpec {
        op: "secret:change-approval",
        rights: &["secret:use"],
        class: OpClass::Act,
        effect: EffectClass::E3,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "declassify",
        rights: &["declassify"],
        class: OpClass::Act,
        effect: EffectClass::E2,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "invite",
        rights: &["invite"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "admit",
        rights: &["admit"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "role:create",
        rights: &["role:create"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "role:edit",
        rights: &["role:edit"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "authority:replace",
        rights: &["role:edit"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "grant:issue",
        rights: &["grant:issue"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "delegate:spawn",
        rights: &["delegate:spawn"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "delegate:teardown",
        rights: &["delegate:teardown"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "consent:narrow",
        rights: &["consent:narrow"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "consent:loosen",
        rights: &["consent:loosen"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "consent:replace",
        rights: &["consent:replace"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "derivative-relax",
        rights: &["consent:loosen"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "controller:change",
        rights: &["controller:change"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "list",
        rights: &["list"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "join.request",
        rights: &["send"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "join.approve",
        rights: &["admit"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "introduction.send",
        rights: &["send"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "approval.sign",
        rights: &["approval:sign"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: false,
        ceremony: true,
    },
    CoreSpec {
        op: "approval.verify_and_consume",
        rights: &["approval:verify"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "reaction.send",
        rights: &["read"],
        class: OpClass::Inform,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "progress.send",
        rights: &["read"],
        class: OpClass::Inform,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "notice:post",
        rights: &["notice:post"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "andon",
        rights: &["space:admin"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "cancel",
        rights: &["space:admin"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "bridge:attach",
        rights: &["bridge:attach"],
        class: OpClass::Membership,
        effect: EffectClass::E3,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "webhook:register",
        rights: &["webhook:register"],
        class: OpClass::Membership,
        effect: EffectClass::E3,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "call:start",
        rights: &["call:start"],
        class: OpClass::Act,
        effect: EffectClass::E3,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "call:join",
        rights: &["call:join"],
        class: OpClass::Act,
        effect: EffectClass::E3,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "template:apply",
        rights: &["template:apply"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "fork",
        rights: &["declassify"],
        class: OpClass::Act,
        effect: EffectClass::E2,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "cross-post",
        rights: &["declassify"],
        class: OpClass::Act,
        effect: EffectClass::E2,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "summary",
        rights: &["send"],
        class: OpClass::Inform,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "floor.request",
        rights: &["send"],
        class: OpClass::Control,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "quorum-wake",
        rights: &["wake:multicast"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "commit-reveal",
        rights: &["send"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "anycast.claim",
        rights: &["claim"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "workflow.define",
        rights: &["request:root"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: true,
        ceremony: false,
    },
    CoreSpec {
        op: "announce.post",
        rights: &["send"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "announce.react",
        rights: &["read"],
        class: OpClass::Inform,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "wait-for",
        rights: &["send"],
        class: OpClass::Inform,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "link:create:L0",
        rights: &["link:create:L0"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "link:create:L1",
        rights: &["link:create:L1", "declassify"],
        class: OpClass::Membership,
        effect: EffectClass::E2,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "link:create:L2",
        rights: &["link:create:L2", "declassify"],
        class: OpClass::Membership,
        effect: EffectClass::E2,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "link:create:L3",
        rights: &["link:create:L3", "declassify"],
        class: OpClass::Membership,
        effect: EffectClass::E3,
        approval: true,
        ceremony: true,
    },
    CoreSpec {
        op: "link:view",
        rights: &["link:view"],
        class: OpClass::Inform,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "link:post",
        rights: &["link:post"],
        class: OpClass::Act,
        effect: EffectClass::E1,
        approval: false,
        ceremony: false,
    },
    CoreSpec {
        op: "link:join-guest",
        rights: &["link:join-guest"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: false,
        ceremony: true,
    },
    CoreSpec {
        op: "link:enroll",
        rights: &["link:enroll"],
        class: OpClass::Membership,
        effect: EffectClass::E1,
        approval: false,
        ceremony: true,
    },
];

fn core_descriptors() -> Vec<OperationDescriptor> {
    CORE_SPECS
        .iter()
        .map(|spec| {
            descriptor(
                spec.op,
                spec.rights,
                spec.class,
                spec.effect,
                spec.approval,
                spec.ceremony,
            )
        })
        .collect()
}
