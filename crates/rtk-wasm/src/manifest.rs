use crate::{Error, Invalid, Result};
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey, sha256};
use rtk_types::{
    DurationMs, E3Stance, EffectClass, ExtensionKind, Generation, OpClass, Outcome, PrincipalId,
    RegistrationId, RequestId, SecretHandleId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_MODULE_BYTES: usize = 512 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MODULE_STATEMENT: StatementClass =
    StatementClass::new("ratatoskr.extension.module/1", KeyClass::ReleaseSigner);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    Broker,
    Endpoint,
}

/// Host privileges, distinct from wire negotiation IDs in `rtk_types::capabilities`.
/// Shared-storage and arbitrary WASI imports are deliberately not provided.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Capability {
    Metadata,
    Plaintext,
    Output,
    Log,
    State,
    Resources,
    Timer,
    Network {
        origin: String,
    },
    SecretUse {
        handle: SecretHandleId,
        use_name: String,
    },
}

/// Complete §6.4 descriptor for the policy/surface registry. The policy crate is the
/// authority for argument-schema evaluation and request authorization, before dispatch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationDescriptor {
    pub name: ExtensionKind,
    pub export: String,
    pub arguments_schema: String,
    pub required_rights: BTreeSet<String>,
    pub op_class: OpClass,
    pub effect_class: Option<EffectClass>,
    pub e3_stance: E3Stance,
    pub duplicate_tolerant: bool,
    pub external_retention: Option<DurationMs>,
    /// Where an E2 operation's outcome is looked up by its idempotency key (§10.2): `GET` of this
    /// prefix with the key appended answers 200 when the key was acted on and 404 when it was
    /// not. The operation's effects go to this origin and no other, so that the system that is
    /// asked is the system that was called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_lookup: Option<String>,
    pub approval_required: bool,
    pub human_ceremony: bool,
    /// The operation's completion contract (§10.2, §16.4, §17.3): the 2xx statuses of its
    /// external effect's response that mean the effect was done. Any other 2xx says only that
    /// the sink accepted the request, so the effect's outcome stays unknown for its reconciler.
    /// Empty: no response establishes completion.
    pub completion: BTreeSet<u16>,
}
impl OperationDescriptor {
    /// §10.2's conservative default for undeclared external operations.
    pub fn effective_class(&self) -> EffectClass {
        self.effect_class.unwrap_or(EffectClass::E3)
    }
    pub fn effective_stance(&self) -> E3Stance {
        if self.effect_class.is_none() {
            E3Stance::AtMostOnce
        } else {
            self.e3_stance
        }
    }
}

/// How often one guest call may send an E2 effect: once, and once more under the same key when
/// the lookup answers that the first was never acted on.
pub const E2_SENDS: u32 = 2;
/// Every request one guest call of an E2 effect can cause: its sends, a lookup after each, and one
/// before the first where an earlier invocation of the same request had begun the effect. The
/// guest's budget is charged for all of them beforehand (§16.3).
pub(crate) const E2_LOOKUPS: u32 = E2_SENDS + 1;

/// The origin of an outcome-lookup prefix, if a key can be appended to it.
pub fn lookup_origin(prefix: &str) -> Option<String> {
    let key = "0".repeat(64);
    let destination = rtk_net::Destination::parse(&format!("{prefix}{key}")).ok()?;
    let origin = destination.origin().as_str();
    // The key belongs to the path or the query, never to the host.
    (destination.protocol() == rtk_net::Protocol::Https
        && prefix.len() > origin.len()
        && destination.url().ends_with(&key))
    .then(|| origin.to_owned())
}

/// State is an opaque, bounded blob. `migrate` must validate this schema and return
/// zero on acceptance; `export_state` and `health_check` also return zero on success.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSchema {
    pub name: ExtensionKind,
    pub max_bytes: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub namespace: String,
    pub side: Side,
    pub capabilities: BTreeSet<Capability>,
    pub kinds: BTreeSet<ExtensionKind>,
    pub operations: Vec<OperationDescriptor>,
    pub state: Option<StateSchema>,
    pub reentrant: bool,
    /// Named downstream components that may forward output. Nonempty means egress.
    pub output_destinations: BTreeSet<String>,
    /// Exported logs must be declared before invocation; no implicit tracing export.
    pub log_destinations: BTreeSet<String>,
}
impl Manifest {
    pub fn validate(&self) -> Result<()> {
        let example: ExtensionKind = format!("{}.probe", self.namespace)
            .parse()
            .map_err(|_| Error::Invalid(Invalid::Namespace))?;
        if example.namespace() != self.namespace
            || self.namespace == "rtk"
            || self.namespace.starts_with("rtk.")
        {
            return Err(Error::Invalid(Invalid::Namespace));
        }
        if self.operations.is_empty()
            || self.operations.len() > 64
            || self.kinds.len() > 64
            || self.capabilities.len() > 64
            || self.output_destinations.len() > 16
            || self.log_destinations.len() > 16
        {
            return Err(Error::Invalid(Invalid::Manifest));
        }
        for s in self
            .output_destinations
            .iter()
            .chain(&self.log_destinations)
        {
            if s.is_empty() || s.len() > 256 || s.chars().any(char::is_control) {
                return Err(Error::Invalid(Invalid::Manifest));
            }
        }
        if (!self.output_destinations.is_empty()
            && !self.capabilities.contains(&Capability::Output))
            || (!self.log_destinations.is_empty() && !self.capabilities.contains(&Capability::Log))
        {
            return Err(Error::Invalid(Invalid::Manifest));
        }
        let mut names = BTreeSet::new();
        for op in &self.operations {
            if op.name.namespace() != self.namespace
                || !names.insert(&op.name)
                || op.export.is_empty()
                || op.export.len() > 128
                || !op
                    .export
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || matches!(
                    op.export.as_str(),
                    "migrate" | "export_state" | "health_check"
                )
            {
                return Err(Error::Invalid(Invalid::Namespace));
            }
            if op.arguments_schema.len() > 8192
                || op.required_rights.len() > 64
                || op
                    .required_rights
                    .iter()
                    .any(|r| r.is_empty() || r.len() > 128 || r.chars().any(char::is_control))
                || !serde_json::from_str::<serde_json::Value>(&op.arguments_schema)
                    .is_ok_and(|s| s.is_object())
            {
                return Err(Error::Invalid(Invalid::Manifest));
            }
            if (op.human_ceremony && !op.approval_required)
                || (op.e3_stance == E3Stance::AtLeastOnce && !op.duplicate_tolerant)
                || (op.effect_class == Some(EffectClass::E2)
                    && (op.external_retention.is_none_or(|v| v == DurationMs::ZERO)
                        || op.e3_stance != E3Stance::AtMostOnce))
                // Without a lookup an operation is not E2, and no other class looks anything up.
                || (op.effect_class == Some(EffectClass::E2)) != op.outcome_lookup.is_some()
                || op
                    .outcome_lookup
                    .as_deref()
                    .is_some_and(|prefix| lookup_origin(prefix).is_none())
                || op.completion.len() > 16
                || op
                    .completion
                    .iter()
                    .any(|status| !(200..300).contains(status))
                // An at-least-once operation retries an ambiguous outcome automatically (§10.2).
                // Without a contract every accepted response is ambiguous, and each success
                // would be sent again.
                || (op.e3_stance == E3Stance::AtLeastOnce && op.completion.is_empty())
            {
                return Err(Error::Invalid(Invalid::Manifest));
            }
        }
        if self.kinds.iter().any(|k| k.namespace() != self.namespace) {
            return Err(Error::Invalid(Invalid::Namespace));
        }
        if let Some(s) = &self.state {
            if s.name.namespace() != self.namespace
                || s.max_bytes as usize > MAX_MODULE_BYTES
                || !self.capabilities.contains(&Capability::State)
            {
                return Err(Error::Invalid(Invalid::StateSchema));
            }
        } else if self.capabilities.contains(&Capability::State) {
            return Err(Error::Invalid(Invalid::StateSchema));
        }
        for cap in &self.capabilities {
            match cap {
                Capability::Plaintext | Capability::SecretUse { .. }
                    if self.side == Side::Broker =>
                {
                    return Err(Error::Refused(Outcome::PolicyDenied));
                }
                Capability::Network { origin } => {
                    let parsed = rtk_net::Origin::parse(origin)
                        .map_err(|_| Error::Invalid(Invalid::Manifest))?;
                    if !origin.starts_with("https://") || parsed.as_str() != origin {
                        return Err(Error::Invalid(Invalid::Manifest));
                    }
                }
                Capability::SecretUse { use_name, .. }
                    if use_name.is_empty() || use_name.len() > 128 =>
                {
                    return Err(Error::Invalid(Invalid::Manifest));
                }
                _ => {}
            }
        }
        if rtk_codec::to_vec(self)
            .map_err(|_| Error::Invalid(Invalid::Manifest))?
            .len()
            > MAX_MANIFEST_BYTES
        {
            return Err(Error::Invalid(Invalid::Manifest));
        }
        Ok(())
    }
    pub fn has_egress(&self) -> bool {
        (self.capabilities.contains(&Capability::Plaintext)
            && self.capabilities.contains(&Capability::Output))
            || !self.output_destinations.is_empty()
            || !self.log_destinations.is_empty()
            || self
                .capabilities
                .iter()
                .any(|c| matches!(c, Capability::Network { .. } | Capability::SecretUse { .. }))
    }
    pub fn operation(&self, name: &ExtensionKind) -> Result<&OperationDescriptor> {
        self.operations
            .iter()
            .find(|o| &o.name == name)
            .ok_or(Error::Refused(Outcome::CapabilityAbsent))
    }
}

/// Signature covers both manifest and module digest. A separately trusted pin and
/// signer are required; a key supplied inside an untrusted package is never trusted.
#[derive(Clone, Serialize, Deserialize)]
pub struct ExtensionPackage {
    pub manifest: Manifest,
    #[serde(with = "serde_bytes")]
    pub wasm: Vec<u8>,
    pub signature: Signature,
}
impl ExtensionPackage {
    pub fn sign(manifest: Manifest, wasm: Vec<u8>, signer: &SigningKey) -> Result<Self> {
        manifest.validate()?;
        if wasm.len() > MAX_MODULE_BYTES {
            return Err(Error::Invalid(Invalid::Module));
        }
        let signature = signer
            .sign(MODULE_STATEMENT, &(&manifest, sha256(&wasm)))
            .map_err(|_| Error::Refused(Outcome::SignatureInvalid))?;
        Ok(Self {
            manifest,
            wasm,
            signature,
        })
    }
    pub fn verify(&self, signer: &VerifyingKey, pin: [u8; 32]) -> Result<()> {
        if self.wasm.len() > MAX_MODULE_BYTES {
            return Err(Error::Invalid(Invalid::Module));
        }
        self.manifest.validate()?;
        if sha256(&self.wasm) != pin {
            return Err(Error::Refused(Outcome::SignatureInvalid));
        }
        signer
            .verify(MODULE_STATEMENT, &(&self.manifest, pin), &self.signature)
            .map_err(|_| Error::Refused(Outcome::SignatureInvalid))
    }
}

/// Authenticated policy inputs supplied by the assembler, like rtk-wake's WakeRights.
/// Do not construct these from extension-controlled input. Installing code supplies none.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantAuthority {
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub operations: BTreeSet<ExtensionKind>,
    pub capabilities: BTreeSet<Capability>,
    pub expires_at: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub instance: RegistrationId,
    pub generation: Generation,
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub operation: ExtensionKind,
    pub capability: Capability,
    /// One invocation of this request; consumed at admission, including on trap.
    pub invocation: Option<RequestId>,
    pub expires_at: Timestamp,
}
impl GrantAuthority {
    /// Check scope, membership and expiry of an already authenticated policy decision.
    /// The assembler/rtk-policy must verify the issuing principal's matching grant
    /// right before this call or the authenticated supervisor's IPC Grant command.
    /// This record is not a credential and performs no issuer authentication.
    pub fn authorize(&self, grant: &Grant, now: Timestamp) -> Result<()> {
        if self.space != grant.space
            || self.principal != grant.principal
            || !self.operations.contains(&grant.operation)
            || !self.capabilities.contains(&grant.capability)
            || now >= grant.expires_at
            || grant.expires_at > self.expires_at
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        Ok(())
    }
}

/// The assembler commits this inventory before acknowledging a plaintext grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
    pub instance: RegistrationId,
    pub generation: Generation,
    pub module_hash: [u8; 32],
    pub plaintext_recipient: bool,
    pub destinations: BTreeSet<String>,
}
/// Where the value and the output of every invocation go: whoever takes part in its request.
pub const RESULT_DESTINATION: &str = "request-result";

impl Declaration {
    /// The inventory entry for `manifest` at `generation`; the assembler commits exactly this.
    pub fn for_module(
        instance: RegistrationId,
        generation: Generation,
        manifest: &Manifest,
        module_hash: [u8; 32],
    ) -> Self {
        let mut destinations = manifest.output_destinations.clone();
        destinations.extend(manifest.log_destinations.iter().cloned());
        // An endpoint's invocation closes its request with what the guest returned (§16.2a).
        if manifest.side == Side::Endpoint && !manifest.operations.is_empty() {
            destinations.insert(RESULT_DESTINATION.to_owned());
        }
        if manifest.side == Side::Endpoint {
            destinations.extend(manifest.kinds.iter().map(|kind| format!("message:{kind}")));
        }
        for c in &manifest.capabilities {
            match c {
                Capability::Network { origin } => {
                    destinations.insert(origin.clone());
                }
                Capability::SecretUse { use_name, .. } => {
                    destinations.insert(format!("gate:{use_name}"));
                }
                _ => {}
            }
        }
        Self {
            instance,
            generation,
            module_hash,
            plaintext_recipient: manifest.capabilities.contains(&Capability::Plaintext),
            destinations,
        }
    }
}

pub(crate) type GrantKey = (
    SpaceId,
    PrincipalId,
    ExtensionKind,
    Capability,
    Option<RequestId>,
);
impl Grant {
    pub(crate) fn key(&self) -> GrantKey {
        (
            self.space,
            self.principal,
            self.operation.clone(),
            self.capability.clone(),
            self.invocation,
        )
    }
}
