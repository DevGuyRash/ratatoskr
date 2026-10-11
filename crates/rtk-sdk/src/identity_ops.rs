//! Public identity reads and value-free, operation-bound ceremony preparation (§4, §20.1).
use crate::{Endpoint, Result, SdkError, TypedDecision};
use rtk_proto::{CeremonyClass, DeviceCertificate, Signed};
use rtk_types::{DeviceId, DurationMs, OrgId, Outcome, PrincipalId, ProposalId};
use serde::{Deserialize, Serialize};

/// An identity decision contains exactly the requested target, never a recovery code or key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum IdentityDecision {
    Enroll {
        principal: Option<PrincipalId>,
        org: Option<OrgId>,
        new_device: bool,
    },
    RevokeDevice {
        device: DeviceId,
    },
    RotateDevice {
        device: DeviceId,
    },
    Recover {
        principal: PrincipalId,
        lost_devices: Vec<DeviceId>,
    },
    BindKey {
        statement: Box<rtk_proto::SignedControllerStatement>,
    },
    RevokeKey {
        principal: PrincipalId,
        key: rtk_proto::ControllerKeyId,
    },
    IssueHandle {
        principal: PrincipalId,
        handle: String,
    },
    RenameHandle {
        principal: PrincipalId,
        from: String,
        to: String,
        forward_until: Option<rtk_types::Timestamp>,
    },
}

impl IdentityDecision {
    pub(crate) fn class(&self) -> CeremonyClass {
        match self {
            Self::Enroll { .. } | Self::RotateDevice { .. } => CeremonyClass::DeviceLinking,
            Self::Recover { .. } | Self::RevokeDevice { .. } => CeremonyClass::AcknowledgeRecovery,
            Self::BindKey { .. }
            | Self::RevokeKey { .. }
            | Self::IssueHandle { .. }
            | Self::RenameHandle { .. } => CeremonyClass::ExternalKeyBinding,
        }
    }

    pub(crate) fn render(&self, owner: PrincipalId) -> Result<String> {
        Ok(match self {
            Self::Enroll {
                principal,
                org,
                new_device,
            } => format!(
                "Authorize device enrollment for principal {principal:?}, organization {org:?}, new device: {new_device}. Compare the authenticated device-linking code on the separated devices before admitting this device. Confirming principal: {owner}.\n"
            ),
            Self::RevokeDevice { device } => format!(
                "Revoke device {device} for principal {owner}. Remove its leaves from every space. This stops future exposure; content already received cannot be recalled.\n"
            ),
            Self::RotateDevice { device } => format!(
                "Replace the key of device {device} for principal {owner}. The replacement must be admitted to the authenticated device set and each space before receiving new content.\n"
            ),
            Self::Recover {
                principal,
                lost_devices,
            } => format!(
                "Recover principal {principal}. Lost devices to revoke: {}. The recovery code is a bearer secret and must be entered only on the separated recovery channel. Recovery preserves the principal and does not authorize replay of completed effects.\n",
                lost_devices
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::BindKey { statement } => {
                let rtk_proto::ControllerStatementBody::RoleBinding(binding) =
                    &statement.statement.body
                else {
                    return Err(Outcome::Malformed.into());
                };
                format!(
                    "Bind external key {:?} as {:?} for principal {owner}, valid from {} until {} milliseconds since the epoch. The external key and controller set must both sign the binding, which takes effect only when recorded in fresh key transparency.\n",
                    binding.key.id()?,
                    binding.role,
                    binding.validity_start.as_millis(),
                    binding.expiry.as_millis()
                )
            }
            Self::RevokeKey { principal, key } => format!(
                "Revoke key {key:?} for principal {principal} in its exact authority scope. Future controller statements using this binding are refused; already performed effects cannot be undone.\n"
            ),
            Self::IssueHandle { principal, handle } => format!(
                "Request identity-authority issuance of handle {handle} for principal {principal}. The handle is never reused for another principal.\n"
            ),
            Self::RenameHandle {
                principal,
                from,
                to,
                forward_until,
            } => format!(
                "Request identity-authority rename from {from} to {to} for principal {principal}. The old handle is retired permanently. Explicit forward expiry: {forward_until:?}. Principal ID, keys, roles and spaces stay the same.\n"
            ),
        })
    }
}

impl Endpoint {
    /// Persist a local API credential sealed to this endpoint's keystore. It never enters a
    /// serializable plaintext record, and copying the database cannot open it.
    pub async fn store_local_api_credential(
        &self,
        authorization: Option<zeroize::Zeroizing<String>>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let key = b"local-api-credential";
            match authorization {
                Some(value) if value.len() <= 128 => {
                    let principal = ctx.principal()?;
                    let sealed = crate::keys::seal_local(
                        ctx.inner.keystore.as_ref(),
                        ctx.rng,
                        key,
                        principal.as_bytes(),
                        value.as_bytes(),
                    )?;
                    ctx.tx.put(crate::store::kind::SINGLETON, key, &sealed)
                }
                Some(_) => Err(Outcome::Malformed.into()),
                None => ctx.tx.delete(crate::store::kind::SINGLETON, key),
            }
        })
        .await
    }

    /// Open the private credential only at the local IPC authentication boundary.
    pub async fn local_api_credential(&self) -> Result<Option<zeroize::Zeroizing<String>>> {
        self.run(move |ctx| {
            let key = b"local-api-credential";
            let Some(sealed) = ctx
                .tx
                .get::<crate::keys::SealedLocal>(crate::store::kind::SINGLETON, key)?
            else {
                return Ok(None);
            };
            let value = crate::keys::open_local(
                ctx.inner.keystore.as_ref(),
                &sealed,
                key,
                ctx.principal()?.as_bytes(),
            )?;
            let text =
                std::str::from_utf8(&value).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            Ok(Some(zeroize::Zeroizing::new(text.to_owned())))
        })
        .await
    }
    /// The local applied controller set, or the latest witnessed set for an exact known peer.
    pub async fn principal_controller_set(
        &self,
        principal: PrincipalId,
    ) -> Result<rtk_proto::ControllerSet> {
        self.run(move |ctx| {
            if principal == ctx.principal()? {
                return crate::governance::current_controller_set(ctx);
            }
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let proof = facts
                .kt
                .iter()
                .filter(|proof| {
                    proof.lookup.identifier == rtk_kt::LookupIdentifier::Principal(principal)
                })
                .max_by_key(|proof| proof.lookup.head.size)
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            let trust = &ctx.inner.trust.kt;
            let freshness = rtk_kt::evaluate_freshness(
                &proof.checkpoint,
                None,
                &[],
                &trust.witnesses,
                ctx.now,
                rtk_types::defaults::KT_MAX_STALENESS,
                &trust.origin,
                &trust.log_key,
            )?;
            if freshness.require_fresh(ctx.now)?.head() != &proof.lookup.head {
                return Err(Outcome::PolicyInputStale.into());
            }
            let entry = rtk_kt::verify_lookup(&proof.lookup, trust.vrf)?;
            entry
                .controller_set
                .clone()
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
    /// Authenticated public identity facts for replication between endpoints.
    pub async fn identity_facts(&self, principal: PrincipalId) -> Result<crate::PrincipalFacts> {
        self.run(move |ctx| {
            crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
    /// Resolve a handle from authenticated, current identity facts. Missing home-KT evidence
    /// is stale input, not an authoritative negative lookup (§13.9).
    pub async fn resolve_known_handle(&self, raw: String) -> Result<PrincipalId> {
        let handle = rtk_identity::normalize_handle(&raw)?;
        self.run(move |ctx| {
            for (_, facts) in ctx.tx.scan::<crate::PrincipalFacts>(crate::store::kind::PEER, &[])? {
                let root = ctx.inner.trust.root(facts.credential.statement.org)?;
                if root.namespace() != Some(handle.org.as_str()) { continue; }
                let proof = facts.kt.iter().filter(|proof| matches!(&proof.lookup.identifier, rtk_kt::LookupIdentifier::Handle(name) if name == &handle.as_str())).max_by_key(|proof| proof.lookup.head.size);
                let Some(proof) = proof else { continue; };
                let trust = &ctx.inner.trust.kt;
                let freshness = rtk_kt::evaluate_freshness(&proof.checkpoint, None, &[], &trust.witnesses, ctx.now, rtk_types::defaults::KT_MAX_STALENESS, &trust.origin, &trust.log_key)?;
                let verified = freshness.require_fresh(ctx.now)?;
                if verified.head() != &proof.lookup.head { return Err(Outcome::PolicyInputStale.into()); }
                let entry = rtk_kt::verify_lookup(&proof.lookup, trust.vrf)?;
                if entry.principal != facts.principal() || facts.credential.statement.expiry <= ctx.now { return Err(Outcome::PolicyInputStale.into()); }
                let binding = entry.attributes.iter().find_map(|attribute| match attribute { rtk_kt::KtAttribute::Handle(binding) if binding.handle == handle.as_str() && binding.principal == entry.principal => Some(binding), _ => None }).ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                return match binding.status { rtk_kt::HandleStatus::Active => Ok(binding.principal), rtk_kt::HandleStatus::Retired => Err(Outcome::HandleRetired.into()) };
            }
            Err(Outcome::TargetUnavailable.into())
        })
        .await
    }
    /// Resolve an exact authenticated device certificate from the facts held by this endpoint.
    pub async fn identity_certificate(
        &self,
        device: DeviceId,
    ) -> Result<Signed<DeviceCertificate>> {
        self.run(move |ctx| {
            let principal = crate::facts::principal_of(ctx.tx, device)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if !facts
                .device_set(ctx.now)?
                .active_devices()
                .any(|id| id == device)
            {
                return Err(Outcome::NotFound.into());
            }
            facts
                .chain
                .into_iter()
                .find(|entry| entry.certificate.statement.device == device)
                .map(|entry| entry.certificate)
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
    /// Return authenticated certificates, including the complete device set already held here.
    /// Unknown principals have the same result as principals whose facts are not visible.
    pub async fn identity_devices(
        &self,
        principal: PrincipalId,
    ) -> Result<Vec<Signed<DeviceCertificate>>> {
        self.run(move |ctx| {
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let set = facts.device_set(ctx.now)?;
            let active: std::collections::BTreeSet<_> = set.active_devices().collect();
            Ok(facts
                .chain
                .into_iter()
                .filter(|entry| active.contains(&entry.certificate.statement.device))
                .map(|entry| entry.certificate)
                .collect())
        })
        .await
    }

    /// Prepare a real proposal for a machine caller. This never performs the mutation or
    /// creates a recovery signer as a side effect of a different identity operation.
    pub async fn prepare_identity_decision(
        &self,
        decision: IdentityDecision,
    ) -> Result<ProposalId> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let authorized = match &decision {
                IdentityDecision::Enroll { .. } => true,
                IdentityDecision::Recover {
                    principal: target,
                    lost_devices,
                } => {
                    if lost_devices.len() > 64 {
                        return Err(Outcome::Malformed.into());
                    }
                    *target == principal
                        && lost_devices.iter().all(|device| {
                            crate::facts::principal_of(ctx.tx, *device) == Some(principal)
                        })
                }
                IdentityDecision::RevokeDevice { device }
                | IdentityDecision::RotateDevice { device } => {
                    crate::facts::principal_of(ctx.tx, *device) == Some(principal)
                }
                IdentityDecision::BindKey { statement } => {
                    statement.statement.principal == principal
                        && matches!(
                            statement.statement.body,
                            rtk_proto::ControllerStatementBody::RoleBinding(_)
                        )
                }
                IdentityDecision::RevokeKey {
                    principal: target,
                    key,
                } => {
                    *target == principal
                        && crate::governance::current_controller_set(ctx)?
                            .keys()
                            .iter()
                            .any(|material| material.id().is_ok_and(|id| id == *key))
                }
                IdentityDecision::IssueHandle {
                    principal: target, ..
                }
                | IdentityDecision::RenameHandle {
                    principal: target, ..
                } => *target == principal,
            };
            if !authorized {
                return Err(Outcome::PolicyDenied.into());
            }
            let proposal = crate::ceremony::proposal(
                principal,
                &TypedDecision::Identity(decision),
                ctx.now,
                ctx.now.saturating_add(DurationMs::from_days(1)),
            )?;
            crate::ceremony::keep(ctx.tx, &proposal)?;
            Ok(proposal.id)
        })
        .await
    }
}
