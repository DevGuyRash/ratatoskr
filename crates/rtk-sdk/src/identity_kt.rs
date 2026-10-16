//! The principal's KT entry as its identity authority publishes it (§4.1, §4.3, §4.11, §7.6,
//! §12.9): the device set, the controller set the identity journal put in force and the live
//! external-key role bindings are recorded in KT, so every endpoint that checks the principal
//! against KT sees the same state.

use rtk_kt::{ExternalKeyRoleBinding, KtAttribute, KtEntry};
use rtk_proto::BindingRole;
use rtk_types::Outcome;

use crate::{Endpoint, Result, SdkError};

/// The KT attribute of an installed binding. A binding the log already carries keeps the
/// position it was first published at; a newly installed one, and a newly seen revocation, take
/// the position of the publication that records them. The `compromised-since` time travels in
/// the journaled revocation, which endpoints evaluate.
fn attribute(
    binding: &rtk_identity::ExternalRoleBinding,
    published: Option<&ExternalKeyRoleBinding>,
    position: u64,
) -> Result<ExternalKeyRoleBinding> {
    Ok(ExternalKeyRoleBinding {
        key_fingerprint: binding.key().id()?.as_bytes().to_vec(),
        role: match binding.role() {
            BindingRole::Controller => "controller",
            BindingRole::RecoverySigner => "recovery-signer",
        }
        .into(),
        kt_position: published.map_or(position, |published| published.kt_position),
        valid_from: binding.validity_start(),
        expires_at: Some(binding.expiry()),
        revoked_at: published
            .and_then(|published| published.revoked_at)
            .or(binding.revoked_at().map(|_| position)),
        compromised_since: published.and_then(|published| published.compromised_since),
    })
}

/// The principal's active device certificates in device order, each naming the key its
/// journaled rotations moved it to (§4.5), so devices that learned of additions in different
/// orders publish the same entry. A device the log lists that this
/// endpoint has not learned of yet (another device linked it, a recovery admitted it) stays
/// listed: only a removal this endpoint verified takes a device out.
fn active_devices(
    facts: &crate::PrincipalFacts,
    current: Option<&KtEntry>,
    now: rtk_types::Timestamp,
) -> Result<Vec<rtk_proto::DeviceCertificate>> {
    let set = facts.device_set(now)?;
    let mut devices: Vec<_> = facts
        .chain
        .iter()
        .filter_map(|entry| {
            set.device(entry.certificate.statement.device)
                .filter(|device| device.is_active())
                .map(rtk_identity::Device::current_certificate)
        })
        .collect();
    devices.extend(
        current
            .iter()
            .flat_map(|entry| &entry.devices)
            .filter(|listed| set.device(listed.device).is_none())
            .cloned(),
    );
    devices.sort_by_key(|certificate| certificate.device);
    devices.dedup_by_key(|certificate| certificate.device);
    Ok(devices)
}

/// The controller set a KT entry publishes: the one this endpoint's replay put in force, unless
/// the log already carries a later version (another publisher evaluated a change this endpoint
/// cannot), so a publication never takes the set back to an earlier version.
fn later_set(
    replayed: Option<rtk_proto::ControllerSet>,
    current: Option<&KtEntry>,
) -> Option<rtk_proto::ControllerSet> {
    let published = current.and_then(|entry| entry.controller_set.clone());
    match (replayed, published) {
        (Some(replayed), Some(published)) if published.version() > replayed.version() => {
            Some(published)
        }
        (Some(replayed), _) => Some(replayed),
        (None, published) => published,
    }
}

impl Endpoint {
    /// The principals of this endpoint's org whose credentials `authority` certified, other than
    /// its own, whose facts this endpoint holds: those it enrolled or admitted a device for as
    /// their identity authority, and those it learned of.
    pub async fn certified_principals(
        &self,
        authority: rtk_crypto::VerifyingKey,
    ) -> Result<Vec<rtk_types::PrincipalId>> {
        self.run(move |ctx| {
            let own = ctx.principal()?;
            Ok(ctx
                .tx
                .scan::<crate::PrincipalFacts>(crate::store::kind::PEER, &[])?
                .into_iter()
                .map(|(_, facts)| facts)
                .filter(|facts| facts.authority.key == authority && facts.principal() != own)
                .map(|facts| facts.principal())
                .collect())
        })
        .await
    }

    /// The KT entry that ends `principal`, re-issued as a new principal without continuity
    /// (§4.6): the entry the log holds, with no device left that could authenticate as it.
    /// `None` when the log already says this.
    pub async fn closed_kt_entry(&self, current: KtEntry) -> Result<Option<KtEntry>> {
        Ok((!current.devices.is_empty()).then(|| KtEntry {
            devices: Vec::new(),
            ..current
        }))
    }

    /// The KT entry the identity authority of another principal of its org publishes for
    /// `principal`, from the device set this endpoint recorded for it (an enrollment it
    /// redeemed, a recovery it admitted, every change journaled since) and the controller set
    /// its replay of the principal's journal puts in force, given the entry the log holds: the
    /// principal's active devices and credential, keeping the handles, bindings and custodian
    /// keys the log carries. `None` when the log already says exactly this.
    pub async fn principal_kt_entry(
        &self,
        principal: rtk_types::PrincipalId,
        current: Option<KtEntry>,
    ) -> Result<Option<KtEntry>> {
        self.run(move |ctx| {
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let facts = crate::identity_journal::journaled_rotations(ctx.tx, facts, false)?;
            // An identity a re-issuance ended keeps no device that could authenticate as it.
            let devices =
                if crate::identity_journal::ended(ctx.tx, &ctx.inner.trust, ctx.now, principal)? {
                    Vec::new()
                } else {
                    active_devices(&facts, current.as_ref(), ctx.now)?
                };
            let entry = KtEntry {
                principal,
                devices,
                custodian_keys: current
                    .as_ref()
                    .map(|entry| entry.custodian_keys.clone())
                    .unwrap_or_default(),
                controller_set: match &facts.credential.statement.controller_set {
                    Some(initial) => later_set(
                        Some(
                            crate::identity_journal::state_of(ctx, principal)
                                .ok()
                                .and_then(|state| state.controller_set)
                                .unwrap_or_else(|| initial.clone()),
                        ),
                        current.as_ref(),
                    ),
                    None => current
                        .as_ref()
                        .and_then(|entry| entry.controller_set.clone()),
                },
                credentials: vec![facts.credential.statement],
                attributes: current
                    .as_ref()
                    .map(|entry| entry.attributes.clone())
                    .unwrap_or_default(),
            };
            Ok((current.as_ref() != Some(&entry)).then_some(entry))
        })
        .await
    }

    /// The KT entry this principal's identity authority publishes now, given the entry the log
    /// holds (`current`) and the log's size: the principal's active devices, its credential,
    /// the controller set its identity journal put in force and its installed external-key role
    /// bindings, keeping the handles and custodian keys the log carries. `None` when the log
    /// already says exactly this.
    pub async fn kt_entry(&self, current: Option<KtEntry>, size: u64) -> Result<Option<KtEntry>> {
        self.run(move |ctx| {
            let identity = ctx.identity()?;
            let principal = identity.certificate.statement.principal;
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let facts = crate::identity_journal::journaled_rotations(ctx.tx, facts, true)?;
            // An identity a re-issuance ended keeps no device that could authenticate as it.
            let devices =
                if crate::identity_journal::ended(ctx.tx, &ctx.inner.trust, ctx.now, principal)? {
                    Vec::new()
                } else {
                    active_devices(&facts, current.as_ref(), ctx.now)?
                };
            let controller_set = match identity.credential.statement.controller_set {
                Some(_) => later_set(
                    crate::identity_journal::settle(ctx)?.controller_set,
                    current.as_ref(),
                ),
                None => None,
            };
            let published: Vec<ExternalKeyRoleBinding> = current
                .iter()
                .flat_map(|entry| &entry.attributes)
                .filter_map(|attribute| match attribute {
                    KtAttribute::ExternalKeyRole(binding) => Some(binding.clone()),
                    _ => None,
                })
                .collect();
            let mut attributes: Vec<KtAttribute> = current
                .iter()
                .flat_map(|entry| &entry.attributes)
                .filter(|attribute| !matches!(attribute, KtAttribute::ExternalKeyRole(_)))
                .cloned()
                .collect();
            let installed = crate::identity_bindings::live(ctx, principal)?;
            let mut held = Vec::new();
            for binding in &installed {
                let fingerprint = binding.key().id()?.as_bytes().to_vec();
                let previous = published
                    .iter()
                    .find(|published| published.key_fingerprint == fingerprint);
                attributes.push(KtAttribute::ExternalKeyRole(attribute(
                    binding, previous, size,
                )?));
                held.push(fingerprint);
            }
            // A binding the log records that this endpoint does not hold yet (another device
            // bound the key and its evidence has not reached this one) stays as recorded.
            attributes.extend(
                published
                    .into_iter()
                    .filter(|published| !held.contains(&published.key_fingerprint))
                    .map(KtAttribute::ExternalKeyRole),
            );
            let entry = KtEntry {
                principal,
                devices,
                custodian_keys: current
                    .as_ref()
                    .map(|entry| entry.custodian_keys.clone())
                    .unwrap_or_default(),
                credentials: vec![identity.credential.statement],
                controller_set,
                attributes,
            };
            Ok((current.as_ref() != Some(&entry)).then_some(entry))
        })
        .await
    }
}
