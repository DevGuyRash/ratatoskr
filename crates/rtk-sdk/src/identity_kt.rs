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

/// The principal's active device certificates in device order, so devices that learned of
/// additions in different orders publish the same entry. A device the log lists that this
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
        .map(|entry| entry.certificate.statement.clone())
        .filter(|certificate| {
            set.device(certificate.device)
                .is_some_and(|device| device.is_active())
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

impl Endpoint {
    /// The KT entry the identity authority of another principal of its org publishes for
    /// `principal`, from the device set this endpoint recorded for it (an enrollment it
    /// redeemed, a recovery it admitted), given the entry the log holds: the principal's active
    /// devices and credential, keeping the controller set, handles, bindings and custodian keys
    /// the log carries. `None` when the log already says exactly this.
    pub async fn principal_kt_entry(
        &self,
        principal: rtk_types::PrincipalId,
        current: Option<KtEntry>,
    ) -> Result<Option<KtEntry>> {
        self.run(move |ctx| {
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let entry = KtEntry {
                principal,
                devices: active_devices(&facts, current.as_ref(), ctx.now)?,
                custodian_keys: current
                    .as_ref()
                    .map(|entry| entry.custodian_keys.clone())
                    .unwrap_or_default(),
                controller_set: match &current {
                    Some(entry) => entry.controller_set.clone(),
                    None => facts.credential.statement.controller_set.clone(),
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
            let devices = active_devices(&facts, current.as_ref(), ctx.now)?;
            let controller_set = match identity.credential.statement.controller_set {
                Some(_) => Some(crate::identity_journal::settle(ctx)?.controller_set),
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
