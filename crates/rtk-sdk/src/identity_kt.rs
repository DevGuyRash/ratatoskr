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

impl Endpoint {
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
            let set = facts.device_set(ctx.now)?;
            // In device order, so devices that learned of additions in different orders
            // publish the same entry.
            let mut devices: Vec<_> = facts
                .chain
                .iter()
                .map(|entry| entry.certificate.statement.clone())
                .filter(|certificate| {
                    set.device(certificate.device)
                        .is_some_and(|device| device.is_active())
                })
                .collect();
            devices.sort_by_key(|certificate| certificate.device);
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
            for binding in crate::identity_bindings::live(ctx, principal)? {
                let fingerprint = binding.key().id()?.as_bytes().to_vec();
                let previous = published
                    .iter()
                    .find(|published| published.key_fingerprint == fingerprint);
                attributes.push(KtAttribute::ExternalKeyRole(attribute(
                    &binding, previous, size,
                )?));
            }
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
