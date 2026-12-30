//! The principal's KT entry as its identity authority publishes it (§4.1, §4.3, §4.11, §7.6,
//! §12.9): the device set, the controller set the identity journal put in force and the live
//! external-key role bindings are recorded in KT, so every endpoint that checks the principal
//! against KT sees the same state.

use rtk_identity::{IdentityState, StatementState};
use rtk_kt::{ExternalKeyRoleBinding, KtAttribute, KtEntry};
use rtk_proto::{BindingRole, ControllerSet, ControllerStatementBody};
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
        role: binding.role().kt_name().into(),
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
    tx: &crate::store::Tx<'_>,
    facts: &crate::PrincipalFacts,
    current: Option<&KtEntry>,
    now: rtk_types::Timestamp,
    trust: &crate::TrustAnchors,
) -> Result<Vec<rtk_proto::DeviceCertificate>> {
    let set = facts.device_set_with_trust(tx, now, trust)?;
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

/// The controller set a KT entry publishes: `replayed`, the one this endpoint's replay of the
/// principal's journal put in force. A later version the log already carries is kept (another
/// publisher evaluated a change this endpoint cannot), so a publication does not take the set
/// back to an earlier version, unless the replay `reverted` a controller change signed inside a
/// compromised key's suspect range: the journaled compromise authenticates that rollback, and
/// the set returns to its last version before the range (§4.11).
fn later_set(
    replayed: Option<ControllerSet>,
    reverted: bool,
    current: Option<&KtEntry>,
) -> Option<ControllerSet> {
    let published = current.and_then(|entry| entry.controller_set.clone());
    match (replayed, published) {
        (Some(replayed), Some(published))
            if published.version() > replayed.version() && !reverted =>
        {
            Some(published)
        }
        (Some(replayed), _) => Some(replayed),
        (None, published) => published,
    }
}

/// The certificate that started this principal's device history, for
/// publication and for the owner's independent monitoring baseline (§7.6).
pub(crate) fn include_enrollment(
    ctx: &crate::endpoint::Ctx<'_>,
    principal: rtk_types::PrincipalId,
    attributes: &mut Vec<KtAttribute>,
) -> Result<()> {
    if !attributes
        .iter()
        .any(|a| matches!(a, KtAttribute::EnrollmentCertificate(_)))
        && let Some(first) =
            crate::facts::load(ctx.tx, principal)?.and_then(|facts| facts.chain.into_iter().next())
    {
        attributes.push(KtAttribute::EnrollmentCertificate(Box::new(
            first.certificate,
        )));
    }
    Ok(())
}

/// The signature follows the active credential when it is renewed or reissued.
/// Use the locally held credential for the owner's comparison, just as the issuer
/// uses its own signed copy to construct the directory entry.
pub(crate) fn include_credential_signature(entry: &mut KtEntry, signature: rtk_crypto::Signature) {
    entry
        .attributes
        .retain(|a| !matches!(a, KtAttribute::CredentialSignature(_)));
    entry
        .attributes
        .push(KtAttribute::CredentialSignature(signature));
}

/// The attributes of `principal`'s KT entry, given the entry the log holds (`current`) and the
/// log's size: the role bindings installed here for it, keeping every other attribute the log
/// carries.
fn attributes(
    ctx: &crate::endpoint::Ctx<'_>,
    principal: rtk_types::PrincipalId,
    current: Option<&KtEntry>,
    size: u64,
) -> Result<Vec<KtAttribute>> {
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
    include_enrollment(ctx, principal, &mut attributes)?;
    let (installed, voided_keys) = crate::identity_bindings::publication(ctx, principal)?;
    let voided = voided_keys
        .iter()
        .map(|(key, role)| (key.as_bytes().to_vec(), *role))
        .collect::<Vec<_>>();
    attributes.retain(|attribute| {
        let KtAttribute::AttestedKey { key, purpose, .. } = attribute else {
            return true;
        };
        !installed
            .iter()
            .any(|b| b.key() == key && b.role() == *purpose)
            && !voided_keys
                .iter()
                .any(|(id, role)| *role == *purpose && key.id().is_ok_and(|k| k == *id))
    });
    let mut held = Vec::new();
    for binding in &installed {
        attributes.extend(KtAttribute::attested_key(
            binding.key(),
            binding.role(),
            !binding.status_sources().is_empty(),
        ));
        let fingerprint = binding.key().id()?.as_bytes().to_vec();
        let previous = published.iter().find(|published| {
            published.key_fingerprint == fingerprint && published.role == binding.role().kt_name()
        });
        attributes.push(KtAttribute::ExternalKeyRole(attribute(
            binding, previous, size,
        )?));
        held.push((fingerprint, binding.role()));
    }
    // A binding the log records that this endpoint does not hold yet (another device bound the
    // key and its evidence has not reached this one) stays as recorded. One whose complete
    // grant this endpoint holds and disproved is not published again (§4.11). Each role is
    // separate: evidence about a controller grant does not disprove a recovery grant.
    attributes.extend(
        published
            .into_iter()
            .filter(|published| {
                !held.iter().chain(&voided).any(|(key, role)| {
                    *key == published.key_fingerprint && role.kt_name() == published.role
                })
            })
            .map(KtAttribute::ExternalKeyRole),
    );
    Ok(attributes)
}

/// Publish current deciding devices alongside custodian certificates. Never
/// copy an earlier decision into a head computed from a later journal.
fn publish_custody(ctx: &crate::endpoint::Ctx<'_>, entry: &mut KtEntry) -> Result<()> {
    let (records, active) = crate::identity_journal::custody(ctx, entry.principal)?;
    entry.set_deciding_devices(|device, set| records.decides(device, set, &active));
    for (device, custodian) in &records.custodians {
        let principal = entry.principal;
        crate::custodian_kt::publish(
            entry,
            *device,
            (!crate::secret_audit::revoked(
                ctx.tx,
                principal,
                custodian.certificate.statement.custodian_key,
                custodian.statement_key,
            )?)
            .then(|| crate::custodian_kt::OwnCustodian::stated(custodian))
            .as_ref(),
        );
    }
    Ok(())
}

/// Whether the replay reverted a controller change as signed inside a suspect range (§4.11).
fn reverted(state: &IdentityState) -> bool {
    state.statements.iter().any(|record| {
        record.state == StatementState::Suspect
            && matches!(
                record.statement.statement.body,
                ControllerStatementBody::ControllerChange { .. }
            )
    })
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
            let identity = ctx.identity()?;
            let past: Vec<rtk_crypto::VerifyingKey> = if identity.authority.key == authority {
                let root = crate::trust::root(ctx, identity.authority.org)?;
                ctx.tx
                    .get(
                        crate::credential_renewal::PAST_AUTHORITIES,
                        &root.key().to_bytes(),
                    )?
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            Ok(ctx
                .tx
                .scan::<crate::PrincipalFacts>(crate::store::kind::PEER, &[])?
                .into_iter()
                .map(|(_, facts)| facts)
                .filter(|facts| {
                    (facts.authority.key == authority
                        || (facts.authority.org == identity.authority.org
                            && past.contains(&facts.authority.key)))
                        && facts.principal() != own
                })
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
    /// `principal`, given the entry the log holds (`current`) and the log's size: from the
    /// device set this endpoint recorded for it (an enrollment it redeemed, a recovery it
    /// admitted, every change journaled since), the external-key role bindings the principal's
    /// journal installed and revoked, and the controller set its replay of that journal with
    /// those bindings puts in force (§4.11), with the custodians its devices journaled, keeping
    /// the handles and the other custodian keys the log carries. `None` when the log already says exactly this.
    pub async fn principal_kt_entry(
        &self,
        principal: rtk_types::PrincipalId,
        current: Option<KtEntry>,
        size: u64,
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
                    active_devices(ctx.tx, &facts, current.as_ref(), ctx.now, &ctx.inner.trust)?
                };
            // The bindings its journal installed, renewed and revoked, applied before its
            // controller statements are evaluated with them.
            let state =
                crate::receive::verdict(crate::identity_journal::settle_peer(ctx, principal))?.ok();
            let mut entry = KtEntry {
                principal,
                devices,
                custodian_keys: current
                    .as_ref()
                    .map(|entry| entry.custodian_keys.clone())
                    .unwrap_or_default(),
                controller_set: match &facts.credential.statement.controller_set {
                    Some(initial) => later_set(
                        Some(
                            state
                                .as_ref()
                                .and_then(|state| state.controller_set.clone())
                                .unwrap_or_else(|| initial.clone()),
                        ),
                        state.as_ref().is_some_and(reverted),
                        current.as_ref(),
                    ),
                    None => current
                        .as_ref()
                        .and_then(|entry| entry.controller_set.clone()),
                },
                credentials: vec![facts.credential.statement],
                attributes: attributes(ctx, principal, current.as_ref(), size)?,
            };
            include_credential_signature(&mut entry, facts.credential.signature);
            // The custodians its devices certified and journaled (§7.11, §25 F2).
            publish_custody(ctx, &mut entry)?;
            if entry.devices.is_empty() {
                entry.custodian_keys.clear();
            }
            Ok((current.as_ref() != Some(&entry)).then_some(entry))
        })
        .await
    }

    /// The KT entry this principal's identity authority publishes now, given the entry the log
    /// holds (`current`) and the log's size: the principal's active devices, its credential,
    /// the controller set its identity journal put in force and its installed external-key role
    /// bindings, this device's certified custodian ([`Self::certify_custodian`]), keeping the
    /// handles and the other devices' custodian keys the log carries. `None` when the log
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
                    active_devices(ctx.tx, &facts, current.as_ref(), ctx.now, &ctx.inner.trust)?
                };
            let controller_set = match identity.credential.statement.controller_set {
                Some(_) => {
                    let state = crate::identity_journal::settle(ctx)?;
                    later_set(
                        state.controller_set.clone(),
                        reverted(&state),
                        current.as_ref(),
                    )
                }
                None => None,
            };
            let attributes = attributes(ctx, principal, current.as_ref(), size)?;
            let mut entry = KtEntry {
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
            // The custodians its other devices certified and journaled (§7.11, §25 F2), then this
            // one's, which its journal may not say yet.
            publish_custody(ctx, &mut entry)?;
            crate::custodian_kt::publish(
                &mut entry,
                ctx.inner.device,
                crate::custodian_kt::own(ctx)?.as_ref(),
            );
            Ok((current.as_ref() != Some(&entry)).then_some(entry))
        })
        .await
    }
}

/// A principal's mail-encryption key binding, live at a fresh witnessed key-transparency head
/// (PRD §4.11, §17.6): what the email bridge may encrypt relay-sealed mail to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailEncryptionBinding {
    pub principal: rtk_types::PrincipalId,
    /// The bound OpenPGP key's fingerprint.
    pub fingerprint: Vec<u8>,
    pub expires_at: Option<rtk_types::Timestamp>,
}

/// Whose mail-signing key signed something (PRD §4.11, §17.6), as a fresh witnessed
/// key-transparency head shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailSigningBinding {
    pub principal: rtk_types::PrincipalId,
    pub expires_at: Option<rtk_types::Timestamp>,
}

/// Most members of one space whose lookups one question about a mail key refreshes. The members a
/// caller names, and those whose held lookup already shows the key, are asked about first.
const MAX_KEY_LOOKUPS: usize = 32;

impl crate::Endpoint {
    /// The member of `space` whose live mail-signing binding names `key` (a [`KeyMaterial`] ID),
    /// or `None` when the lookups that could be read fresh show none. A binding of any other role
    /// authenticates no mail. `likely` names principals to ask about first: a hint only, since the
    /// binding decides. Fails with the reason when a member whose held lookup names the key cannot
    /// be read fresh, so that a temporary fault never passes for "nobody's key".
    ///
    /// [`KeyMaterial`]: rtk_proto::KeyMaterial
    pub async fn mail_signing_holder(
        &self,
        space: rtk_types::SpaceId,
        key: Vec<u8>,
        likely: Vec<rtk_types::PrincipalId>,
        source: Option<&crate::KtSource>,
    ) -> Result<Option<MailSigningBinding>> {
        let members = self.space_info(space).await?.members;
        let named = key.clone();
        let mut order = self
            .run(move |ctx| {
                let role = BindingRole::MailSigning.kt_name();
                let mut order = Vec::new();
                for principal in members {
                    let shows = crate::facts::load(ctx.tx, principal)?.is_some_and(|facts| {
                        facts.kt.iter().any(|proof| {
                            proof.lookup.entry.attributes.iter().any(|attribute| {
                                matches!(attribute,
                                    rtk_kt::KtAttribute::ExternalKeyRole(binding)
                                        if binding.role == role
                                            && binding.key_fingerprint == named)
                            })
                        })
                    });
                    order.push((principal, shows));
                }
                Ok(order)
            })
            .await?;
        order.sort_by_key(|(principal, shows)| (!shows, !likely.contains(principal)));
        for (principal, shows) in order.into_iter().take(MAX_KEY_LOOKUPS) {
            // A fresh lookup of someone nothing points to has already answered; reading it again
            // for every message signed by an unknown key would let its sender drive the reads.
            if !shows
                && !likely.contains(&principal)
                && matches!(
                    self.held_key_binding(principal, BindingRole::MailSigning, Some(key.clone()))
                        .await,
                    Err(crate::SdkError::Outcome(rtk_types::Outcome::NotFound))
                )
            {
                continue;
            }
            match self
                .key_binding(
                    principal,
                    BindingRole::MailSigning,
                    Some(key.clone()),
                    source,
                )
                .await
            {
                Ok(binding) => {
                    return Ok(Some(MailSigningBinding {
                        principal,
                        expires_at: binding.expires_at,
                    }));
                }
                Err(crate::SdkError::Outcome(rtk_types::Outcome::NotFound)) => {}
                Err(error) if shows => return Err(error),
                Err(_) => {}
            }
        }
        Ok(None)
    }

    /// `principal`'s mail-encryption binding as this endpoint's freshest lookup of it shows it.
    /// The lookup must be at a witnessed head fresh within `kt-max-staleness`, or this fails
    /// closed with `policy-input-stale`; a binding that is not live there (not yet in force,
    /// revoked, compromised or expired) is no binding, and `not-found` is returned. Only a binding
    /// of this role counts: a controller or recovery binding of the same key authorizes no
    /// encryption (§4.11). With a `source`, a held lookup that is stale or shows no live binding
    /// is replaced by a fresh one read from KT first.
    pub async fn mail_encryption_binding(
        &self,
        principal: rtk_types::PrincipalId,
        source: Option<&crate::KtSource>,
    ) -> Result<MailEncryptionBinding> {
        let binding = self
            .key_binding(principal, BindingRole::MailEncryption, None, source)
            .await?;
        Ok(MailEncryptionBinding {
            principal,
            fingerprint: binding.key_fingerprint,
            expires_at: binding.expires_at,
        })
    }

    /// `principal`'s live binding of `role`, of `key` where one is named, read again from
    /// `source` when the lookup held here cannot decide.
    async fn key_binding(
        &self,
        principal: rtk_types::PrincipalId,
        role: BindingRole,
        key: Option<Vec<u8>>,
        source: Option<&crate::KtSource>,
    ) -> Result<ExternalKeyRoleBinding> {
        match (
            self.held_key_binding(principal, role, key.clone()).await,
            source,
        ) {
            // What this endpoint holds may predate the binding, its revocation or the last hour:
            // a fresh lookup is read from KT before deciding.
            (
                Err(crate::SdkError::Outcome(
                    rtk_types::Outcome::PolicyInputStale | rtk_types::Outcome::NotFound,
                )),
                Some(source),
            ) => {
                self.refresh_principal_kt(source, principal).await?;
                self.held_key_binding(principal, role, key).await
            }
            (held, _) => held,
        }
    }

    async fn held_key_binding(
        &self,
        principal: rtk_types::PrincipalId,
        role: BindingRole,
        key: Option<Vec<u8>>,
    ) -> Result<ExternalKeyRoleBinding> {
        self.run(move |ctx| {
            // Freshness and inclusion are proven on this proof, the one whose attributes are read.
            let proof = held_proof(ctx, principal)?;
            let entry = fresh_entry(ctx, &proof, principal)?;
            let role = role.kt_name();
            entry
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    rtk_kt::KtAttribute::ExternalKeyRole(binding)
                        if binding.role == role
                            && key
                                .as_ref()
                                .is_none_or(|key| *key == binding.key_fingerprint)
                            && rtk_kt::verify_role_binding(
                                binding,
                                proof.lookup.head.size,
                                ctx.now,
                            )
                            .is_ok() =>
                    {
                        Some(binding.clone())
                    }
                    _ => None,
                })
                .ok_or(crate::SdkError::Outcome(rtk_types::Outcome::NotFound))
        })
        .await
    }
}

/// The newest lookup of `principal` this endpoint holds.
fn held_proof(
    ctx: &crate::endpoint::Ctx<'_>,
    principal: rtk_types::PrincipalId,
) -> Result<crate::KtProof> {
    crate::facts::load(ctx.tx, principal)?
        .ok_or(crate::SdkError::Outcome(rtk_types::Outcome::NotFound))?
        .kt
        .into_iter()
        .filter(|proof| {
            matches!(
                proof.lookup.identifier,
                rtk_kt::LookupIdentifier::Principal(_)
            )
        })
        .max_by_key(|proof| proof.lookup.head.size)
        .ok_or(crate::SdkError::Outcome(
            rtk_types::Outcome::PolicyInputStale,
        ))
}

/// `principal`'s entry as `proof` shows it, where its witnessed head is fresh within
/// `kt-max-staleness` (§7.6); `policy-input-stale` otherwise.
fn fresh_entry(
    ctx: &crate::endpoint::Ctx<'_>,
    proof: &crate::KtProof,
    principal: rtk_types::PrincipalId,
) -> Result<KtEntry> {
    let log = crate::partner::log_of_principal(ctx.tx, &ctx.inner.trust, principal)?;
    Ok(log.principal_entry(ctx, principal, proof)?.clone())
}

impl crate::Endpoint {
    /// `principal`'s KT entry, proven in the log at a witnessed head fresh within
    /// `kt-max-staleness` (§7.6), read from `source` where there is one and it answers, else from
    /// the newest lookup this endpoint holds. A principal this endpoint shares no space with is
    /// found by its identifier alone. Without such a proof this fails closed with
    /// `policy-input-stale`: nothing is sealed to a key without one.
    pub async fn proven_kt_entry(
        &self,
        principal: rtk_types::PrincipalId,
        source: Option<&crate::KtSource>,
    ) -> Result<KtEntry> {
        Ok(self.proven_kt(principal, source).await?.lookup.entry)
    }

    /// The lookup [`Self::proven_kt_entry`] reads the entry from, for somebody who checks it again.
    async fn proven_kt(
        &self,
        principal: rtk_types::PrincipalId,
        source: Option<&crate::KtSource>,
    ) -> Result<crate::KtProof> {
        if let Some(source) = source
            && self
                .run(move |ctx| {
                    Ok(crate::facts::load(ctx.tx, principal)?.is_none()
                        && !crate::partner::orgs(ctx.tx)?.is_empty())
                })
                .await?
        {
            return Ok(self.proof_of_stranger(source, principal).await?.1);
        }
        let read = match source {
            Some(source) => {
                let source = self.log_source(source, principal).await?;
                crate::transparency::fetch_proof(&source.network, &source.broker, principal)
                    .await
                    .ok()
            }
            None => None,
        };
        // A lookup of a principal whose facts are held passes their fork checks and is kept.
        if let Some(proof) = &read
            && let Some(mut facts) = self
                .run(move |ctx| crate::facts::load(ctx.tx, principal))
                .await?
            && !facts.kt.contains(proof)
        {
            facts.kt.push(proof.clone());
            self.record_principal(facts).await?;
        }
        self.run(move |ctx| {
            let proof = match read {
                Some(proof) => proof,
                None => held_proof(ctx, principal)?,
            };
            fresh_entry(ctx, &proof, principal)?;
            Ok(proof)
        })
        .await
        .map_err(|error| match error {
            // A principal nothing is known of has no evidence here, which is not its refusal.
            crate::SdkError::Outcome(rtk_types::Outcome::NotFound) => {
                crate::SdkError::Outcome(rtk_types::Outcome::PolicyInputStale)
            }
            error => error,
        })
    }

    /// Whether the org's identity authority has named a device this principal decides on
    /// ([`Self::named_key`]), so that asking for a confirmation there can lead to anything.
    pub async fn deciding_device_named(&self) -> Result<bool> {
        self.run(|ctx| {
            let trust = &ctx.inner.trust;
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?
                .ok_or(crate::SdkError::Outcome(rtk_types::Outcome::NotAdmitted))?;
            let devices = facts.device_set_with_trust(ctx.tx, ctx.now, trust)?;
            for device in devices.active_devices() {
                let named = crate::posture::signed(ctx.tx, trust, device, ctx.now)?
                    .and_then(|posture| posture.statement.issued?.named);
                if named.is_some_and(|named| !named.statement.controllers.is_empty()) {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
    }

    /// The evidence for whose key the key of `principal`'s `device` is, for a custodian that takes
    /// no key on this endpoint's word (§7.11, §17.5): what the org's identity authority says of it
    /// and the log's current entry. `policy-input-stale` until the authority has named the device,
    /// which it does in the declarations it journals.
    pub async fn named_key(
        &self,
        principal: rtk_types::PrincipalId,
        device: rtk_types::DeviceId,
        source: Option<&crate::KtSource>,
    ) -> Result<NamedKey> {
        let issued = self
            .run(move |ctx| {
                let posture = crate::posture::signed(ctx.tx, &ctx.inner.trust, device, ctx.now)?
                    .map(|signed| signed.statement)
                    .filter(|posture| posture.principal == principal);
                Ok(posture.and_then(|posture| posture.issued))
            })
            .await?;
        let stale = || crate::SdkError::Outcome(rtk_types::Outcome::PolicyInputStale);
        let issued = issued.ok_or_else(stale)?;
        Ok(NamedKey {
            named: issued.named.ok_or_else(stale)?,
            authority: issued.authority,
            proof: self.proven_kt(principal, source).await?,
        })
    }
}

/// What shows whose key a device's key is ([`crate::Endpoint::named_key`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedKey {
    /// The identity authority that says it.
    pub authority: rtk_identity::IdentityAuthorityKeyCertificate,
    /// Its word.
    pub named: rtk_proto::Signed<rtk_identity::NamedDevice>,
    /// The principal's current log entry.
    pub proof: crate::KtProof,
}
