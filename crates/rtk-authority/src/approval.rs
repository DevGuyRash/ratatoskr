//! F1/F3 approval-service keys, reviewed versions and named-approver ceremonies.
use crate::{
    Authority, Error, OperatorCommand, PrincipalRecord, Result,
    error::{denied, missing},
    persistence::{encode, key},
};
use rtk_crypto::{KeyClass, KeyStore, SigningKey, VerifyingKey};
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, ConsentDecision,
    ConsentManifest, ControllerStatement, ControllerStatementBody, Proposal, Signed,
    SignedControllerStatement, Statement,
};
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DurationMs, Outcome, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize};
pub const APPROVAL_CEREMONY_LIFETIME: DurationMs = DurationMs::from_millis(600_000);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionApprovalKey {
    pub principal: PrincipalId,
    pub accountable_operator: PrincipalId,
    /// Signed deployment declarations; these are not hardware attestation.
    pub operator_separation: rtk_types::ControllerSeparation,
    pub keys_on_agent_host: bool,
}
/// The approval service's non-exporting controller (§25 F1). The service supplies
/// only the closed statement after checking policy and any required ceremonies.
pub trait ApprovalSigner: Send + Sync {
    fn public_key(&self, principal: PrincipalId) -> Result<VerifyingKey>;
    fn sign(&self, statement: &ControllerStatement) -> Result<rtk_crypto::Signature>;
}

pub(crate) enum ApprovalSource {
    Unconfigured,
    SeparateService,
    External(std::sync::Arc<dyn ApprovalSigner>),
}

pub fn approval_key_name(principal: PrincipalId) -> String {
    format!("rtk-authority.approval.{principal}")
}
/// Reviewed rules plus exact statement bodies for non-manifest actions. A digest is an exact
/// commitment, never a wildcard or a caller assertion that an action fits a policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewedManifest {
    pub org: rtk_types::OrgId,
    pub manifest: ConsentManifest,
    pub author: PrincipalId,
    pub reviewer: PrincipalId,
    pub reviewed_at: Timestamp,
    pub permitted_bodies: Vec<ControllerStatementBody>,
    pub approvers: Vec<PrincipalId>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAuthorship {
    pub author: PrincipalId,
    pub device: rtk_types::DeviceId,
    pub manifest: ConsentManifest,
}
impl Statement for ManifestAuthorship {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.authority.manifest-authorship", KeyClass::Device)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestReview {
    pub version: ReviewedManifest,
    pub authorship: Signed<ManifestAuthorship>,
    pub confirmation: Signed<CeremonyConfirmation>,
    pub self_review: bool,
}
impl Statement for ManifestReview {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.authority.manifest-review-receipt",
            KeyClass::IdentityAuthority,
        )
    }
}
impl ReviewedManifest {
    pub fn proposal(&self) -> Result<Proposal> {
        let digest = rtk_proto::tagged_digest("ratatoskr.authority.manifest-review", self)?;
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(Proposal {
            id: ProposalId::from_bytes(id),
            class: CeremonyClass::ConsentLoosening,
            principal: self.reviewer,
            decision: encode(self)?,
            created_at: self.reviewed_at,
            expiry: self
                .reviewed_at
                .checked_add(APPROVAL_CEREMONY_LIFETIME)
                .ok_or_else(denied)?,
        })
    }
    pub fn render(&self) -> Result<String> {
        let reference = rtk_policy::reference_agent_manifest(
            self.manifest.issued_at,
            self.manifest.principal,
            &rtk_policy::AgentConsentPolicy {
                own_org: Some(self.org),
                ..Default::default()
            },
        )
        .map_err(|e| Error::Refused(rtk_types::HasOutcome::outcome(&e)))?;
        let loosenings = rtk_policy::loosenings(&reference, &self.manifest);
        let rendered = serde_json::to_string_pretty(&(
            "Proposed version and permitted statements",
            self,
            "Reference manifest",
            &reference,
            "Loosenings against reference",
            loosenings,
        ))
        .map_err(|_| Error::Refused(Outcome::Malformed))?;
        Ok(format!(
            "Review org agent manifest. Every listed loosening requires review. Self-review: {}.\n{rendered}",
            self.author == self.reviewer
        ))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignRequest {
    pub statement: SignedControllerStatement,
    pub operator: PrincipalId,
    pub confirmation: Option<Signed<CeremonyConfirmation>>,
    pub exception: Option<Signed<CeremonyConfirmation>>,
}
/// Stable proposal for an operator or second org approver, bound to the entire statement.
pub fn approval_proposal(
    statement: &ControllerStatement,
    principal: PrincipalId,
) -> Result<Proposal> {
    let digest = rtk_proto::tagged_digest(
        "ratatoskr.authority.approval-proposal",
        &(statement, principal),
    )?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(Proposal {
        id: ProposalId::from_bytes(id),
        class: CeremonyClass::HumanApproval,
        principal,
        decision: encode(statement)?,
        created_at: statement.signed_at,
        expiry: statement
            .signed_at
            .checked_add(APPROVAL_CEREMONY_LIFETIME)
            .ok_or_else(denied)?,
    })
}
pub fn render_approval(statement: &ControllerStatement) -> Result<String> {
    Ok(format!(
        "Approve the following controller statement. This approval does not grant rights or membership.\n{}",
        rtk_policy::render_statement(statement)
            .map_err(|e| Error::Refused(rtk_types::HasOutcome::outcome(&e)))?
    ))
}

impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    /// Use the external signer for all agents. Errors never select the local store.
    pub fn with_approval_signer(mut self, signer: impl ApprovalSigner + 'static) -> Self {
        self.approval_signer = ApprovalSource::External(std::sync::Arc::new(signer));
        self
    }

    /// Explicit §12.9 deployment on a separate service without hardware custody.
    pub fn with_separate_approval_service(mut self) -> Self {
        self.approval_signer = ApprovalSource::SeparateService;
        self
    }

    fn signer(&self) -> Result<Option<std::sync::Arc<dyn ApprovalSigner>>> {
        match &self.approval_signer {
            ApprovalSource::Unconfigured => Err(Error::Refused(Outcome::CapabilityAbsent)),
            ApprovalSource::SeparateService => Ok(None),
            ApprovalSource::External(signer) => Ok(Some(signer.clone())),
        }
    }

    pub async fn provision_approval_key(
        &self,
        command: Signed<OperatorCommand<ProvisionApprovalKey>>,
        rng: &mut dyn rtk_crypto::Rng,
    ) -> Result<VerifyingKey> {
        let mut tx = self.begin_write().await?;
        let request = self.operator(&command, &mut tx).await?;
        if request.operator_separation != rtk_types::ControllerSeparation::Cc1 {
            return Err(Error::Refused(Outcome::SeparationRequired));
        }
        if request.keys_on_agent_host {
            return Err(denied());
        }
        let operator: PrincipalRecord = self
            .db
            .read(key("principal", &request.accountable_operator)?)
            .await?
            .ok_or_else(missing)?;
        if operator.revoked
            || operator.enrollment.credential.statement.kind != rtk_proto::PrincipalKind::Human
        {
            return Err(denied());
        }
        if let Some(old) = self
            .db
            .read::<PrincipalId>(key("approval-operator", &request.principal)?)
            .await?
            && old != request.accountable_operator
        {
            return Err(denied());
        }
        let principal = request.principal;
        let previous: Option<VerifyingKey> = self.db.read(key("approval-key", &principal)?).await?;
        let signer = self.signer()?;
        let keys = self.keys.clone();
        let name = approval_key_name(request.principal);
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        let mut rng = rtk_crypto::SeededRng::from_seed(*seed);
        let public = self
            .compute
            .submit(move || -> Result<_> {
                if let Some(signer) = signer {
                    return signer.public_key(principal);
                }
                if let Some(key) = keys.signing_key(&name)? {
                    if key.class() != KeyClass::Controller {
                        return Err(denied());
                    }
                    return Ok(key.verifying_key());
                }
                if previous.is_some() {
                    return Err(missing());
                }
                let key = SigningKey::generate(&mut rng, KeyClass::Controller);
                keys.put_signing_key(&name, &key)?;
                Ok(key.verifying_key())
            })?
            .await??;
        if previous.is_some_and(|held| held != public) {
            return Err(denied());
        }
        let owner = key("approval-key-owner", &public)?;
        if self
            .db
            .read::<PrincipalId>(owner)
            .await?
            .is_some_and(|held| held != principal)
        {
            return Err(denied());
        }
        tx.changes.push(self.db.change(owner, &principal).await?);
        let operator_key = operator
            .enrollment
            .credential
            .statement
            .controller_set
            .as_ref()
            .and_then(|set| set.keys().first())
            .cloned()
            .ok_or_else(missing)?;
        let default_set = rtk_identity::default_org_managed_set([
            rtk_identity::ControllerKeyInfo {
                key: rtk_proto::KeyMaterial::Ed25519(public),
                separation: rtk_types::ControllerSeparation::Cc1,
                on_agent_host: false,
            },
            rtk_identity::ControllerKeyInfo {
                key: operator_key,
                separation: request.operator_separation,
                on_agent_host: request.keys_on_agent_host,
            },
            rtk_identity::ControllerKeyInfo {
                key: rtk_proto::KeyMaterial::Ed25519(self.config.org_recovery_controller),
                separation: rtk_types::ControllerSeparation::Cc1,
                on_agent_host: false,
            },
        ])?;
        tx.changes.push(
            self.db
                .change(key("org-controller-set", &request.principal)?, &default_set)
                .await?,
        );
        tx.changes.push(
            self.db
                .change(key("approval-key", &request.principal)?, &public)
                .await?,
        );
        tx.changes.push(
            self.db
                .change(
                    key("approval-operator", &request.principal)?,
                    &request.accountable_operator,
                )
                .await?,
        );
        self.db.commit(tx).await?;
        Ok(public)
    }
    pub async fn org_managed_controllers(
        &self,
        principal: PrincipalId,
    ) -> Result<rtk_proto::ControllerSet> {
        self.db.sync().await?;
        self.db
            .read(key("org-controller-set", &principal)?)
            .await?
            .ok_or_else(missing)
    }
    /// Who holds each key of `principal`'s org-managed set (§25 F1), as this deployment set it up:
    /// the approval service made its key here, the accountable operator is the one the
    /// operators' command named with a key off the agent's host, and the recovery controller is
    /// the one the org's root-signed configuration names.
    pub async fn org_controller_custody(
        &self,
        principal: PrincipalId,
    ) -> Result<rtk_identity::SignedOrgCustody> {
        let set = self.org_managed_controllers(principal).await?;
        let approval: VerifyingKey = self
            .db
            .read(key("approval-key", &principal)?)
            .await?
            .ok_or_else(missing)?;
        let operator: PrincipalId = self
            .db
            .read(key("approval-operator", &principal)?)
            .await?
            .ok_or_else(missing)?;
        let keys = set
            .keys()
            .iter()
            .map(|material| {
                let holder = match material {
                    rtk_proto::KeyMaterial::Ed25519(key) if *key == approval => {
                        rtk_identity::OrgHolder::ApprovalService
                    }
                    rtk_proto::KeyMaterial::Ed25519(key)
                        if *key == self.config.org_recovery_controller =>
                    {
                        rtk_identity::OrgHolder::Recovery
                    }
                    _ => rtk_identity::OrgHolder::Operator(operator),
                };
                Ok((material.id()?, holder))
            })
            .collect::<Result<_>>()?;
        let custody = self
            .sign(rtk_identity::OrgControllerCustody {
                principal,
                keys,
                at: self.clock.now(),
            })
            .await?;
        Ok(rtk_identity::SignedOrgCustody {
            custody,
            authority: self.config.authority.clone(),
        })
    }
    /// Sign what this authority's deployment declares of a principal it certified (§12.1, §12.9).
    pub async fn sign_declaration<T: Statement + Send + 'static>(
        &self,
        principal: PrincipalId,
        declaration: T,
    ) -> Result<Signed<T>> {
        let record = self.principal(principal).await?;
        if record.revoked || self.clock.now() >= record.enrollment.credential.statement.expiry {
            return Err(missing());
        }
        self.sign(declaration).await
    }
    pub(crate) async fn validate_org_managed_plan(
        &self,
        plan: &crate::EnrollmentPlan,
    ) -> Result<()> {
        let expected: rtk_proto::ControllerSet = self
            .db
            .read(key("org-controller-set", &plan.principal)?)
            .await?
            .ok_or_else(missing)?;
        if plan.controllers.as_ref() != Some(&expected) {
            return Err(denied());
        }
        Ok(())
    }
    /// §20.1 condition 1 for `confirmed`, which a device of `person` signed: a separate device, or a
    /// security key that is their controller, touched where no agent reaches them (§25 B3). The
    /// entry this authority keeps of them says both, from their journal.
    pub(crate) async fn require_separated(
        &self,
        person: &PrincipalRecord,
        confirmed: &CeremonyConfirmation,
    ) -> Result<()> {
        let refused = || Error::Refused(Outcome::SeparationRequired);
        match confirmed.channel {
            CeremonyChannel::SeparateDevice => Ok(()),
            CeremonyChannel::HardwareAuthenticator(_) => {
                let entry = self.kt_entry(person).await?;
                let key = entry
                    .touch_key(confirmed, self.clock.now())
                    .ok_or_else(refused)?;
                rtk_identity::verify_listed_presence(key, confirmed)?;
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Admission,
                    "a security key confirmed a decision where no agent reaches its person",
                    device = confirmed.device
                );
                Ok(())
            }
            CeremonyChannel::SharedShell => Err(refused()),
        }
    }
    pub(crate) async fn ceremony(
        &self,
        proposal: &Proposal,
        rendered: &str,
        confirmation: &Signed<CeremonyConfirmation>,
    ) -> Result<()> {
        let c = &confirmation.statement;
        let now = self.clock.now();
        let public = self.active_device(c.device).await?;
        let principal: PrincipalId = self
            .db
            .read(key("device", &c.device)?)
            .await?
            .ok_or_else(missing)?;
        let human: PrincipalRecord = self
            .db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)?;
        if human.enrollment.credential.statement.kind != rtk_proto::PrincipalKind::Human {
            return Err(Error::Refused(Outcome::SeparationRequired));
        }
        self.require_separated(&human, c).await?;
        if proposal.class == CeremonyClass::HumanApproval
            && c.channel == CeremonyChannel::SeparateDevice
        {
            let set = self.device_set(&human).await?.ok_or_else(denied)?;
            rtk_identity::require_human_separation(
                Some(confirmation),
                Some(&set),
                proposal,
                rendered,
            )?;
        } else {
            confirmation.verify(&public)?;
        }
        if principal != proposal.principal
            || c.proposal != proposal.id
            || c.class != proposal.class
            || c.decision != CeremonyDecision::Confirm
            || proposal.created_at.is_ahead_of(c.confirmed_at)
            || c.confirmed_at.is_ahead_of(now)
            || now >= proposal.expiry
            || c.rendered != rtk_proto::rendered_digest(proposal, rendered)?
        {
            return Err(Error::CeremonyRequired {
                proposal: proposal.id,
            });
        }
        Ok(())
    }
    pub async fn review_manifest(
        &self,
        command: Signed<OperatorCommand<ReviewedManifest>>,
        confirmation: Signed<CeremonyConfirmation>,
        authorship: Signed<ManifestAuthorship>,
    ) -> Result<Signed<ManifestReview>> {
        let mut tx = self.begin_write().await?;
        let version = self.operator(&command, &mut tx).await?;
        let author = authorship.verify(&self.active_device(authorship.statement.device).await?)?;
        if author.author != version.author
            || author.manifest != version.manifest
            || self
                .db
                .read::<PrincipalId>(key("device", &author.device)?)
                .await?
                != Some(author.author)
            || version.org != self.config.org
            || !self.config.security_owners.contains(&version.reviewer)
        {
            return Err(denied());
        }
        if version.reviewed_at > self.clock.now()
            || version.approvers.is_empty()
            || version.permitted_bodies.len() > 1024
        {
            return Err(denied());
        }
        let self_review = version.author == version.reviewer;
        if self_review && self.config.operators.len() != 1 {
            return Err(denied());
        }
        self.ceremony(&version.proposal()?, &version.render()?, &confirmation)
            .await?;
        if let Some(old) = self
            .db
            .read::<ManifestReview>(key("manifest-review", &version.manifest.principal)?)
            .await?
            && (version.manifest.version <= old.version.manifest.version
                || version.reviewed_at < old.version.reviewed_at)
        {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        for rule in &version.manifest.rules {
            if rule.decision() == ConsentDecision::Allow
                && rule.expiry().is_none_or(|e| {
                    e <= version.reviewed_at
                        || e.saturating_since(version.reviewed_at) > DurationMs::from_days(30)
                })
            {
                return Err(denied());
            }
        }
        let review = ManifestReview {
            version,
            authorship,
            confirmation,
            self_review,
        };
        tx.changes.push(
            self.db
                .change(
                    key("manifest-review", &review.version.manifest.principal)?,
                    &review,
                )
                .await?,
        );
        self.db.commit(tx).await?;
        self.sign(review).await
    }
    /// Verifiable provenance includes the rendering-bound human decision and self-review label.
    /// Endpoints obtain this alongside any automatically renewed manifest they evaluate.
    pub async fn manifest_review(&self, principal: PrincipalId) -> Result<Signed<ManifestReview>> {
        self.db.sync().await?;
        let review: ManifestReview = self
            .db
            .read(key("manifest-review", &principal)?)
            .await?
            .ok_or_else(missing)?;
        self.sign(review).await
    }
    /// Issue only what the current security owner review authorizes. The requesting
    /// device supplies no rules and cannot select an operator or an approval key (§25 F3).
    pub async fn renew_consent(
        &self,
        signed: Signed<rtk_proto::ConsentRenewal>,
    ) -> Result<Signed<rtk_proto::ConsentReissue>> {
        let request = &signed.statement;
        let principal = request.principal;
        let record = self.principal(principal).await?;
        if !record
            .devices
            .iter()
            .any(|d| d.statement.device == request.device)
            || record.enrollment.credential.statement.kind != rtk_proto::PrincipalKind::Agent
        {
            return Err(denied());
        }
        signed.verify(&self.active_device(request.device).await?)?;
        let review = self.manifest_review(principal).await?.statement.version;
        if self.clock.now().saturating_since(review.reviewed_at) > DurationMs::from_days(90) {
            return Err(Error::Refused(Outcome::PolicyInputStale));
        }
        let statement = rtk_policy::org_reissue(
            &review.manifest,
            request.base_version,
            request.at,
            review.reviewed_at,
        )
        .map_err(|_| denied())?;
        let operator = self
            .db
            .read(key("approval-operator", &principal)?)
            .await?
            .ok_or_else(missing)?;
        let issued = self
            .cosign(CosignRequest {
                statement: SignedControllerStatement::sign_ed25519(statement, &[])?,
                operator,
                confirmation: None,
                exception: None,
            })
            .await?;
        self.sign(rtk_proto::ConsentReissue {
            request: signed.statement,
            reviewed_at: review.reviewed_at,
            signatures: issued.signatures,
        })
        .await
    }

    /// Co-signs only the exact reviewed bounds, or a statement approved in the service by a
    /// named approver other than the requesting operator. A service signature is never itself
    /// evidence of a human-required approval.
    pub async fn cosign(&self, request: CosignRequest) -> Result<SignedControllerStatement> {
        let mut tx = self.begin_write().await?;
        let statement = &request.statement.statement;
        let principal = statement.principal;
        if self
            .db
            .read::<PrincipalId>(key("approval-operator", &principal)?)
            .await?
            != Some(request.operator)
        {
            return Err(denied());
        }
        let record: PrincipalRecord = self
            .db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)?;
        if record.revoked
            || self.clock.now() >= record.enrollment.credential.statement.expiry
            || record
                .high_risk_withheld_until
                .is_some_and(|t| t > self.clock.now())
        {
            return Err(denied());
        }
        let review: ManifestReview = self
            .db
            .read(key("manifest-review", &principal)?)
            .await?
            .ok_or_else(missing)?;
        let fresh = review.version.reviewed_at <= self.clock.now()
            && self
                .clock
                .now()
                .saturating_since(review.version.reviewed_at)
                <= DurationMs::from_days(90);
        if !fresh {
            return Err(Error::Refused(Outcome::PolicyInputStale));
        }
        let set = record
            .enrollment
            .credential
            .statement
            .controller_set
            .as_ref()
            .ok_or_else(missing)?;
        let service_key: VerifyingKey = self
            .db
            .read(key("approval-key", &principal)?)
            .await?
            .ok_or_else(missing)?;
        if !set
            .keys()
            .contains(&rtk_proto::KeyMaterial::Ed25519(service_key))
        {
            return Err(denied());
        }
        let body = statement.body.opened();
        let routine = match body {
            ControllerStatementBody::ConsentReplace(m)
            | ControllerStatementBody::ConsentLoosen(m) => rtk_policy::org_reissue(
                &review.version.manifest,
                m.base_version.unwrap_or_default(),
                statement.signed_at,
                review.version.reviewed_at,
            )
            .is_ok_and(|expected| expected.body.next_manifest() == Some(m)),
            ControllerStatementBody::ConsentNarrow(m) => {
                m.principal == principal
                    && rtk_policy::validate_narrowing(&review.version.manifest, m).is_ok()
            }
            _ => false,
        };
        let within = routine || review.version.permitted_bodies.contains(body);
        if !routine {
            let proposal = approval_proposal(statement, request.operator)?;
            let confirmation = request
                .confirmation
                .as_ref()
                .ok_or(Error::CeremonyRequired {
                    proposal: proposal.id,
                })?;
            self.ceremony(&proposal, &render_approval(statement)?, confirmation)
                .await?;
            // At least one non-service key in the subject's current controller set signs.
            let count = rtk_identity::valid_controller_signature_count(
                set,
                &request.statement,
                &[],
                self.clock.now(),
                self.clock.now(),
                self.clock.now(),
                rtk_types::defaults::KT_MAX_STALENESS,
                None,
            )?;
            if count == 0 || (count == 1 && request.statement.verify_ed25519(&service_key)?) {
                return Err(denied());
            }
        }
        if !within {
            let c = request.exception.as_ref().ok_or_else(denied)?;
            let approver: PrincipalId = self
                .db
                .read(key("device", &c.statement.device)?)
                .await?
                .ok_or_else(missing)?;
            if approver == request.operator || !review.version.approvers.contains(&approver) {
                return Err(denied());
            }
            self.ceremony(
                &approval_proposal(statement, approver)?,
                &render_approval(statement)?,
                c,
            )
            .await?;
        }
        if statement.signed_at > self.clock.now()
            || self.clock.now().saturating_since(statement.signed_at) > APPROVAL_CEREMONY_LIFETIME
        {
            return Err(denied());
        }
        let keys = self.keys.clone();
        let signer = self.signer()?;
        let mut signed = request.statement;
        signed = self
            .compute
            .submit(move || -> Result<_> {
                let closed = signed.statement.closed();
                let class = closed.statement_class();
                let signature = match signer {
                    Some(signer) => signer.sign(&closed)?,
                    None => keys
                        .signing_key(&approval_key_name(principal))?
                        .ok_or_else(missing)?
                        .sign(class, &*closed)?,
                };
                service_key.verify(class, &*closed, &signature)?;
                let id = rtk_proto::KeyMaterial::Ed25519(service_key).id()?;
                signed.signatures.retain(|(existing, _)| *existing != id);
                signed
                    .signatures
                    .push((id, rtk_proto::ControllerSignature::Ed25519(signature)));
                Ok(signed)
            })?
            .await??;
        tx.changes.push(
            self.db
                .change(key("approval-issued", &signed.digest()?)?, &signed)
                .await?,
        );
        self.db.commit(tx).await?;
        Ok(signed)
    }
}
