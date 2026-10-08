//! Headless enrollment: PoP binds the pending key; a live human device signs the certificate.
use crate::{
    Authority, EnrollmentPlan, EnrollmentResult, Error, PrincipalRecord, Result,
    error::{denied, missing},
    persistence::{encode, key},
};
use rtk_crypto::{KeyClass, KeyStore, Rng, StatementClass, VerifyingKey};
use rtk_identity::{
    EnrollmentMode, EnrollmentProof, EnrollmentTicket, EnrollmentTicketId, EnrollmentToken,
    TicketIssuer,
};
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
    DeviceCertificate, PrincipalKind, Proposal, Signed, Statement,
};
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize};
pub const DEVICE_CODE_LIFETIME: DurationMs = DurationMs::from_millis(600_000);

/// Display the code only to the enrolling user. It is not written to storage or diagnostics.
pub struct DeviceCode {
    pub ticket: EnrollmentTicket,
    pub token: EnrollmentToken,
    pub user_code: String,
}
#[derive(Serialize, Deserialize)]
struct PendingDevice {
    ticket: EnrollmentTicket,
    plan: EnrollmentPlan,
    proved: Option<(DeviceId, VerifyingKey)>,
    proposal: Option<Proposal>,
    result: Option<EnrollmentResult>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSelection {
    pub code: String,
    pub approver: DeviceId,
    pub expiry: Timestamp,
}
impl Statement for CodeSelection {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.select-device-code", KeyClass::Device)
    }
}
/// Only typed decision fields enter the confirmation rendering.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodeDecision {
    pub plan: EnrollmentPlan,
    pub certificate: DeviceCertificate,
}
impl DeviceCodeDecision {
    pub fn render(&self) -> Result<String> {
        Ok(format!(
            "Enroll agent {}. Device {}. Device key {:?}. Org-managed: no. Credential and controller digest {:?}. The approving human device signs this certificate.",
            self.plan.principal,
            self.certificate.device,
            self.certificate.device_key.to_bytes(),
            rtk_crypto::sha256(&encode(self)?)
        ))
    }
}
impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    pub async fn begin_device_code(
        &self,
        plan: EnrollmentPlan,
        rng: &mut dyn Rng,
    ) -> Result<DeviceCode> {
        self.validate_plan(&plan)?;
        if plan.kind != PrincipalKind::Agent {
            return Err(denied());
        }
        let mut tx = self.db.begin().await?;
        if self
            .db
            .raw(key("reissue", &plan.principal)?)
            .await?
            .is_some()
        {
            return Err(denied());
        }
        let (ticket, token) = EnrollmentTicket::issue(
            TicketIssuer::Org(self.config.org),
            self.config.org,
            Some(plan.principal),
            EnrollmentMode::DeviceCode,
            self.clock.now(),
            DEVICE_CODE_LIFETIME,
            rng,
        )?;
        let mut bytes = [0; 5];
        rng.fill_bytes(&mut bytes);
        let user_code: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        let code_key = key("device-code", &user_code)?;
        if self.db.raw(code_key).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        tx.changes.push(self.db.change(code_key, &ticket.id).await?);
        let pending = PendingDevice {
            ticket,
            plan,
            proved: None,
            proposal: None,
            result: None,
        };
        tx.changes.push(
            self.db
                .change(key("rendezvous", &pending.ticket.id)?, &pending)
                .await?,
        );
        self.db.commit(tx).await?;
        Ok(DeviceCode {
            ticket: pending.ticket,
            token,
            user_code,
        })
    }
    pub async fn prove_device_code(
        &self,
        id: EnrollmentTicketId,
        token: EnrollmentToken,
        proof: EnrollmentProof,
    ) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let mut pending: PendingDevice = self
            .db
            .read(key("rendezvous", &id)?)
            .await?
            .ok_or_else(missing)?;
        let now = self.clock.now();
        pending = self
            .compute
            .submit(move || {
                let c = pending.ticket.redeem(&token, &proof, now)?;
                pending.proved = Some((c.device, c.device_key));
                Ok::<_, Error>(pending)
            })?
            .await??;
        tx.changes
            .push(self.db.change(key("rendezvous", &id)?, &pending).await?);
        self.db.commit(tx).await
    }
    pub async fn device_code_proposal(&self, selection: Signed<CodeSelection>) -> Result<Proposal> {
        let mut tx = self.db.begin().await?;
        let public = self.active_device(selection.statement.approver).await?;
        selection.verify(&public)?;
        let now = self.clock.now();
        if selection.statement.expiry <= now
            || selection.statement.expiry.saturating_since(now) > DEVICE_CODE_LIFETIME
        {
            return Err(missing());
        }
        let principal: PrincipalId = self
            .db
            .read(key("device", &selection.statement.approver)?)
            .await?
            .ok_or_else(missing)?;
        let human: PrincipalRecord = self
            .db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)?;
        if human.enrollment.credential.statement.kind != PrincipalKind::Human {
            return Err(denied());
        }
        // Authenticated per-human probing bound. A failed probe still consumes its allowance.
        let rate_key = key("code-probes", &principal)?;
        let mut attempts: (Timestamp, u32) = self.db.read(rate_key).await?.unwrap_or((now, 0));
        if now.saturating_since(attempts.0) >= DurationMs::from_millis(60_000) {
            attempts = (now, 0);
        }
        if attempts.1 >= 5 {
            return Err(Error::Refused(Outcome::Overloaded));
        }
        attempts.1 += 1;
        tx.changes.push(self.db.change(rate_key, &attempts).await?);
        self.db.commit(tx).await?;
        let mut tx = self.db.begin().await?;
        let id: EnrollmentTicketId = self
            .db
            .read(key("device-code", &selection.statement.code)?)
            .await?
            .ok_or_else(missing)?;
        let mut pending: PendingDevice = self
            .db
            .read(key("rendezvous", &id)?)
            .await?
            .ok_or_else(missing)?;
        if pending.ticket.expiry <= now || pending.result.is_some() {
            return Err(missing());
        }
        let (device, device_key) = pending.proved.ok_or_else(missing)?;
        if let Some(proposal) = pending.proposal {
            if proposal.principal != principal {
                return Err(denied());
            }
            return Ok(proposal);
        }
        let decision = DeviceCodeDecision {
            plan: pending.plan.clone(),
            certificate: DeviceCertificate {
                device,
                principal: pending.plan.principal,
                device_key,
                client_class: pending.plan.client_class,
                key_custody: pending.plan.key_custody.clone(),
                admitted_by: Admitter::Device(selection.statement.approver),
                issued_at: now,
            },
        };
        let digest =
            rtk_proto::tagged_digest("ratatoskr.authority.device-code-proposal", &(id, &decision))?;
        let mut id_bytes = [0; 16];
        id_bytes.copy_from_slice(&digest[..16]);
        let proposal = Proposal {
            id: ProposalId::from_bytes(id_bytes),
            class: CeremonyClass::FirstDeviceEnrollment,
            principal,
            decision: encode(&decision)?,
            created_at: now,
            expiry: pending.ticket.expiry,
        };
        pending.proposal = Some(proposal.clone());
        tx.changes
            .push(self.db.change(key("rendezvous", &id)?, &pending).await?);
        self.db.commit(tx).await?;
        Ok(proposal)
    }
    /// An absent/API-only confirmation returns the exact refusal and the stored proposal ID.
    pub async fn approve_device_code(
        &self,
        id: EnrollmentTicketId,
        confirmation: Option<Signed<CeremonyConfirmation>>,
        certificate: Option<Signed<DeviceCertificate>>,
    ) -> Result<EnrollmentResult> {
        let mut tx = self.db.begin().await?;
        let mut pending: PendingDevice = self
            .db
            .read(key("rendezvous", &id)?)
            .await?
            .ok_or_else(missing)?;
        let proposal = pending.proposal.as_ref().ok_or_else(missing)?;
        let ceremony_error = || Error::CeremonyRequired {
            proposal: proposal.id,
        };
        let confirmation = confirmation.ok_or_else(ceremony_error)?;
        let certificate = certificate.ok_or_else(ceremony_error)?;
        let public = self.active_device(confirmation.statement.device).await?;
        let owner: PrincipalId = self
            .db
            .read(key("device", &confirmation.statement.device)?)
            .await?
            .ok_or_else(missing)?;
        let decision: DeviceCodeDecision = crate::persistence::decode(&proposal.decision)?;
        let c = confirmation.verify(&public)?;
        certificate.verify(&public)?;
        if proposal.expiry <= self.clock.now()
            || pending.result.is_some()
            || owner != proposal.principal
            || c.proposal != proposal.id
            || c.class != proposal.class
            || c.decision != CeremonyDecision::Confirm
            || c.confirmed_at < proposal.created_at
            || c.confirmed_at > self.clock.now()
            || c.confirmed_at >= proposal.expiry
            || !matches!(
                c.channel,
                CeremonyChannel::SeparateDevice | CeremonyChannel::HardwareAuthenticator
            )
            || c.rendered != rtk_proto::rendered_digest(proposal, &decision.render()?)?
            || decision.certificate != certificate.statement
            || certificate.statement.admitted_by != Admitter::Device(c.device)
        {
            return Err(ceremony_error());
        }
        self.validate_plan(&pending.plan)?;
        let result = self
            .record_enrollment(&pending.plan, certificate, pending.ticket.id, &mut tx)
            .await?;
        pending.result = Some(result.clone());
        tx.changes
            .push(self.db.change(key("rendezvous", &id)?, &pending).await?);
        self.db.commit(tx).await?;
        Ok(result)
    }
    /// The pending device proves its key, never the short human code, to retrieve the result.
    pub async fn poll_device_code(
        &self,
        proof: Signed<DeviceCodePoll>,
    ) -> Result<Option<EnrollmentResult>> {
        self.db.sync().await?;
        let pending: PendingDevice = self
            .db
            .read(key("rendezvous", &proof.statement.ticket)?)
            .await?
            .ok_or_else(missing)?;
        if pending.ticket.expiry <= self.clock.now() {
            return Err(missing());
        }
        let (_, public) = pending.proved.ok_or_else(missing)?;
        proof.verify(&public)?;
        Ok(pending.result)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodePoll {
    pub ticket: EnrollmentTicketId,
}
impl Statement for DeviceCodePoll {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.device-code-poll", KeyClass::Device)
    }
}
