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
pub const MAX_PENDING_DEVICE_CODES: usize = 4096;

/// Opaque broker-derived identity for an unenrolled headless requester. The broker must derive
/// this from its connection/session state; it is never supplied in the enrollment body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceCodeRequester([u8; 32]);
impl DeviceCodeRequester {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Display the code only to the enrolling user. It is not written to storage or diagnostics.
pub struct DeviceCode {
    pub ticket: EnrollmentTicket,
    pub token: EnrollmentToken,
    pub user_code: String,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct PendingDevice {
    ticket: EnrollmentTicket,
    #[serde(skip)]
    requester: [u8; 32],
    code_digest: [u8; 32],
    proved: Option<(DeviceId, VerifyingKey)>,
    proposal: Option<Proposal>,
    result: Option<EnrollmentResult>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSelection {
    pub code_digest: [u8; 32],
    /// Controller/custody policy supplied by the approving human, never by the headless caller.
    pub plan: EnrollmentPlan,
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
            "Enroll this agent. The following typed fields become its credential and device certificate. The controller and recovery keys must be held outside the agent's control. The approving human signs this certificate.\n{}",
            serde_json::to_string_pretty(self).map_err(|_| Error::Refused(Outcome::Malformed))?
        ))
    }
}
impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    /// `requester` comes from the broker's authenticated session (e.g. the result of
    /// authenticate_device), never from request-body data. The enrolling target is
    /// separate: changing it must not buy another caller's quota or pending slots.
    pub async fn begin_device_code(
        &self,
        requester: PrincipalId,
        principal: PrincipalId,
        rng: &mut dyn Rng,
    ) -> Result<DeviceCode> {
        let mut requester_key = [0; 32];
        requester_key[..16].copy_from_slice(requester.as_bytes());
        self.begin_device_code_inner(requester_key, Some(requester), principal, rng)
            .await
    }

    /// Begin device-code enrollment from a headless machine. The broker supplies the opaque
    /// requester key, so no registered principal is required before the code is displayed.
    pub async fn begin_device_code_headless(
        &self,
        requester: DeviceCodeRequester,
        principal: PrincipalId,
        rng: &mut dyn Rng,
    ) -> Result<DeviceCode> {
        self.begin_device_code_inner(requester.0, None, principal, rng)
            .await
    }

    async fn begin_device_code_inner(
        &self,
        requester_key: [u8; 32],
        authenticated: Option<PrincipalId>,
        principal: PrincipalId,
        rng: &mut dyn Rng,
    ) -> Result<DeviceCode> {
        self.db.sync().await?;
        if let Some(requester) = authenticated {
            let caller = self.principal(requester).await?;
            if caller.revoked || self.clock.now() >= caller.enrollment.credential.statement.expiry {
                return Err(missing());
            }
        }
        self.rate_limit(
            crate::authority::RateTable::DeviceCode,
            key("device-code-begins", &requester_key)?,
            5,
        )
        .await?;
        if self.db.raw(key("reissue", &principal)?).await?.is_some() {
            return Err(denied());
        }
        let (ticket, token) = EnrollmentTicket::issue(
            TicketIssuer::Org(self.config.org),
            self.config.org,
            Some(principal),
            EnrollmentMode::DeviceCode,
            self.clock.now(),
            DEVICE_CODE_LIFETIME,
            rng,
        )?;
        let mut bytes = [0; 5];
        rng.fill_bytes(&mut bytes);
        let user_code: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        let code_digest = rtk_crypto::sha256(user_code.as_bytes());
        let ticket_copy = crate::persistence::decode(&encode(&ticket)?)?;
        let mut pending = self.pending_devices.lock().await;
        pending.retain(|_, entry| entry.ticket.expiry > self.clock.now());
        if pending
            .values()
            .filter(|entry| entry.requester == requester_key)
            .count()
            >= 5
        {
            return Err(crate::error::overloaded(DurationMs::from_millis(60_000)));
        }
        if pending.len() >= MAX_PENDING_DEVICE_CODES {
            return Err(crate::error::overloaded(DurationMs::from_millis(60_000)));
        }
        if pending.contains_key(&ticket.id.0)
            || pending
                .values()
                .any(|entry| entry.code_digest == code_digest)
        {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        pending.insert(
            ticket.id.0,
            PendingDevice {
                ticket: ticket_copy,
                requester: requester_key,
                code_digest,
                proved: None,
                proposal: None,
                result: None,
            },
        );
        Ok(DeviceCode {
            ticket,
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
        let mut pending = self.pending_devices.lock().await;
        let pending = pending.get_mut(&id.0).ok_or_else(missing)?;
        let mut ticket: EnrollmentTicket = crate::persistence::decode(&encode(&pending.ticket)?)?;
        let now = self.clock.now();
        let (ticket, claim) = self
            .compute
            .submit(move || {
                let claim = ticket.redeem(&token, &proof, now)?;
                Ok::<_, Error>((ticket, claim))
            })?
            .await??;
        pending.ticket = ticket;
        pending.proved = Some((claim.device, claim.device_key));
        Ok(())
    }
    pub async fn device_code_proposal(&self, selection: Signed<CodeSelection>) -> Result<Proposal> {
        self.db.sync().await?;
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
        self.rate_limit(
            crate::authority::RateTable::CodeProbe,
            key("code-probes", &principal)?,
            5,
        )
        .await?;
        let plan = &selection.statement.plan;
        self.validate_plan(plan)?;
        if plan.kind != PrincipalKind::Agent {
            return Err(denied());
        }
        let mut entries = self.pending_devices.lock().await;
        let pending = entries
            .values_mut()
            .find(|entry| entry.code_digest == selection.statement.code_digest)
            .ok_or_else(missing)?;
        if pending.ticket.principal != Some(plan.principal) {
            return Err(denied());
        }
        let id = pending.ticket.id;
        if pending.ticket.expiry <= now || pending.result.is_some() {
            return Err(missing());
        }
        let (device, device_key) = pending.proved.ok_or_else(missing)?;
        if let Some(proposal) = &pending.proposal {
            if proposal.principal != principal {
                return Err(denied());
            }
            let decision: DeviceCodeDecision = crate::persistence::decode(&proposal.decision)?;
            if decision.plan != *plan {
                return Err(denied());
            }
            return Ok(proposal.clone());
        }
        let decision = DeviceCodeDecision {
            plan: plan.clone(),
            certificate: DeviceCertificate {
                device,
                principal: plan.principal,
                device_key,
                client_class: plan.client_class,
                key_custody: plan.key_custody.clone(),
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
            class: CeremonyClass::ApproveOnRedeem,
            principal,
            decision: encode(&decision)?,
            created_at: now,
            expiry: pending.ticket.expiry,
        };
        pending.proposal = Some(proposal.clone());
        Ok(proposal)
    }
    /// An absent/API-only confirmation returns the exact refusal and the stored proposal ID.
    pub async fn approve_device_code(
        &self,
        id: EnrollmentTicketId,
        confirmation: Option<Signed<CeremonyConfirmation>>,
        certificate: Option<Signed<DeviceCertificate>>,
    ) -> Result<EnrollmentResult> {
        let mut tx = self.begin_kt().await?;
        let mut entries = self.pending_devices.lock().await;
        let memory = entries.get_mut(&id.0).ok_or_else(missing)?;
        let mut pending: PendingDevice = crate::persistence::decode(&encode(memory)?)?;
        pending.requester = memory.requester;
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
        self.validate_plan(&decision.plan)?;
        self.charge_device_write(confirmation.statement.device)
            .await?;
        let result = self
            .record_enrollment(&decision.plan, certificate, pending.ticket.id, &mut tx)
            .await?;
        pending.result = Some(result.clone());
        tx.changes
            .push(self.db.change(key("rendezvous", &id)?, &pending).await?);
        self.commit_kt(tx).await?;
        *memory = pending;
        Ok(result)
    }
    /// The pending device proves its key, never the short human code, to retrieve the result.
    pub async fn poll_device_code(
        &self,
        proof: Signed<DeviceCodePoll>,
    ) -> Result<Option<EnrollmentResult>> {
        self.db.sync().await?;
        let pending: PendingDevice = match self
            .db
            .read(key("rendezvous", &proof.statement.ticket)?)
            .await?
        {
            Some(result) => result,
            None => {
                let entries = self.pending_devices.lock().await;
                crate::persistence::decode(&encode(
                    entries.get(&proof.statement.ticket.0).ok_or_else(missing)?,
                )?)?
            }
        };
        if pending.result.is_none() && pending.ticket.expiry <= self.clock.now() {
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
