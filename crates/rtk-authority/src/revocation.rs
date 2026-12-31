//! Journal-first revocations and explicit re-identification without inherited authority.
use crate::{
    Authority, EnrollmentPlan, Error, IssuedTicket, OperatorCommand, PrincipalRecord, Result,
    authority::TicketRecord,
    error::{denied, missing},
    persistence::{Transaction, key},
};
use rtk_crypto::{KeyClass, KeyStore, Rng, StatementClass};
use rtk_identity::{EnrollmentMode, EnrollmentTicket, TicketIssuer};
use rtk_proto::{AuthorityEvent, RevocationId, RevocationTarget, Signed, Statement};
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DeviceId, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoke {
    /// Caller-assigned IDs must have their high bit clear; the high-bit range is
    /// reserved for system revocations. IDs in the feed are globally unambiguous.
    pub id: RevocationId,
    pub target: RevocationTarget,
    pub compromised_since: Option<Timestamp>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRevocation {
    pub revoke: Revoke,
    pub issued_at: Timestamp,
    pub expiry: Timestamp,
}
impl Statement for BindingRevocation {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.controller-binding-revocation",
            KeyClass::Controller,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBindingRevocation {
    pub device: DeviceId,
    pub request: BindingRevocation,
}
impl Statement for DeviceBindingRevocation {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.device-binding-revocation",
            KeyClass::Device,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecoveryBindingRevocation(pub DeviceBindingRevocation);
impl Statement for RecoveryBindingRevocation {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.recovery-binding-revocation",
            KeyClass::RecoverySigner,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reidentification {
    pub old: PrincipalId,
    pub replacement: EnrollmentPlan,
    pub procedure_evidence: Vec<Signed<ReidentificationCheck>>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReidentificationMethod {
    OutOfBandHumanCheck,
    AgentReenrollment,
}
/// Each named operator attests the exact subject, successor and completed loss-case check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReidentificationCheck {
    pub operator: rtk_crypto::VerifyingKey,
    pub old: PrincipalId,
    pub new: PrincipalId,
    pub method: ReidentificationMethod,
    pub checked_at: Timestamp,
    pub expiry: Timestamp,
}
impl Statement for ReidentificationCheck {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.reidentification-check",
            KeyClass::Controller,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReissueNotice {
    pub old: PrincipalId,
    pub new: PrincipalId,
    pub at: Timestamp,
    pub objection_until: Timestamp,
    pub vetoed: bool,
    pub finalized: bool,
    pub ticket: rtk_identity::EnrollmentTicketId,
}
impl ReissueNotice {
    pub fn label(&self) -> &'static str {
        "reissued — no continuity"
    }
    pub fn inherits_membership(&self) -> bool {
        false
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReissueVeto {
    pub old: PrincipalId,
    pub new: PrincipalId,
    pub device: DeviceId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReissueVeto {
    pub old: PrincipalId,
    pub new: PrincipalId,
}
impl Statement for RecoveryReissueVeto {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.recovery-reissue-veto",
            KeyClass::RecoverySigner,
        )
    }
}
impl Statement for ReissueVeto {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.reissue-veto", KeyClass::Device)
    }
}

impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    fn binding_revocation_principal(&self, request: &BindingRevocation) -> Result<PrincipalId> {
        let RevocationTarget::ExternalBinding { principal, .. } = request.revoke.target else {
            return Err(denied());
        };
        let now = self.clock.now();
        if request.issued_at.is_ahead_of(now)
            || request.expiry <= now
            || request.expiry <= request.issued_at
            || request.expiry.saturating_since(request.issued_at)
                > rtk_types::DurationMs::from_hours(1)
        {
            return Err(denied());
        }
        Ok(principal)
    }
    pub async fn revoke_binding_by_controllers(
        &self,
        request: BindingRevocation,
        signatures: Vec<(rtk_crypto::VerifyingKey, rtk_crypto::Signature)>,
    ) -> Result<AuthorityEvent> {
        let mut tx = self.begin_kt().await?;
        let principal = self.binding_revocation_principal(&request)?;
        if self.principal(principal).await?.revoked {
            return Err(denied());
        }
        self.controller_signatures(principal, &request, &signatures, true)
            .await?;
        let event = self
            .stage_revocation("revocation", request.revoke, &mut tx)
            .await?;
        self.commit_kt(tx).await?;
        Ok(event)
    }
    pub async fn revoke_binding_by_device_and_recovery(
        &self,
        request: Signed<DeviceBindingRevocation>,
        recovery: rtk_crypto::Signature,
    ) -> Result<AuthorityEvent> {
        let mut tx = self.begin_kt().await?;
        let principal = self.binding_revocation_principal(&request.statement.request)?;
        request.verify(&self.active_device(request.statement.device).await?)?;
        if self
            .db
            .read::<PrincipalId>(key("device", &request.statement.device)?)
            .await?
            != Some(principal)
        {
            return Err(denied());
        }
        let record = self.principal(principal).await?;
        let body = RecoveryBindingRevocation(request.statement.clone());
        record.recovery_key.ok_or_else(missing)?.verify(
            body.statement_class(),
            &body,
            &recovery,
        )?;
        let event = self
            .stage_revocation("revocation", request.statement.request.revoke, &mut tx)
            .await?;
        self.commit_kt(tx).await?;
        Ok(event)
    }
    /// A surviving principal device can remove another device without an operator.
    pub async fn remove_device(
        &self,
        signer: DeviceId,
        request: Signed<rtk_identity::DeviceSetRemoval>,
    ) -> Result<AuthorityEvent> {
        let mut tx = self.begin_kt().await?;
        let public = self.active_device(signer).await?;
        let removal = request.verify(&public)?;
        if self.db.read::<PrincipalId>(key("device", &signer)?).await? != Some(removal.principal)
            || self.clock.now().saturating_since(removal.removed_at)
                > rtk_types::DurationMs::from_hours(1)
        {
            return Err(denied());
        }
        let record = self.principal(removal.principal).await?;
        if removal.removed_at > record.latest_change(self.clock.now()) {
            return Err(denied());
        }
        if record.revoked_devices.contains(&removal.device) {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        if let Some(mut set) = self.device_set(&record).await? {
            set.remove(request.clone(), &public)?;
        }
        let digest = rtk_proto::tagged_digest("ratatoskr.authority.device-removal", &request)?;
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        let event = self
            .stage_revocation(
                "device-revocation",
                Revoke {
                    id: RevocationId::from_bytes(id),
                    target: RevocationTarget::Device {
                        principal: removal.principal,
                        device: removal.device,
                    },
                    compromised_since: None,
                },
                &mut tx,
            )
            .await?;
        tx.changes.push(
            self.db
                .change(key("device-removal", &id)?, &request)
                .await?,
        );
        self.commit_kt(tx).await?;
        Ok(event)
    }
    pub async fn revoke(&self, command: Signed<OperatorCommand<Revoke>>) -> Result<AuthorityEvent> {
        let mut tx = self.begin_kt().await?;
        let action = self.operator(&command, &mut tx).await?;
        let event = self.stage_revocation("revocation", action, &mut tx).await?;
        self.commit_kt(tx).await?;
        Ok(event)
    }
    pub async fn remove_device_by_recovery(
        &self,
        request: Signed<rtk_identity::DeviceSetRecoveryRemoval>,
    ) -> Result<AuthorityEvent> {
        let mut tx = self.begin_kt().await?;
        let record = self.principal(request.statement.principal).await?;
        let public = record.recovery_key.ok_or_else(missing)?;
        let removal = request.verify(&public)?;
        if record.revoked
            || removal.removed_at > self.clock.now()
            || self.clock.now().saturating_since(removal.removed_at)
                > rtk_types::DurationMs::from_hours(1)
        {
            return Err(denied());
        }
        if record.revoked_devices.contains(&removal.device) {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        if let Some(mut set) = self.device_set(&record).await? {
            set.remove_by_recovery(request.clone(), &public)?;
        }
        let digest =
            rtk_proto::tagged_digest("ratatoskr.authority.recovery-device-removal", &request)?;
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        let event = self
            .stage_revocation(
                "recovery-device-revocation",
                Revoke {
                    id: RevocationId::from_bytes(id),
                    target: RevocationTarget::Device {
                        principal: removal.principal,
                        device: removal.device,
                    },
                    compromised_since: None,
                },
                &mut tx,
            )
            .await?;
        tx.changes.push(
            self.db
                .change(key("device-removal", &id)?, &request)
                .await?,
        );
        self.commit_kt(tx).await?;
        Ok(event)
    }
    // The origin is selected by the authenticated handler. The high-bit range is
    // reserved for domain-separated system IDs, so every feed ID is unambiguous
    // and an operator/controller cannot pre-consume a revocation needed for a veto.
    pub(crate) async fn stage_revocation(
        &self,
        origin: &str,
        mut action: Revoke,
        tx: &mut Transaction,
    ) -> Result<AuthorityEvent> {
        if origin == "revocation" {
            if action.id.as_bytes()[0] & 0x80 != 0 {
                return Err(denied());
            }
        } else {
            let digest = rtk_proto::tagged_digest(
                "ratatoskr.authority.system-revocation-id",
                &(origin, action.id),
            )?;
            let mut id = [0; 16];
            id.copy_from_slice(&digest[..16]);
            id[0] |= 0x80;
            action.id = RevocationId::from_bytes(id);
        }
        let now = self.clock.now();
        if action.compromised_since.is_some_and(|t| t > now) {
            return Err(denied());
        }
        let principal = match &action.target {
            RevocationTarget::Principal(p)
            | RevocationTarget::Device { principal: p, .. }
            | RevocationTarget::ExternalBinding { principal: p, .. } => *p,
            _ => return Err(denied()),
        };
        let pk = key("principal", &principal)?;
        let mut record: PrincipalRecord = self.db.read(pk).await?.ok_or_else(missing)?;
        let mut entry = self.kt_entry(&record).await?;
        let mut ids = vec![rtk_kt::LookupIdentifier::Principal(principal)];
        match &action.target {
            RevocationTarget::Principal(_) => {
                record.revoked = true;
                entry.devices.clear();
                entry.custodian_keys.clear();
                if let Some(handle) = &record.enrollment.credential.statement.handle {
                    self.retire_handle(handle, tx, &mut entry).await?;
                    ids.push(rtk_kt::LookupIdentifier::Handle(handle.clone()));
                }
            }
            RevocationTarget::Device { device, .. } => {
                if !record.devices.iter().any(|c| c.statement.device == *device) {
                    return Err(missing());
                }
                record.revoked_devices.insert(*device);
                entry.devices.retain(|d| d.device != *device);
                entry.custodian_keys.retain(|c| c.device != *device);
            }
            RevocationTarget::ExternalBinding { key: binding, .. } => {
                let mut found = false;
                for attr in &mut entry.attributes {
                    if let rtk_kt::KtAttribute::ExternalKeyRole(b) = attr
                        && b.key_fingerprint == binding.0
                    {
                        let position = entry_position(self.db.read(key("kt-count", &())?).await?)?;
                        b.revoked_at = Some(b.revoked_at.map_or(position, |old| old.min(position)));
                        if let Some(time) = action.compromised_since {
                            let position = self.kt_position_after(time).await?;
                            b.compromised_since = Some(
                                b.compromised_since
                                    .map_or(position, |old| old.min(position)),
                            );
                        }
                        found = true;
                    }
                }
                if !found {
                    return Err(missing());
                }
                self.refresh_roles(&mut record, &mut entry).await?;
            }
            _ => return Err(denied()),
        }
        let event = AuthorityEvent::Revocation {
            id: action.id,
            target: action.target,
            compromised_since: action.compromised_since,
            at: now,
        };
        if self.db.raw(key("revocation", &action.id)?).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        tx.changes.push(self.db.change(pk, &record).await?);
        tx.changes.push(
            self.db
                .change(key("revocation", &action.id)?, &event)
                .await?,
        );
        tx.events.push(event.clone());
        self.stage_kt(tx, ids.into_iter().map(|i| (i, entry.clone())).collect())
            .await?;
        Ok(event)
    }
    /// A signed operator record attests completion of the org's out-of-band procedure. This
    /// starts the objection window; retirement occurs only when that window closes unvetoed.
    pub async fn reidentify(
        &self,
        command: Signed<OperatorCommand<Reidentification>>,
        rng: &mut dyn Rng,
    ) -> Result<(IssuedTicket, ReissueNotice)> {
        let mut tx = self.begin_kt().await?;
        let request = self.operator(&command, &mut tx).await?;
        self.validate_plan(&request.replacement)?;
        if request.old == request.replacement.principal
            || (request.replacement.kind == rtk_proto::PrincipalKind::Human
                && (request.replacement.controllers.is_some()
                    || request.replacement.recovery_key.is_some()))
            || self
                .db
                .raw(key("principal", &request.replacement.principal)?)
                .await?
                .is_some()
        {
            return Err(denied());
        }
        let now = self.clock.now();
        let old: PrincipalRecord = self
            .db
            .read(key("principal", &request.old)?)
            .await?
            .ok_or_else(missing)?;
        if old.revoked
            || old.enrollment.credential.statement.kind != request.replacement.kind
            || self
                .db
                .raw(key("outgoing-reissue", &request.old)?)
                .await?
                .is_some()
            || self
                .db
                .raw(key("reissue", &request.replacement.principal)?)
                .await?
                .is_some()
        {
            return Err(denied());
        }
        let mut operators = std::collections::BTreeSet::new();
        for evidence in &request.procedure_evidence {
            let e = evidence.verify(&evidence.statement.operator)?;
            let method = if request.replacement.kind == rtk_proto::PrincipalKind::Human {
                ReidentificationMethod::OutOfBandHumanCheck
            } else {
                ReidentificationMethod::AgentReenrollment
            };
            if !self.config.operators.contains(&e.operator)
                || e.old != request.old
                || e.new != request.replacement.principal
                || e.method != method
                || e.checked_at > now
                || e.expiry <= now
                || e.expiry <= e.checked_at
                || e.expiry.saturating_since(e.checked_at) > rtk_types::DurationMs::from_hours(1)
            {
                return Err(denied());
            }
            operators.insert(e.operator.to_bytes());
        }
        if operators.len() < usize::from(self.config.reidentification_threshold) {
            return Err(denied());
        }
        let mode = if request.replacement.kind == rtk_proto::PrincipalKind::Human {
            EnrollmentMode::HumanFirstDevice
        } else {
            EnrollmentMode::OrgManaged
        };
        let (ticket, token) = EnrollmentTicket::issue(
            TicketIssuer::Org(self.config.org),
            self.config.org,
            Some(request.replacement.principal),
            mode,
            now,
            rtk_types::defaults::TICKET_LIFETIME,
            rng,
        )?;
        let notice = ReissueNotice {
            old: request.old,
            new: request.replacement.principal,
            at: now,
            objection_until: rtk_identity::objection_window_end(
                now,
                rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
            )?,
            vetoed: false,
            finalized: false,
            ticket: ticket.id,
        };
        tx.changes.push(
            self.db
                .change(
                    key("reissue-evidence", &notice.new)?,
                    &request.procedure_evidence,
                )
                .await?,
        );
        tx.changes.push(
            self.db
                .change(key("outgoing-reissue", &request.old)?, &notice.new)
                .await?,
        );
        let record = TicketRecord {
            admitting_device: None,
            ticket,
            plan: request.replacement,
        };
        tx.changes.push(
            self.db
                .change(key("ticket", &record.ticket.id)?, &record)
                .await?,
        );
        tx.changes.push(
            self.db
                .change(key("reissue", &notice.new)?, &notice)
                .await?,
        );
        tx.notifications
            .push(crate::AuthorityNotification::Reidentified(notice.clone()));
        self.commit_kt(tx).await?;
        Ok((
            IssuedTicket {
                ticket: record.ticket,
                token,
            },
            notice,
        ))
    }
    pub async fn reissue_notice(&self, principal: PrincipalId) -> Result<Option<ReissueNotice>> {
        self.db.sync().await?;
        self.db.read(key("reissue", &principal)?).await
    }
    pub async fn veto_reissue(&self, veto: Signed<ReissueVeto>) -> Result<()> {
        let tx = self.begin_kt().await?;
        let request = &veto.statement;
        let notice: ReissueNotice = self
            .db
            .read(key("reissue", &request.new)?)
            .await?
            .ok_or_else(missing)?;
        let old: PrincipalRecord = self
            .db
            .read(key("principal", &request.old)?)
            .await?
            .ok_or_else(missing)?;
        // Revocation by this re-identification must not erase surviving devices' veto power.
        if notice.old != request.old
            || notice.finalized
            || (!notice.vetoed && self.clock.now() >= notice.objection_until)
            || old.revoked_devices.contains(&request.device)
            || !old
                .devices
                .iter()
                .any(|c| c.statement.device == request.device)
        {
            return Err(denied());
        }
        let public = old
            .devices
            .iter()
            .find(|c| c.statement.device == request.device)
            .map(|c| c.statement.device_key)
            .ok_or_else(missing)?;
        veto.verify(&public)?;
        self.apply_reissue_veto(notice, tx).await
    }
    pub async fn veto_reissue_by_recovery(&self, veto: Signed<RecoveryReissueVeto>) -> Result<()> {
        let tx = self.begin_kt().await?;
        let notice: ReissueNotice = self
            .db
            .read(key("reissue", &veto.statement.new)?)
            .await?
            .ok_or_else(missing)?;
        let old: PrincipalRecord = self
            .db
            .read(key("principal", &veto.statement.old)?)
            .await?
            .ok_or_else(missing)?;
        if notice.old != veto.statement.old
            || notice.finalized
            || (!notice.vetoed && self.clock.now() >= notice.objection_until)
        {
            return Err(denied());
        }
        veto.verify(&old.recovery_key.ok_or_else(missing)?)?;
        self.apply_reissue_veto(notice, tx).await
    }
    async fn apply_reissue_veto(
        &self,
        mut notice: ReissueNotice,
        mut tx: Transaction,
    ) -> Result<()> {
        if notice.vetoed {
            return Ok(());
        }
        notice.vetoed = true;
        let outgoing = key("outgoing-reissue", &notice.old)?;
        tx.changes.push(crate::persistence::Change {
            key: outgoing,

            after: None,
        });
        tx.changes.push(
            self.db
                .change(key("reissue", &notice.new)?, &notice)
                .await?,
        );
        if self.db.raw(key("principal", &notice.new)?).await?.is_some() {
            self.stage_revocation(
                "reissue-veto-revocation",
                Revoke {
                    id: RevocationId::from_bytes(*notice.new.as_bytes()),
                    target: RevocationTarget::Principal(notice.new),
                    compromised_since: None,
                },
                &mut tx,
            )
            .await?;
        }
        tx.notifications
            .push(crate::AuthorityNotification::Reidentified(notice));
        self.commit_kt(tx).await
    }
    pub async fn require_high_risk_identity(&self, principal: PrincipalId) -> Result<()> {
        if let Some(notice) = self.reissue_notice(principal).await? {
            if notice.vetoed {
                return Err(denied());
            }
            if !notice.finalized && self.clock.now() >= notice.objection_until {
                self.finalize_reissue(principal).await?;
            }
        }
        let record = self.principal(principal).await?;
        if record.revoked
            || self.clock.now() >= record.enrollment.credential.statement.expiry
            || record
                .high_risk_withheld_until
                .is_some_and(|t| self.clock.now() < t)
        {
            return Err(denied());
        }
        Ok(())
    }
    /// Safe to call on demand or at window close; the time and veto are checked under the journal fence.
    pub async fn finalize_reissue(&self, principal: PrincipalId) -> Result<()> {
        let mut tx = self.begin_kt().await?;
        let mut notice: ReissueNotice = self
            .db
            .read(key("reissue", &principal)?)
            .await?
            .ok_or_else(missing)?;
        if notice.vetoed || self.clock.now() < notice.objection_until {
            return Err(denied());
        }
        if notice.finalized {
            return Ok(());
        }
        if self.db.raw(key("principal", &principal)?).await?.is_none() {
            return Err(missing());
        }
        let digest = rtk_proto::tagged_digest(
            "ratatoskr.authority.finalize-reissue",
            &(notice.old, notice.new, notice.ticket),
        )?;
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        self.stage_revocation(
            "reissue-finalize-revocation",
            Revoke {
                id: RevocationId::from_bytes(id),
                target: RevocationTarget::Principal(notice.old),
                compromised_since: None,
            },
            &mut tx,
        )
        .await?;
        notice.finalized = true;
        tx.changes
            .push(self.db.change(key("reissue", &principal)?, &notice).await?);
        tx.notifications
            .push(crate::AuthorityNotification::Reidentified(notice));
        self.commit_kt(tx).await
    }
}
fn entry_position(count: Option<u64>) -> Result<u64> {
    count
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(Error::Refused(Outcome::Fenced))
}
