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
    pub id: RevocationId,
    pub target: RevocationTarget,
    pub compromised_since: Option<Timestamp>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reidentification {
    pub old: PrincipalId,
    pub replacement: EnrollmentPlan,
    pub procedure_evidence: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReissueNotice {
    pub old: PrincipalId,
    pub new: PrincipalId,
    pub at: Timestamp,
    pub objection_until: Timestamp,
    pub vetoed: bool,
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
    pub async fn revoke(&self, command: Signed<OperatorCommand<Revoke>>) -> Result<AuthorityEvent> {
        let mut tx = self.db.begin().await?;
        let action = self.operator(&command, &mut tx).await?;
        let event = self.stage_revocation(action, &mut tx).await?;
        self.db.commit(tx).await?;
        Ok(event)
    }
    pub(crate) async fn stage_revocation(
        &self,
        action: Revoke,
        tx: &mut Transaction,
    ) -> Result<AuthorityEvent> {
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
    /// creates a new principal, retires the old handle, and never transfers spaces or rights.
    pub async fn reidentify(
        &self,
        command: Signed<OperatorCommand<Reidentification>>,
        rng: &mut dyn Rng,
    ) -> Result<(IssuedTicket, ReissueNotice)> {
        let mut tx = self.db.begin().await?;
        let request = self.operator(&command, &mut tx).await?;
        self.validate_plan(&request.replacement)?;
        if request.old == request.replacement.principal
            || (request.replacement.kind == rtk_proto::PrincipalKind::Human
                && (request.replacement.controllers.is_some()
                    || request.replacement.recovery_key.is_some()))
            || request.procedure_evidence == [0; 32]
            || self
                .db
                .raw(key("principal", &request.replacement.principal)?)
                .await?
                .is_some()
        {
            return Err(denied());
        }
        let now = self.clock.now();
        let notice = ReissueNotice {
            old: request.old,
            new: request.replacement.principal,
            at: now,
            objection_until: rtk_identity::objection_window_end(
                now,
                rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
            )?,
            vetoed: false,
        };
        let digest = rtk_proto::tagged_digest("ratatoskr.authority.reidentify", &request)?;
        let mut rid = [0; 16];
        rid.copy_from_slice(&digest[..16]);
        self.stage_revocation(
            Revoke {
                id: RevocationId::from_bytes(rid),
                target: RevocationTarget::Principal(request.old),
                compromised_since: None,
            },
            &mut tx,
        )
        .await?;
        let mode = if request.replacement.kind == rtk_proto::PrincipalKind::Human {
            EnrollmentMode::HumanFirstDevice
        } else {
            EnrollmentMode::OrgManaged
        };
        let (ticket, token) = EnrollmentTicket::issue(
            TicketIssuer::Org(self.config.org),
            self.config.org,
            Some(notice.new),
            mode,
            now,
            rtk_types::defaults::TICKET_LIFETIME,
            rng,
        )?;
        let record = TicketRecord {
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
        self.db.commit(tx).await?;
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
        let tx = self.db.begin().await?;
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
            || self.clock.now() >= notice.objection_until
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
        let tx = self.db.begin().await?;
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
        if notice.old != veto.statement.old || self.clock.now() >= notice.objection_until {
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
        notice.vetoed = true;
        tx.changes.push(
            self.db
                .change(key("reissue", &notice.new)?, &notice)
                .await?,
        );
        if self.db.raw(key("principal", &notice.new)?).await?.is_some() {
            self.stage_revocation(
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
        self.db.commit(tx).await
    }
    pub async fn require_high_risk_identity(&self, principal: PrincipalId) -> Result<()> {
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
}
fn entry_position(count: Option<u64>) -> Result<u64> {
    count
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(Error::Refused(Outcome::Fenced))
}
