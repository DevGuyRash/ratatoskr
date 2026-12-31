//! F4 namespace records. Reservations stay private; permanent retirements remain provable in KT.
use crate::{
    Authority, Error, OperatorCommand, PrincipalRecord, Result,
    error::{denied, missing},
    persistence::{Transaction, key},
};
use rtk_crypto::{KeyClass, KeyStore, Signature, StatementClass, VerifyingKey};
use rtk_identity::{Handle, normalize_handle};
use rtk_kt::{HandleBinding, HandleStatus, KtAttribute, KtEntry, LookupIdentifier};
use rtk_proto::{KeyMaterial, Signed, Statement};
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DurationMs, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

/// Bind an exact §13.9 lookup and its rate-limit identity to an active device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleLookup {
    pub org: rtk_types::OrgId,
    pub device: rtk_types::DeviceId,
    pub handle: String,
    pub expiry: Timestamp,
}
impl Statement for HandleLookup {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.handle-lookup", KeyClass::Device)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandleAction {
    Reserve {
        handle: String,
    },
    ReleaseReservation {
        handle: String,
    },
    Issue {
        principal: PrincipalId,
        handle: String,
    },
    Rename {
        principal: PrincipalId,
        new_handle: String,
    },
    Retire {
        principal: PrincipalId,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub principal: PrincipalId,
    pub org: String,
    pub until: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resolution {
    NotFound,
    Principal(PrincipalId),
    Retired { forward: Option<Forward> },
}
impl Resolution {
    pub fn outcome(&self) -> Option<Outcome> {
        matches!(self, Self::Retired { .. }).then_some(Outcome::HandleRetired)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HandleRecord {
    pub name: Handle,
    pub binding: Option<HandleBinding>,
    pub forward: Option<Forward>,
    pub retired_at: Option<Timestamp>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleEvent {
    pub principal: PrincipalId,
    pub old: Option<String>,
    pub new: Option<String>,
    pub organization_initiated: bool,
    pub at: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardRequest {
    pub principal: PrincipalId,
    pub old_handle: String,
    pub target: Forward,
    pub issued_at: Timestamp,
}
impl Statement for ForwardRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.handle-forward", KeyClass::Controller)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerHandleRequest {
    pub principal: PrincipalId,
    pub action: HandleAction,
    pub nonce: [u8; 16],
    pub issued_at: Timestamp,
    pub expiry: Timestamp,
}
impl Statement for ControllerHandleRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.authority.handle-request", KeyClass::Controller)
    }
}

impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    fn own_handle(&self, raw: &str) -> Result<Handle> {
        let name = normalize_handle(raw)?;
        if name.org != self.config.namespace {
            return Err(denied());
        }
        Ok(name)
    }
    pub(crate) async fn controller_signatures<T: Statement>(
        &self,
        principal: PrincipalId,
        statement: &T,
        signatures: &[(VerifyingKey, Signature)],
        change_threshold: bool,
    ) -> Result<()> {
        let record: PrincipalRecord = self
            .db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)?;
        let set = record
            .enrollment
            .credential
            .statement
            .controller_set
            .as_ref()
            .ok_or_else(missing)?;
        let mut seen = std::collections::BTreeSet::new();
        for (public, signature) in signatures {
            if set.keys().contains(&KeyMaterial::Ed25519(*public)) {
                public.verify(statement.statement_class(), statement, signature)?;
                seen.insert(public.to_bytes());
            }
        }
        let required = if change_threshold {
            set.change_threshold()
        } else {
            set.use_threshold()
        };
        if seen.len() < usize::from(required) {
            return Err(denied());
        }
        Ok(())
    }
    pub async fn manage_handle(
        &self,
        command: Signed<OperatorCommand<HandleAction>>,
    ) -> Result<Option<HandleEvent>> {
        let mut tx = self.begin_kt().await?;
        let action = self.operator(&command, &mut tx).await?;
        let event = self.handle_action(action, true, &mut tx).await?;
        self.commit_kt(tx).await?;
        Ok(event)
    }
    pub async fn request_handle(
        &self,
        request: ControllerHandleRequest,
        signatures: Vec<(VerifyingKey, Signature)>,
    ) -> Result<HandleEvent> {
        let mut tx = self.begin_kt().await?;
        if request.issued_at.is_ahead_of(self.clock.now())
            || request.expiry <= self.clock.now()
            || request.expiry <= request.issued_at
            || request.expiry.saturating_since(request.issued_at) > DurationMs::from_hours(1)
        {
            return Err(denied());
        }
        self.controller_signatures(request.principal, &request, &signatures, false)
            .await?;
        let nonce = key("handle-request-nonce", &(request.principal, request.nonce))?;
        if self.db.raw(nonce).await?.is_some() {
            return Err(Error::Refused(Outcome::CasConflict));
        }
        tx.changes.push(self.db.change(nonce, &true).await?);
        let principal = match request.action {
            HandleAction::Issue { principal, .. }
            | HandleAction::Rename { principal, .. }
            | HandleAction::Retire { principal } => principal,
            _ => return Err(denied()),
        };
        if principal != request.principal {
            return Err(denied());
        }
        let event = self
            .handle_action(request.action, false, &mut tx)
            .await?
            .ok_or_else(missing)?;
        self.commit_kt(tx).await?;
        Ok(event)
    }
    async fn handle_action(
        &self,
        action: HandleAction,
        org_initiated: bool,
        tx: &mut Transaction,
    ) -> Result<Option<HandleEvent>> {
        if let HandleAction::Reserve { handle } | HandleAction::ReleaseReservation { handle } =
            &action
        {
            let name = self.own_handle(handle)?;
            let hk = key("handle", &name.as_str())?;
            let sk = key("skeleton", &name.skeleton)?;
            if matches!(action, HandleAction::ReleaseReservation { .. }) {
                let record: HandleRecord = self.db.read(hk).await?.ok_or_else(missing)?;
                if record.binding.is_some() {
                    return Err(denied());
                }
                for k in [hk, sk] {
                    tx.changes.push(crate::persistence::Change {
                        key: k,

                        after: None,
                    });
                }
            } else {
                if self.db.raw(sk).await?.is_some() {
                    return Err(Error::Refused(Outcome::HandleUnavailable));
                }
                tx.changes.push(self.db.change(sk, &name.as_str()).await?);
                tx.changes.push(
                    self.db
                        .change(
                            hk,
                            &HandleRecord {
                                name,
                                binding: None,
                                forward: None,
                                retired_at: None,
                            },
                        )
                        .await?,
                );
            }
            return Ok(None);
        }
        let (principal, new, rename) = match action {
            HandleAction::Issue { principal, handle } => (principal, Some(handle), false),
            HandleAction::Rename {
                principal,
                new_handle,
            } => (principal, Some(new_handle), true),
            HandleAction::Retire { principal } => (principal, None, true),
            _ => return Err(denied()),
        };
        let pk = key("principal", &principal)?;
        let mut record: PrincipalRecord = self.db.read(pk).await?.ok_or_else(missing)?;
        if record.revoked {
            return Err(missing());
        }
        let old = record.enrollment.credential.statement.handle.clone();
        if old.is_some() && !rename {
            return Err(Error::Refused(Outcome::HandleUnavailable));
        }
        let mut entry = self.kt_entry(&record).await?;
        let mut identifiers = vec![];
        if let Some(old) = &old {
            self.retire_handle(old, tx, &mut entry).await?;
            identifiers.push(LookupIdentifier::Handle(old.clone()));
        }
        let new = if let Some(new) = new {
            let name = self.own_handle(&new)?;
            let sk = key("skeleton", &name.skeleton)?;
            if self.db.raw(sk).await?.is_some() {
                return Err(Error::Refused(Outcome::HandleUnavailable));
            }
            let normalized = name.as_str();
            let position: u64 = self.db.read(key("kt-count", &())?).await?.unwrap_or(0);
            let binding = HandleBinding {
                handle: normalized.clone(),
                principal,
                status: HandleStatus::Active,
                kt_position: position
                    .checked_add(identifiers.len() as u64 + 1)
                    .ok_or_else(denied)?,
                forward_until: None,
            };
            tx.changes.push(self.db.change(sk, &normalized).await?);
            tx.changes.push(
                self.db
                    .change(
                        key("handle", &normalized)?,
                        &HandleRecord {
                            name,
                            binding: Some(binding.clone()),
                            forward: None,
                            retired_at: None,
                        },
                    )
                    .await?,
            );
            entry.attributes.push(KtAttribute::Handle(binding));
            identifiers.push(LookupIdentifier::Handle(normalized.clone()));
            Some(normalized)
        } else {
            None
        };
        let at = self.clock.now();
        if let (Some(from), Some(to)) = (&old, &new) {
            entry.attributes.push(KtAttribute::HandleRename {
                from: from.clone(),
                to: to.clone(),
                organization_initiated: org_initiated,
                at,
            });
        }
        let mut credential = record.enrollment.credential.statement.clone();
        credential.handle = new.clone();
        record.enrollment.credential = self.sign(credential).await?;
        entry.credentials = vec![record.enrollment.credential.statement.clone()];
        entry.credential_proof(
            record.enrollment.credential.signature,
            rtk_codec::to_vec(&self.config.authority)?,
        );
        tx.changes.push(self.db.change(pk, &record).await?);
        identifiers.push(LookupIdentifier::Principal(principal));
        self.stage_kt(
            tx,
            identifiers
                .into_iter()
                .map(|i| (i, entry.clone()))
                .collect(),
        )
        .await?;
        let event = HandleEvent {
            principal,
            old,
            new,
            organization_initiated: org_initiated,
            at,
        };
        tx.notifications
            .push(crate::AuthorityNotification::HandleChanged(event.clone()));
        tx.changes.push(
            self.db
                .change(
                    key("handle-event", &(principal, &event.old, &event.new))?,
                    &event,
                )
                .await?,
        );
        Ok(Some(event))
    }
    pub(crate) async fn kt_entry(&self, record: &PrincipalRecord) -> Result<KtEntry> {
        Ok(self
            .db
            .read(key(
                "kt-principal",
                &record.enrollment.credential.statement.principal_id,
            )?)
            .await?
            .unwrap_or_else(|| crate::transparency::entry(record)))
    }
    pub(crate) async fn retire_handle(
        &self,
        raw: &str,
        tx: &mut Transaction,
        entry: &mut KtEntry,
    ) -> Result<()> {
        let hk = key("handle", raw)?;
        let mut record: HandleRecord = self.db.read(hk).await?.ok_or_else(missing)?;
        let binding = record.binding.as_mut().ok_or_else(missing)?;
        binding.status = HandleStatus::Retired;
        record.retired_at.get_or_insert(self.clock.now());
        binding.forward_until = None;
        record.forward = None;
        for attr in &mut entry.attributes {
            if let KtAttribute::Handle(b) = attr
                && b.handle == raw
            {
                b.status = HandleStatus::Retired;
                b.forward_until = None;
            }
        }
        tx.changes.push(self.db.change(hk, &record).await?);
        Ok(())
    }
    pub async fn publish_forward(
        &self,
        request: ForwardRequest,
        signatures: Vec<(VerifyingKey, Signature)>,
    ) -> Result<()> {
        let mut tx = self.begin_kt().await?;
        let now = self.clock.now();
        self.controller_signatures(request.principal, &request, &signatures, false)
            .await?;
        if request.issued_at.is_ahead_of(now)
            || request.target.until <= now
            || request.target.until.saturating_since(request.issued_at) > DurationMs::from_days(90)
        {
            return Err(denied());
        }
        self.own_handle(&request.old_handle)?;
        if normalize_handle(&format!("forward@{}", request.target.org))?.org != request.target.org {
            return Err(denied());
        }
        let hk = key("handle", &request.old_handle)?;
        let mut record: HandleRecord = self.db.read(hk).await?.ok_or_else(missing)?;
        let binding = record.binding.as_mut().ok_or_else(missing)?;
        if binding.principal != request.principal || binding.status != HandleStatus::Retired {
            return Err(denied());
        }
        let retired_at = record.retired_at.ok_or_else(denied)?;
        if request.issued_at < retired_at
            || request.target.until > retired_at.saturating_add(DurationMs::from_days(90))
        {
            return Err(denied());
        }
        binding.forward_until = Some(request.target.until);
        record.forward = Some(request.target.clone());
        let principal: PrincipalRecord = self
            .db
            .read(key("principal", &request.principal)?)
            .await?
            .ok_or_else(missing)?;
        let mut entry = self.kt_entry(&principal).await?;
        for a in &mut entry.attributes {
            if let KtAttribute::Handle(b) = a
                && b.handle == request.old_handle
            {
                b.forward_until = binding.forward_until;
            }
        }
        entry.attributes.retain(|attribute| {
            !matches!(attribute,
            KtAttribute::HandleForward {from, ..} if from == &request.old_handle)
        });
        entry.attributes.push(KtAttribute::HandleForward {
            from: request.old_handle.clone(),
            principal: request.target.principal,
            org: request.target.org,
        });
        tx.changes.push(self.db.change(hk, &record).await?);
        self.stage_kt(
            &mut tx,
            vec![
                (
                    LookupIdentifier::Principal(request.principal),
                    entry.clone(),
                ),
                (LookupIdentifier::Handle(request.old_handle), entry),
            ],
        )
        .await?;
        self.commit_kt(tx).await
    }

    pub async fn lookup_handle(&self, request: Signed<HandleLookup>) -> Result<Resolution> {
        self.db.sync().await?;
        let query = request.verify(&self.active_device(request.statement.device).await?)?;
        let now = self.clock.now();
        if query.org != self.config.org
            || query.expiry <= now
            || query.expiry.saturating_since(now) > DurationMs::from_secs(60)
        {
            return Err(denied());
        }
        let principal = self
            .db
            .read(key("device", &query.device)?)
            .await?
            .ok_or_else(missing)?;
        self.resolve_handle(principal, &query.handle).await
    }

    /// Bounded process-local quotas never append to the authority journal.
    pub async fn resolve_handle(&self, caller: PrincipalId, raw: &str) -> Result<Resolution> {
        self.db.sync().await?;
        let now = self.clock.now();
        if self.db.raw(key("principal", &caller)?).await?.is_none() {
            return Ok(Resolution::NotFound);
        }
        self.rate_limit(
            crate::authority::RateTable::Handle,
            key("handle-probes", &caller)?,
            60,
        )
        .await?;
        let Ok(name) = self.own_handle(raw) else {
            return Ok(Resolution::NotFound);
        };
        let Some(record) = self
            .db
            .read::<HandleRecord>(key("handle", &name.as_str())?)
            .await?
        else {
            return Ok(Resolution::NotFound);
        };
        Ok(match record.binding {
            None => Resolution::NotFound,
            Some(b) if b.status == HandleStatus::Active => Resolution::Principal(b.principal),
            Some(_) => Resolution::Retired {
                forward: record.forward.filter(|f| f.until > now),
            },
        })
    }
}
