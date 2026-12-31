//! External-key monitor: explicit schedule decisions and bounded HTTPS polling through rtk-net.
use crate::{
    Authority, Error, OperatorCommand, PrincipalRecord, Result,
    error::{denied, missing},
    persistence::key,
};
use rtk_crypto::{KeyClass, KeyStore, StatementClass};
use rtk_proto::{ControllerKeyId, KeyMaterial, Signed, Statement};
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DurationMs, Outcome, Param, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatusSource {
    OpenPgp { url: String },
    SshForge { url: String, account: String },
    PublishedDocument { url: String },
}
impl StatusSource {
    fn url(&self) -> &str {
        match self {
            Self::OpenPgp { url }
            | Self::SshForge { url, .. }
            | Self::PublishedDocument { url } => url,
        }
    }
    /// Status documents travel over HTTPS only; `Destination::parse` also accepts mail and
    /// database schemes, which a status monitor must never dial.
    fn destination(&self) -> Result<rtk_net::Destination> {
        let destination = rtk_net::Destination::parse(self.url())?;
        if destination.protocol() == rtk_net::Protocol::Https {
            Ok(destination)
        } else {
            Err(denied())
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorRegistration {
    pub principal: PrincipalId,
    pub key: KeyMaterial,
    pub sources: Vec<StatusSource>,
    pub polling: DurationMs,
}
impl MonitorRegistration {
    /// The §3.9 default is 24 hours; stricter deployments may replace `polling`.
    pub fn new(principal: PrincipalId, key: KeyMaterial, sources: Vec<StatusSource>) -> Self {
        Self {
            principal,
            key,
            sources,
            polling: rtk_types::defaults::EXTERNAL_KEY_STATUS_POLLING,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindingAuthorization {
    Controllers(rtk_proto::SignedControllerStatement),
    DeviceAndRecovery {
        statement: rtk_proto::ControllerStatement,
        device: rtk_types::DeviceId,
        device_signature: rtk_crypto::Signature,
        recovery_signature: rtk_crypto::Signature,
    },
}
/// Native recovery-code callers sign this transparent wrapper locally, never sending the code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecoveryRoleBindingAuthorization(pub rtk_proto::ControllerStatement);
impl Statement for RecoveryRoleBindingAuthorization {
    fn statement_class(&self) -> StatementClass {
        rtk_identity::RECOVERY_ROLE_BINDING_AUTHORIZATION
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeObservation {
    pub url: String,
    pub account: String,
    pub listed: bool,
    pub checked_at: Timestamp,
    /// First observed absence after a confirmed listing, until listed again.
    pub removed_at: Option<Timestamp>,
}

impl ForgeObservation {
    pub fn advisory(&self) -> String {
        let state = if self.listed {
            "listed".to_owned()
        } else if let Some(at) = self.removed_at {
            format!(
                "removed (first observed at {} ms since epoch)",
                at.as_millis()
            )
        } else {
            "not listed (no earlier listing observed)".to_owned()
        };
        format!(
            "Advisory SSH forge statement from {} for account {} at {} ms since epoch: {state}. This does not change the key’s role.",
            self.url,
            self.account,
            self.checked_at.as_millis()
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusHighWater {
    pub forges: Vec<ForgeObservation>,
    pub principal: PrincipalId,
    pub key: ControllerKeyId,
    pub polled_at: Timestamp,
    pub sources: Vec<[u8; 32]>,
    pub advisory_only: bool,
    /// Source-bound status accepted by rtk-identity at the endpoint.
    pub binding_status: Signed<rtk_identity::BindingStatusUpdate>,
}
/// PRD §4.11's advisory overlay. Stale external status does not revoke a live binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitoredBinding {
    pub forges: Vec<ForgeObservation>,
    pub binding: rtk_proto::RoleBinding,
    pub revoked: bool,
    pub checked_at: Option<Timestamp>,
    pub passkey: Option<rtk_proto::PasskeyKind>,
    pub polling: DurationMs,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalStatus {
    pub high_water: Option<Signed<StatusHighWater>>,
    pub stale: bool,
}
impl ExternalStatus {
    pub fn label(&self) -> Option<&'static str> {
        self.stale.then_some("external-status-stale")
    }
    pub fn warning(&self) -> Option<&'static str> {
        self.stale
            .then_some("An external revocation could be unseen.")
    }
}
impl Statement for StatusHighWater {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.external-status",
            KeyClass::IdentityAuthority,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Watch {
    passkey: Option<rtk_proto::PasskeyKind>,
    registration: MonitorRegistration,
    binding: [u8; 32],
    validity_start: Timestamp,
    expiry: Timestamp,
    high_water: Option<Signed<StatusHighWater>>,
    next_attempt: Timestamp,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollSchedule {
    pub due: bool,
    pub next: Timestamp,
    pub stale: bool,
}
/// One bounded page of the durable polling index. Index entries commit with the watch and the
/// KT update, so a crash cannot acknowledge a watch that is missing from the polling driver.
#[derive(Debug, PartialEq, Eq)]
pub struct MonitorPage {
    /// Where the next page starts; `0` once the index has been covered.
    pub next_cursor: u64,
    /// Watches that are live and due according to [`poll_schedule`].
    pub due: Vec<(PrincipalId, ControllerKeyId)>,
    /// Index entries of this page whose watch could not be read or scheduled. One damaged
    /// record never stops the page; the driver reports the count.
    pub skipped: u32,
}
/// Pure schedule decision. Failures never advance the successful-poll high-water mark.
pub fn poll_schedule(
    now: Timestamp,
    last_success: Option<Timestamp>,
    next_attempt: Timestamp,
    polling: DurationMs,
) -> Result<PollSchedule> {
    Param::ExternalKeyStatusPolling
        .check(rtk_types::defaults::Value::Duration(polling))
        .map_err(Error::Refused)?;
    if polling == DurationMs::ZERO || last_success.is_some_and(|t| t > now) {
        return Err(Error::Refused(Outcome::PolicyInputStale));
    }
    Ok(PollSchedule {
        due: now >= next_attempt,
        next: next_attempt,
        stale: last_success.is_none_or(|t| now.saturating_since(t) > polling),
    })
}
impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    /// Accepts only rtk-identity's verified two-way role binding, never a caller boolean.
    pub async fn monitor_binding(
        &self,
        command: Signed<OperatorCommand<MonitorRegistration>>,
        binding: rtk_identity::ExternalRoleBinding,
        authorization: BindingAuthorization,
    ) -> Result<()> {
        self.register_binding(command, binding, authorization, None)
            .await
    }
    /// `certificate` is the OpenPGP certificate `binding` was verified against, bounded by the
    /// caller. It is kept beside the watch so a standalone revocation signature can later be
    /// verified against it.
    pub(crate) async fn register_binding(
        &self,
        command: Signed<OperatorCommand<MonitorRegistration>>,
        binding: rtk_identity::ExternalRoleBinding,
        authorization: BindingAuthorization,
        certificate: Option<String>,
    ) -> Result<()> {
        let mut tx = self.begin_kt().await?;
        let registration = self.operator(&command, &mut tx).await?;
        poll_schedule(
            self.clock.now(),
            None,
            self.clock.now(),
            registration.polling,
        )?;
        if registration.principal != binding.principal()
            || registration.key != *binding.key()
            || registration.sources.is_empty()
            || registration.sources.len() > 8
            || binding.expiry() <= self.clock.now()
            || binding.revoked_at().is_some()
            || registration
                .sources
                .iter()
                .map(|source| source.url())
                .ne(binding.status_sources().iter().map(String::as_str))
        {
            return Err(denied());
        }
        for source in &registration.sources {
            source.destination()?;
            if let StatusSource::SshForge { account, .. } = source
                && (!matches!(registration.key, KeyMaterial::Ssh(_))
                    || account.trim().is_empty()
                    || account.len() > 256
                    || account.chars().any(char::is_control))
            {
                return Err(denied());
            }
        }
        let id = registration.key.id()?;
        let watch = self
            .stage_watch(&mut tx, registration, &binding, certificate)
            .await?;
        let mut record: PrincipalRecord = self
            .db
            .read(key("principal", &binding.principal())?)
            .await?
            .ok_or_else(missing)?;
        let mut entry = self.kt_entry(&record).await?;
        let set = record
            .enrollment
            .credential
            .statement
            .controller_set
            .as_ref()
            .ok_or_else(missing)?;
        let statement = match &authorization {
            BindingAuthorization::Controllers(signed) => &signed.statement,
            BindingAuthorization::DeviceAndRecovery { statement, .. } => statement,
        };
        let rtk_proto::ControllerStatementBody::RoleBinding(body) = &statement.body else {
            return Err(denied());
        };
        if statement.principal != binding.principal()
            || statement.signed_at > self.clock.now()
            || body.key != *binding.key()
            || body.role != binding.role()
            || body.validity_start != binding.validity_start()
            || body.expiry != binding.expiry()
            || body.status_sources
                != watch
                    .registration
                    .sources
                    .iter()
                    .map(|s| s.url().to_owned())
                    .collect::<Vec<_>>()
        {
            return Err(denied());
        }
        match &authorization {
            BindingAuthorization::Controllers(signed) => {
                if rtk_identity::valid_controller_signature_count(
                    set,
                    signed,
                    &[],
                    self.clock.now(),
                    self.clock.now(),
                    self.clock.now(),
                    rtk_types::defaults::KT_MAX_STALENESS,
                    None,
                )? < usize::from(set.change_threshold())
                {
                    return Err(denied());
                }
            }
            BindingAuthorization::DeviceAndRecovery {
                device,
                device_signature,
                recovery_signature,
                ..
            } => {
                let public = self.active_device(*device).await?;
                if self.db.read::<PrincipalId>(key("device", device)?).await?
                    != Some(binding.principal())
                {
                    return Err(denied());
                }
                public.verify(
                    rtk_identity::DEVICE_ROLE_BINDING_AUTHORIZATION,
                    statement,
                    device_signature,
                )?;
                record.recovery_key.ok_or_else(missing)?.verify(
                    rtk_identity::RECOVERY_ROLE_BINDING_AUTHORIZATION,
                    statement,
                    recovery_signature,
                )?;
            }
        }
        if record.revoked || entry.attributes.iter().any(|a|matches!(a,rtk_kt::KtAttribute::ExternalKeyRole(b) if b.key_fingerprint==id.0 && b.revoked_at.is_some())) { return Err(denied()); }
        self.publish_binding(&mut entry, &binding).await?;
        self.refresh_roles(&mut record, &mut entry).await?;
        tx.changes.push(
            self.db
                .change(key("principal", &binding.principal())?, &record)
                .await?,
        );
        tx.changes.push(
            self.db
                .change(key("monitor", &(binding.principal(), id))?, &watch)
                .await?,
        );
        self.stage_kt(
            &mut tx,
            vec![(
                rtk_kt::LookupIdentifier::Principal(binding.principal()),
                entry,
            )],
        )
        .await?;
        self.commit_kt(tx).await
    }
    async fn stage_watch(
        &self,
        tx: &mut crate::persistence::Transaction,
        registration: MonitorRegistration,
        binding: &rtk_identity::ExternalRoleBinding,
        certificate: Option<String>,
    ) -> Result<Watch> {
        let id = registration.key.id()?;
        if let Some(armored) = certificate {
            tx.changes.push(
                self.db
                    .change(
                        key("monitor-certificate", &(binding.principal(), id))?,
                        &armored,
                    )
                    .await?,
            );
        }
        let index_key = key("monitor-index-position", &(binding.principal(), id))?;
        if self.db.raw(index_key).await?.is_none() {
            let count_key = key("monitor-index-count", &())?;
            let count: u64 = match tx.changes.iter().find(|c| c.key == count_key) {
                Some(change) => rtk_codec::from_slice(change.after.as_deref().ok_or_else(denied)?)?,
                None => self.db.read(count_key).await?.unwrap_or(0),
            };
            tx.changes.retain(|c| c.key != count_key);
            tx.changes.push(
                self.db
                    .change(key("monitor-index", &count)?, &(binding.principal(), id))
                    .await?,
            );
            tx.changes.push(self.db.change(index_key, &count).await?);
            tx.changes.push(
                self.db
                    .change(count_key, &count.checked_add(1).ok_or_else(denied)?)
                    .await?,
            );
        }
        Ok(Watch {
            passkey: binding.attestation().passkey_kind(),
            registration,
            binding: binding.binding_id()?,
            validity_start: binding.validity_start(),
            expiry: binding.expiry(),
            high_water: None,
            next_attempt: self.clock.now(),
        })
    }

    async fn publish_binding(
        &self,
        entry: &mut rtk_kt::KtEntry,
        binding: &rtk_identity::ExternalRoleBinding,
    ) -> Result<()> {
        let id = binding.key().id()?;
        entry.attributes.retain(|a| match a {
            rtk_kt::KtAttribute::ExternalKeyRole(b) => b.key_fingerprint != id.0,
            rtk_kt::KtAttribute::AttestedKey { key, .. } => key != binding.key(),
            _ => true,
        });
        entry.attributes.extend(rtk_kt::KtAttribute::attested_key(
            binding.key(),
            binding.role(),
            !binding.status_sources().is_empty(),
        ));
        let count: u64 = self.db.read(key("kt-count", &())?).await?.unwrap_or(0);
        let position = count.checked_add(1).ok_or_else(denied)?;
        entry.attributes.push(rtk_kt::KtAttribute::ExternalKeyRole(
            rtk_kt::ExternalKeyRoleBinding {
                key_fingerprint: id.0.to_vec(),
                role: binding.role().kt_name().into(),
                kt_position: position,
                valid_from: binding.validity_start(),
                expires_at: Some(binding.expiry()),
                revoked_at: binding.revoked_at().map(|_| position),
                compromised_since: match binding.compromised_since() {
                    Some(at) => Some(self.kt_position_after(at).await?),
                    None => None,
                },
            },
        ));
        Ok(())
    }

    /// A journal grant already carries both signatures and its status sources. Keep
    /// the watch, its index, KT and the credential in the same authority commit.
    pub(crate) async fn follow_grants(
        &self,
        tx: &mut crate::persistence::Transaction,
        record: &mut PrincipalRecord,
        entry: &mut rtk_kt::KtEntry,
        bindings: &[rtk_identity::ExternalRoleBinding],
    ) -> Result<()> {
        use rtk_kt::KtAttribute;
        let principal = entry.principal;
        let mut latest = std::collections::BTreeMap::new();
        for binding in bindings {
            if binding.principal() == principal
                && matches!(
                    binding.role(),
                    rtk_proto::BindingRole::RecoverySigner | rtk_proto::BindingRole::Controller
                )
            {
                let id = binding.key().id()?;
                let slot = latest.entry(id).or_insert(binding);
                if (binding.validity_start(), binding.expiry())
                    > (slot.validity_start(), slot.expiry())
                {
                    *slot = binding;
                }
            }
        }
        let mut changed = false;
        for (id, binding) in latest {
            let previous = entry.attributes.iter().find_map(|attr| match attr {
                KtAttribute::ExternalKeyRole(b) if b.key_fingerprint == id.0 => Some(b),
                _ => None,
            });
            if let Some(old) = previous {
                if old.revoked_at.is_some()
                    || old.role != binding.role().kt_name()
                    || old.valid_from > binding.validity_start()
                    || (old.valid_from == binding.validity_start()
                        && old.expires_at >= Some(binding.expiry())
                        && binding.revoked_at().is_none())
                {
                    continue;
                }
            } else if binding.expiry() <= self.clock.now() {
                continue;
            }
            let sources: Vec<_> = binding
                .status_sources()
                .iter()
                .cloned()
                .map(|url| {
                    if matches!(binding.key(), KeyMaterial::OpenPgp { .. }) {
                        StatusSource::OpenPgp { url }
                    } else {
                        StatusSource::PublishedDocument { url }
                    }
                })
                .collect();
            if sources.len() > 8 || sources.iter().any(|s| s.destination().is_err()) {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Admission,
                    "invalid external key status sources",
                    principal
                );
                continue;
            }
            let registration = MonitorRegistration::new(principal, binding.key().clone(), sources);
            let watch = self
                .stage_watch(
                    tx,
                    registration,
                    binding,
                    binding.monitored_certificate().map(str::to_owned),
                )
                .await?;
            tx.changes.push(
                self.db
                    .change(key("monitor", &(principal, id))?, &watch)
                    .await?,
            );
            self.publish_binding(entry, binding).await?;
            changed = true;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Admission,
                "staged journaled external role and status watch",
                principal
            );
        }
        if changed {
            self.refresh_roles(record, entry).await?;
        }
        Ok(())
    }

    /// Sign the public roles this transaction publishes without including monitor URLs.
    pub(crate) async fn refresh_roles(
        &self,
        record: &mut PrincipalRecord,
        entry: &mut rtk_kt::KtEntry,
    ) -> Result<()> {
        let mut next = record.enrollment.credential.statement.clone();
        if record.authority_certificate.key != self.config.authority.key {
            return Err(denied());
        }
        for recovery in &record.recoveries {
            if let Some(role) = &recovery.rotation.statement.role {
                let receipt = role.receipt()?;
                if !next.recovery_receipts.contains(&receipt) {
                    next.recovery_receipts.push(receipt);
                }
            }
        }
        next.external_roles.clear();
        for attribute in &entry.attributes {
            if let rtk_kt::KtAttribute::ExternalKeyRole(b) = attribute
                && b.revoked_at.is_none()
                && let Some(expires) = b.expires_at
                && expires > self.clock.now()
            {
                next.external_roles.push(rtk_proto::CredentialRole {
                    key: ControllerKeyId(
                        b.key_fingerprint
                            .as_slice()
                            .try_into()
                            .map_err(|_| denied())?,
                    ),
                    role: rtk_proto::BindingRole::from_kt_name(&b.role).ok_or_else(denied)?,
                    valid_from: b.valid_from,
                    expires,
                });
            }
        }
        next.external_roles
            .sort_by_key(|r| (r.key.0, r.role.kt_name(), r.valid_from));
        record.enrollment.credential = self.sign(next.clone()).await?;
        entry.credentials = vec![next];
        entry.credential_proof(
            record.enrollment.credential.signature,
            rtk_codec::to_vec(&self.config.authority)?,
        );
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "signed credential attributes from the verified external roles",
            principal = entry.principal,
            roles = record.enrollment.credential.statement.external_roles.len()
        );
        Ok(())
    }

    pub async fn external_status(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
    ) -> Result<ExternalStatus> {
        self.db.sync().await?;
        self.require_external_binding(principal, id).await?;
        let watch: Watch = self
            .db
            .read(key("monitor", &(principal, id))?)
            .await?
            .ok_or_else(missing)?;
        let now = self.clock.now();
        if now < watch.validity_start || now >= watch.expiry {
            return Err(denied());
        }
        let stale = poll_schedule(
            now,
            watch.high_water.as_ref().map(|s| s.statement.polled_at),
            watch.next_attempt,
            watch.registration.polling,
        )?
        .stale;
        Ok(ExternalStatus {
            high_water: watch.high_water,
            stale,
        })
    }
    /// Enumerate a bounded page of the polling index, returning the watches that are live and due
    /// by the same pure [`poll_schedule`] explicit polling uses. A watch outside its validity
    /// window is passed over; one that cannot be read or scheduled is counted in `skipped`
    /// instead of failing the page. Store failures still fail it: they are not one item's fault.
    pub async fn monitor_page(&self, from: u64, max: usize) -> Result<MonitorPage> {
        if max == 0 || max > 128 {
            return Err(Error::Refused(Outcome::Malformed));
        }
        self.db.sync().await?;
        let count: u64 = self
            .db
            .read(key("monitor-index-count", &())?)
            .await?
            .unwrap_or(0);
        let from = if from >= count { 0 } else { from };
        let end = from.saturating_add(max as u64).min(count);
        let now = self.clock.now();
        let mut due = Vec::new();
        let mut skipped = 0;
        for position in from..end {
            let target = match self
                .db
                .read::<(PrincipalId, ControllerKeyId)>(key("monitor-index", &position)?)
                .await
            {
                Ok(Some(target)) => target,
                Ok(None) | Err(Error::Codec(_)) => {
                    skipped += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let watch = match self.db.read::<Watch>(key("monitor", &target)?).await {
                Ok(Some(watch)) => watch,
                Ok(None) | Err(Error::Codec(_)) => {
                    skipped += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            if watch.registration.sources.is_empty()
                || now < watch.validity_start
                || now >= watch.expiry
            {
                continue;
            }
            match poll_schedule(
                now,
                watch
                    .high_water
                    .as_ref()
                    .map(|head| head.statement.polled_at),
                watch.next_attempt,
                watch.registration.polling,
            ) {
                Ok(schedule) if schedule.due => due.push(target),
                Ok(_) => {}
                Err(_) => skipped += 1,
            }
        }
        Ok(MonitorPage {
            next_cursor: if end == count { 0 } else { end },
            due,
            skipped,
        })
    }
    /// Public binding metadata from applied KT and the status monitor, including revocations.
    /// A stale poll is disclosed by its high-water time and never erases a key from a listing.
    pub async fn key_bindings(&self, principal: PrincipalId) -> Result<Vec<MonitoredBinding>> {
        self.db.sync().await?;
        let record = self.principal(principal).await?;
        let entry = self.kt_entry(&record).await?;
        let mut bindings = Vec::new();
        for attribute in entry.attributes {
            let rtk_kt::KtAttribute::ExternalKeyRole(binding) = attribute else {
                continue;
            };
            let Ok(bytes) = <[u8; 32]>::try_from(binding.key_fingerprint.as_slice()) else {
                return Err(denied());
            };
            let id = ControllerKeyId(bytes);
            let Some(watch) = self
                .db
                .read::<Watch>(key("monitor", &(principal, id))?)
                .await?
            else {
                continue;
            };
            let role = rtk_proto::BindingRole::from_kt_name(&binding.role).ok_or_else(denied)?;
            bindings.push(MonitoredBinding {
                binding: rtk_proto::RoleBinding {
                    role,
                    key: watch.registration.key,
                    validity_start: watch.validity_start,
                    expiry: watch.expiry,
                    status_sources: watch
                        .registration
                        .sources
                        .iter()
                        .map(|source| source.url().to_owned())
                        .collect(),
                },
                revoked: binding.revoked_at.is_some(),
                forges: watch
                    .high_water
                    .as_ref()
                    .map(|water| water.statement.forges.clone())
                    .unwrap_or_default(),
                passkey: watch.passkey,
                checked_at: watch.high_water.map(|value| value.statement.polled_at),
                polling: watch.registration.polling,
            });
        }
        Ok(bindings)
    }
    /// One bounded polling pass; the daemon schedules subsequent calls. No background task is
    /// started here. A forged/malformed/revoked OpenPGP document cannot refresh liveness.
    pub async fn poll_external_key(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
        network: &rtk_net::Network,
    ) -> Result<Signed<StatusHighWater>> {
        let wk = key("monitor", &(principal, id))?;
        // Read and validate the current watch before any external I/O. The KT guard and writer
        // gate are deliberately acquired only after all sources have responded.
        self.db.sync().await?;
        self.require_external_binding(principal, id).await?;
        let initial: Watch = self.db.read(wk).await?.ok_or_else(missing)?;
        #[cfg(feature = "openpgp")]
        let certificate = self.watched_certificate(principal, id).await?;
        let fetch_now = self.clock.now();
        if fetch_now < initial.validity_start || fetch_now >= initial.expiry {
            return Err(denied());
        }
        let schedule = poll_schedule(
            fetch_now,
            initial.high_water.as_ref().map(|s| s.statement.polled_at),
            initial.next_attempt,
            initial.registration.polling,
        )?;
        if !schedule.due {
            return initial
                .high_water
                .ok_or(Error::Refused(Outcome::PolicyInputStale));
        }
        let mut observed = vec![];
        let mut forges = Vec::new();
        #[cfg(feature = "openpgp")]
        let mut external_revocation = None;
        for source in &initial.registration.sources {
            let request = rtk_net::HttpRequest::new(
                http::Method::GET,
                source.destination()?,
                zeroize::Zeroizing::new(vec![]),
            );
            let result = network
                .send(
                    request,
                    rtk_net::Limits {
                        response_bytes: 1_048_576,
                        ..rtk_net::Limits::webhook()
                    },
                    rtk_net::SendProgress::default(),
                )
                .await;
            let body = match result {
                Ok(response) if response.status.is_success() => response.body,
                Ok(_) => return Err(Error::Refused(Outcome::PolicyInputStale)),
                Err(e) => return Err(e.into()),
            };
            observed.push(rtk_crypto::sha256(&body));
            if let StatusSource::SshForge { url, account } = source {
                let KeyMaterial::Ssh(line) = &initial.registration.key else {
                    return Err(denied());
                };
                let listed =
                    rtk_crypto::SshPublicKey::from_openssh(line)?.listed_by_forge(&body)?;
                let previous = initial.high_water.as_ref().and_then(|water| {
                    water
                        .statement
                        .forges
                        .iter()
                        .find(|f| f.url == *url && f.account == *account)
                });
                let removed_at = match previous {
                    Some(prior) if !listed && prior.listed => Some(fetch_now),
                    Some(prior) if !listed => prior.removed_at,
                    _ => None,
                };
                forges.push(ForgeObservation {
                    url: url.clone(),
                    account: account.clone(),
                    checked_at: fetch_now,
                    listed,
                    removed_at,
                });
            }
            if matches!(source, StatusSource::OpenPgp { .. }) {
                #[cfg(feature = "openpgp")]
                {
                    let material = initial.registration.key.clone();
                    let certificate = certificate.clone();
                    let revoked = self
                        .compute
                        .submit(move || -> Result<Option<ExternalRevocation>> {
                            if let Some(revocation) =
                                revocation_evidence(&material, certificate.as_ref(), &body)?
                            {
                                return Ok(Some(revocation));
                            }
                            let cert = rtk_crypto::OpenPgpCert::from_armored(
                                std::str::from_utf8(&body)
                                    .map_err(|_| Error::Refused(Outcome::Malformed))?,
                            )?;
                            let KeyMaterial::OpenPgp {
                                fingerprint,
                                primary,
                            } = material
                            else {
                                return Err(denied());
                            };
                            if cert.fingerprint() != primary {
                                return Err(denied());
                            }
                            if cert
                                .signing_key_expiry(&fingerprint)?
                                .is_some_and(|expiry| {
                                    expiry.duration_since(std::time::UNIX_EPOCH).is_ok_and(|d| {
                                        u128::from(fetch_now.as_millis()) >= d.as_millis()
                                    })
                                })
                            {
                                return Err(denied());
                            }
                            Ok(None)
                        })?
                        .await??;
                    if let Some(revocation) = revoked {
                        external_revocation = Some(revocation);
                        break;
                    }
                }
                #[cfg(not(feature = "openpgp"))]
                return Err(Error::Refused(Outcome::CapabilityAbsent));
            }
        }
        let mut tx = self.begin_kt().await?;
        self.require_external_binding(principal, id).await?;
        let mut watch: Watch = self.db.read(wk).await?.ok_or_else(missing)?;
        let commit_now = self.clock.now();
        let current_schedule = poll_schedule(
            commit_now,
            watch.high_water.as_ref().map(|s| s.statement.polled_at),
            watch.next_attempt,
            watch.registration.polling,
        )?;
        if watch != initial || !current_schedule.due {
            return watch
                .high_water
                .ok_or(Error::Refused(Outcome::PolicyInputStale));
        }
        #[cfg(feature = "openpgp")]
        if let Some(revocation) = external_revocation {
            self.record_external_revocation(principal, id, revocation, &mut tx)
                .await?;
            self.commit_kt(tx).await?;
            return Err(denied());
        }
        let binding_status = self
            .sign(rtk_identity::BindingStatusUpdate {
                principal,
                binding: watch.binding,
                sources: watch
                    .registration
                    .sources
                    .iter()
                    .map(|source| source.url().to_owned())
                    .collect(),
                polled_at: fetch_now,
            })
            .await?;
        let watermark = self
            .sign(StatusHighWater {
                principal,
                key: id,
                polled_at: fetch_now,
                sources: observed,
                forges,
                advisory_only: watch.registration.sources.iter().any(|s| {
                    matches!(
                        s,
                        StatusSource::SshForge { .. } | StatusSource::PublishedDocument { .. }
                    )
                }),
                binding_status,
            })
            .await?;
        watch.high_water = Some(watermark.clone());
        watch.next_attempt = fetch_now
            .checked_add(watch.registration.polling)
            .ok_or_else(denied)?;
        tx.changes.push(self.db.change(wk, &watch).await?);
        self.commit_kt(tx).await?;
        Ok(watermark)
    }
    /// The binding is current: published, not revoked, and inside its validity window. This is
    /// what authorizes a key to act, so the monitor serves only bindings that pass it.
    async fn require_external_binding(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
    ) -> Result<()> {
        let (binding, position) = self.external_binding(principal, id).await?;
        rtk_kt::verify_role_binding(&binding, position, self.clock.now()).map_err(|_| denied())
    }
    /// The binding KT publishes for the key, and the KT position it was read at.
    async fn external_binding(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
    ) -> Result<(rtk_kt::ExternalKeyRoleBinding, u64)> {
        let record: PrincipalRecord = self
            .db
            .read(key("principal", &principal)?)
            .await?
            .ok_or_else(missing)?;
        let entry = self.kt_entry(&record).await?;
        if record.revoked {
            return Err(denied());
        }
        let binding = entry
            .attributes
            .iter()
            .find_map(|a| match a {
                rtk_kt::KtAttribute::ExternalKeyRole(b) if b.key_fingerprint == id.0 => Some(b),
                _ => None,
            })
            .ok_or_else(missing)?
            .clone();
        let position = self.db.read(key("kt-count", &())?).await?.unwrap_or(0);
        Ok((binding, position))
    }
    /// The binding evidence is submitted against, and the KT position it was read at. Everything
    /// that makes a binding current is asked except two things that evidence may still bear on:
    /// whether its window is still open, and whether it was already revoked. Expiry ends what the
    /// key may do from then on, and a revocation ends it from the head it was sequenced at;
    /// neither ends the compromise of what the key signed while the binding was live, and KT can
    /// mark that range suspect only if it learns the time (PRD §4.7, §4.11).
    #[cfg(feature = "openpgp")]
    async fn external_binding_for_evidence(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
    ) -> Result<(rtk_kt::ExternalKeyRoleBinding, u64)> {
        let (binding, position) = self.external_binding(principal, id).await?;
        // Judged as if unrevoked, at the last instant of the window when the window has closed.
        let now = self.clock.now();
        let last_live = binding.expires_at.map_or(now, |expiry| {
            now.min(Timestamp::from_millis(expiry.as_millis().saturating_sub(1)))
        });
        let unrevoked = rtk_kt::ExternalKeyRoleBinding {
            revoked_at: None,
            compromised_since: None,
            ..binding.clone()
        };
        rtk_kt::verify_role_binding(&unrevoked, position, last_live).map_err(|_| denied())?;
        Ok((binding, position))
    }
    /// Whether verified evidence says anything KT does not already hold about a binding that is
    /// already revoked: a compromise point it lacks, or one earlier than the one it has. The role
    /// stays revoked from the head where it was first revoked; only the range of statements
    /// marked suspect can change, and only by growing, so the entries evidence can add are
    /// bounded by the history that precedes the revocation.
    #[cfg(feature = "openpgp")]
    async fn narrows_compromise(
        &self,
        binding: &rtk_kt::ExternalKeyRoleBinding,
        compromised_since: Option<Timestamp>,
    ) -> Result<bool> {
        let Some(time) = compromised_since else {
            return Ok(false);
        };
        let point = self.kt_position_after(time).await?;
        Ok(binding.compromised_since.is_none_or(|known| point < known))
    }
    #[cfg(feature = "openpgp")]
    async fn record_external_revocation(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
        revocation: ExternalRevocation,
        tx: &mut crate::persistence::Transaction,
    ) -> Result<()> {
        let digest = rtk_proto::tagged_digest(
            "ratatoskr.authority.external-revocation",
            &(principal, id, &revocation),
        )?;
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&digest[..16]);
        self.stage_revocation(
            "external-revocation",
            crate::Revoke {
                id: rtk_proto::RevocationId::from_bytes(bytes),
                target: rtk_proto::RevocationTarget::ExternalBinding { principal, key: id },
                compromised_since: revocation.compromised_since,
            },
            tx,
        )
        .await?;
        Ok(())
    }
    /// The certificate a binding was registered against, if it was registered with one.
    #[cfg(feature = "openpgp")]
    async fn watched_certificate(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
    ) -> Result<Option<rtk_crypto::OpenPgpCert>> {
        let Some(armored) = self
            .db
            .read::<String>(key("monitor-certificate", &(principal, id))?)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(
            self.compute
                .submit(move || rtk_crypto::OpenPgpCert::from_armored(&armored))?
                .await??,
        ))
    }
    /// Anyone may submit a self-authenticating revocation: a certificate carrying it, or the
    /// standalone revocation signature itself. A revoked source never becomes a fresh success
    /// watermark, and unrelated or forged evidence has no effect.
    #[cfg(feature = "openpgp")]
    pub async fn submit_external_revocation(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
        document: Vec<u8>,
    ) -> Result<()> {
        let mut tx = self.begin_kt().await?;
        let (binding, _) = self.external_binding_for_evidence(principal, id).await?;
        let watch: Watch = self
            .db
            .read(key("monitor", &(principal, id))?)
            .await?
            .ok_or_else(missing)?;
        let certificate = self.watched_certificate(principal, id).await?;
        let revocation = self
            .compute
            .submit(move || {
                revocation_evidence(&watch.registration.key, certificate.as_ref(), &document)
            })?
            .await??
            .ok_or_else(denied)?;
        if revocation
            .compromised_since
            .is_some_and(|t| t > self.clock.now())
        {
            return Err(denied());
        }
        // Evidence for a binding that is already revoked is genuine and is accepted, but it is
        // journaled only when it adds a restrictive fact; a repeat or a later point adds nothing.
        if binding.revoked_at.is_some()
            && !self
                .narrows_compromise(&binding, revocation.compromised_since)
                .await?
        {
            return Ok(());
        }
        self.record_external_revocation(principal, id, revocation, &mut tx)
            .await?;
        self.commit_kt(tx).await
    }
}

#[cfg(feature = "openpgp")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalRevocation {
    pub document_digest: [u8; 32],
    pub compromised_since: Option<Timestamp>,
}

/// Uses rPGP's cryptographic revocation checks, not a text marker or an HTTP status. The
/// document is a certificate that carries its own revocation: a valid revocation of the primary
/// key revokes any key bound under it, whether or not the document repeats the bound subkey;
/// a subkey revocation counts only for exactly the bound subkey.
#[cfg(feature = "openpgp")]
pub fn verify_external_revocation(
    material: &KeyMaterial,
    document: &[u8],
) -> Result<Option<ExternalRevocation>> {
    use pgp::{
        packet::{RevocationCode, SignatureType},
        types::KeyDetails,
    };
    if document.len() > 1_048_576 {
        return Err(Error::Refused(Outcome::Malformed));
    }
    let KeyMaterial::OpenPgp {
        fingerprint,
        primary,
    } = material
    else {
        return Err(denied());
    };
    let text = std::str::from_utf8(document).map_err(|_| Error::Refused(Outcome::Malformed))?;
    let cert = rtk_crypto::OpenPgpCert::from_armored(text)
        .map_err(|_| Error::Refused(Outcome::Malformed))?
        .into_public_key();
    if cert.primary_key.fingerprint().as_bytes() != primary {
        return Err(denied());
    }
    let mut signatures: Vec<_> = cert
        .details
        .revocation_signatures
        .iter()
        .filter(|s| {
            s.typ() == Some(SignatureType::KeyRevocation) && s.verify_key(&cert.primary_key).is_ok()
        })
        .collect();
    if fingerprint != primary
        && let Some(sub) = cert
            .public_subkeys
            .iter()
            .find(|s| s.key.fingerprint().as_bytes() == fingerprint)
    {
        signatures.extend(sub.signatures.iter().filter(|s| {
            s.typ() == Some(SignatureType::SubkeyRevocation)
                && s.verify_subkey_binding(&cert.primary_key, &sub.key).is_ok()
        }));
    }
    if signatures.is_empty() {
        return Ok(None);
    }
    let compromised_since = signatures
        .iter()
        .filter(|s| s.revocation_reason_code() == Some(&RevocationCode::KeyCompromised))
        .filter_map(|s| s.created())
        .map(|t| Timestamp::from_millis(u64::from(t.as_secs()) * 1000))
        .min();
    Ok(Some(ExternalRevocation {
        document_digest: rtk_crypto::sha256(document),
        compromised_since,
    }))
}

/// Revocation evidence in either published form: a certificate that carries it, or the
/// standalone revocation signature GnuPG emits, verified by the crypto owner against the
/// certificate the binding was registered with. A standalone signature without that certificate
/// cannot be judged and is refused.
#[cfg(feature = "openpgp")]
fn revocation_evidence(
    material: &KeyMaterial,
    certificate: Option<&rtk_crypto::OpenPgpCert>,
    document: &[u8],
) -> Result<Option<ExternalRevocation>> {
    match verify_external_revocation(material, document) {
        Err(Error::Refused(Outcome::Malformed)) => {}
        decided => return decided,
    }
    let (KeyMaterial::OpenPgp { fingerprint, .. }, Some(certificate)) = (material, certificate)
    else {
        return Err(Error::Refused(Outcome::Malformed));
    };
    let text = std::str::from_utf8(document).map_err(|_| Error::Refused(Outcome::Malformed))?;
    let compromised_since = certificate
        .verify_revocation(fingerprint, text)?
        .map(|created| -> Result<Timestamp> {
            let since = created
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::Refused(Outcome::Malformed))?;
            Ok(Timestamp::from_millis(since.as_millis() as u64))
        })
        .transpose()?;
    Ok(Some(ExternalRevocation {
        document_digest: rtk_crypto::sha256(document),
        compromised_since,
    }))
}
